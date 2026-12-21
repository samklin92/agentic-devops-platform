"""Slack approvals end to end (4c-5b), with a recording responder."""

import itertools
import json
import threading
import time
from concurrent.futures import Future

import pytest

from app.api import routes_decisions
from app.api.auth import Principal
from app.api.errors import ApiError
from app.api.main import create_app
from app.api.runner import RunnerSaturated
from app.api.slack import approval
from app.api.slack.paths import INTERACTIONS_PATH
from app.api.slack.message import ApprovalSummary, build_decided_message, build_exhausted_message
from app.api.slack.responder import ResponderError
from app.test_api_slack_interactions import (
    APP_ID, NOW, SECRET, TEAM, Sink, document, form, signed)
from app.test_api_slack_support import RecordingResponder
from app.test_api_support import (
    PRINCIPALS, HeaderAuthenticator, as_user, create_body, make_client,
    make_settings, shutdown, wait_for)
from app.test_supervisor_graph import FakeInvestigator, crash_loop_finding

USERS = {"bob": "U0000BOB1", "carol": "U00CAROL1", "erin": "U000ERIN1",
         "ghost": "U00GHOST1", "gone": "U000GONE1"}
_clicks = itertools.count()


class Directory(HeaderAuthenticator):
    def principal_for(self, principal_id):
        roles = self.principals.get(principal_id)
        return None if roles is None else Principal(principal_id, roles)


class Env:
    def __init__(self, tmp_path, **settings):
        links = [{"link_id": f"{name}-1", "team_id": TEAM, "user_id": user,
                  "principal": "bob" if name == "gone" else name,
                  "disabled": name == "gone"} for name, user in USERS.items()]
        path = tmp_path / "links.json"
        path.write_text(json.dumps({"links": links}))
        values = {"slack_enabled": True, "slack_app_id": APP_ID, "slack_team_ids": (TEAM,),
                  "slack_signing_secret": SECRET, "slack_links_path": str(path)}
        values.update(settings)
        self.offset = 0.0
        self.creators = {}
        self.sink = Sink()
        self.responder = RecordingResponder()
        self.authenticator = Directory(dict(PRINCIPALS))
        self.app = create_app(
            make_settings(tmp_path, **values), authenticator=self.authenticator,
            investigators={"kubernetes": FakeInvestigator(crash_loop_finding())},
            audit_sink=self.sink, slack_responder=self.responder,
            slack_clock=lambda: NOW,
            slack_monotonic=lambda: time.monotonic() + self.offset)
        self.client = make_client(self.app)

    def ready(self, approvers=("bob", "carol"), creator="alice"):
        created = self.client.post(
            "/incidents", json=create_body(approvers=list(approvers)),
            headers=as_user(creator))
        incident = created.json()["incident_id"]
        view = wait_for(self.client, creator, incident, {"awaiting_approval"})
        self.creators[incident] = creator
        return incident, view["proposed_action"]["action_id"]

    def click(self, ids, who="bob", button="adp_approve"):
        value = document(
            user={"id": USERS.get(who, who), "username": "carol"},
            actions=[{"action_id": button, "value": f"{ids[0]}:{ids[1]}"}],
            trigger_id=str(next(_clicks)))  # a new signature each time
        body = form(value)
        response = self.client.post(INTERACTIONS_PATH, content=body, headers=signed(body))
        assert (response.status_code, response.content) == (200, b"")

    def reply(self, count=1):
        until = time.monotonic() + 10
        while len(self.responder.calls) < count and time.monotonic() < until:
            time.sleep(0.01)
        return self.responder.payloads[count - 1]

    def view(self, ids):
        return self.client.get(f"/incidents/{ids[0]}", headers=as_user(self.creators[ids[0]])).json()

    def events(self, name):
        return [e for e in self.sink.events if e["event"] == name and e.get("via") == "slack"]

    def reasons(self):
        return [e["reason"] for e in self.events("slack_interaction_rejected")]


@pytest.fixture
def make(tmp_path):
    made = []

    def factory(**settings):
        made.append(Env(tmp_path, **settings))
        return made[-1]

    yield factory
    for env in made:
        shutdown(env.app)
        env.app.state.slack.runner.shutdown()


def text(payload):
    return json.dumps(payload)


@pytest.mark.parametrize("button, verb, status", [
    ("adp_approve", "Approved", "approved"), ("adp_reject", "Rejected", "rejected")])
def test_a_click_decides_as_the_linked_principal(make, button, verb, status):
    env = make()
    ids = env.ready()
    env.click(ids, button=button)
    assert f"{verb} by bob via Slack" in text(env.reply())
    view = env.view(ids)
    assert view["approval"]["status"] == status
    assert view["approval"]["decided_by"] == "bob"  # not the Slack username
    assert view["approval"]["reason"] == "Decided via Slack"
    [event] = env.events("decision_outcome")
    assert (event["decision"], event["principal"], event["incident_id"]) == (
        "applied", "bob", ids[0])


def test_a_second_click_and_a_wrong_action_are_stale(make):
    env = make()
    ids = env.ready()
    env.click((ids[0], "33333333-3333-4333-8333-333333333333"))
    assert "Approved" not in text(env.reply())
    assert env.view(ids)["run_state"] == "awaiting_approval"
    env.click(ids)
    env.reply(2)
    env.click(ids, who="carol")
    assert env.reply(3) == approval.build_reply("stale")
    assert env.reasons() == ["stale_action", "stale_action"]
    assert env.view(ids)["approval"]["decided_by"] == "bob"


@pytest.mark.parametrize("who, reason", [
    ("U0NOBODY1", "unlinked"), ("gone", "link_inactive"), ("ghost", "link_inactive")])
def test_an_unusable_identity_gets_the_generic_reply(make, who, reason):
    env = make()
    ids = env.ready()
    env.click(ids, who=who)
    assert env.reply() == approval.build_reply("generic")
    assert env.reasons() == [reason]
    assert env.events("slack_interaction_rejected")[0]["incident_id"] == ids[0]
    assert env.view(ids)["run_state"] == "awaiting_approval"


def test_an_unset_links_path_resolves_nobody(make):
    env = make(slack_links_path=None)
    ids = env.ready()
    env.click(ids)
    assert env.reply() == approval.build_reply("generic")
    assert env.reasons() == ["links_unavailable"]


@pytest.mark.parametrize("who, roles, approvers, creator, reason", [
    ("bob", {"viewer"}, ("bob",), "alice", "not_approver"),
    ("erin", {"operator", "approver"}, ("bob", "erin"), "erin", "creator_excluded"),
    ("carol", {"approver"}, ("bob",), "alice", "not_visible_or_missing"),
])
def test_who_may_not_decide_learns_nothing(make, who, roles, approvers, creator, reason):
    env = make()
    ids = env.ready(approvers, creator)
    env.authenticator.principals[who] = frozenset(roles)  # as the key file says now
    env.click(ids, who=who)
    assert env.reply() == approval.build_reply("generic")
    [event] = env.events("request_rejected")
    assert (event["reason"], event["incident_id"]) == (reason, ids[0])
    assert env.view(ids)["run_state"] == "awaiting_approval"


@pytest.mark.parametrize("who, creator, limited", [("bob", "alice", True),
                                                   ("erin", "erin", False)])
def test_only_an_authorized_approver_is_told_the_retry_time(make, who, creator, limited):
    env = make(rate_limit_decision_per_minute=1)
    ids = env.ready(("bob", "erin"), creator)
    wrong = (ids[0], "33333333-3333-4333-8333-333333333333")
    env.click(wrong, who=who)
    env.reply()
    env.click(wrong, who=who)
    assert ("Try again in" in text(env.reply(2))) is limited
    [event] = env.events("rate_limited")
    assert event["incident_id"] == ids[0]


@pytest.mark.parametrize("error, reply, reason", [
    (RunnerSaturated(), "busy", ["busy"]),
    (ApiError(409, "decision_in_progress", "x"), "stale", []),
])
def test_a_refused_submission_is_still_200(make, monkeypatch, error, reply, reason):
    env = make()
    ids = env.ready()

    def refuse(*args, **kwargs):
        raise error

    monkeypatch.setattr(routes_decisions, "submit_decision", refuse)
    env.click(ids)
    assert env.reply() == approval.build_reply(reply)
    assert env.reasons() == reason


def test_too_little_time_claims_nothing(make, monkeypatch):
    env = make()
    ids = env.ready()
    real = approval.summarize

    def slow(*args):
        env.offset += 1.9
        return real(*args)

    monkeypatch.setattr(approval, "summarize", slow)
    env.click(ids)
    assert env.reply() == approval.build_reply("busy")
    assert env.view(ids)["run_state"] == "awaiting_approval"


def test_a_full_reply_pool_answers_inline_and_claims_nothing(make):
    env = make(slack_responder_workers=1, slack_responder_capacity=4)
    ids = env.ready()
    held = [env.app.state.slack.runner.admit() for _ in range(4)]
    env.click(ids)
    [call] = env.responder.calls
    assert (call.payload, call.timeout) == (approval.build_reply("busy"), 1.0)
    assert env.view(ids)["run_state"] == "awaiting_approval"
    for slot in held:
        slot.release()


def test_every_path_gives_its_slot_back(make):
    env = make(slack_responder_workers=1, slack_responder_capacity=4)
    ids = env.ready()
    for count in range(1, 7):
        env.click(ids, who="U0NOBODY1")
        env.reply(count)
    env.click(ids)
    assert "Approved by bob" in text(env.reply(7))


def test_an_unshowable_proposal_is_not_submitted(make, monkeypatch):
    env = make()
    ids = env.ready()

    def refuse(*args):
        raise ValueError("unshowable")

    monkeypatch.setattr(approval, "summarize", refuse)
    env.click(ids)
    assert env.reply() == approval.build_reply("failed")
    assert env.view(ids)["run_state"] == "awaiting_approval"


def test_a_failure_before_authorization_says_nothing(make, monkeypatch):
    env = make()
    ids = env.ready()

    def boom(*args):
        raise RuntimeError("detail")

    monkeypatch.setattr(approval, "visible_record", boom)
    env.click(ids)
    assert env.reply() == approval.build_reply("generic")


def test_a_reply_that_cannot_be_delivered_changes_nothing(make):
    env = make()
    ids = env.ready()
    env.responder.fail_with = ResponderError("timeout")
    env.click(ids)
    env.reply()
    assert env.view(ids)["approval"]["status"] == "approved"


@pytest.mark.parametrize("fails", [False, True])
def test_a_late_decision_is_reported_when_it_finishes(make, monkeypatch, fails):
    env = make(slack_ack_budget_seconds=0.5)
    ids = env.ready()
    release = threading.Event()
    real = routes_decisions.apply_decision

    def slow(*args):
        release.wait(20)
        if fails:
            raise RuntimeError("boom")
        return real(*args)

    monkeypatch.setattr(routes_decisions, "apply_decision", slow)
    env.click(ids)
    assert env.responder.calls == []
    release.set()
    reply = env.reply()
    if fails:
        assert reply == approval.build_reply("failed")
    else:
        assert "Approved by bob" in text(reply)


def test_a_cancelled_decision_is_reported_as_failed():
    built = []

    class Delivery:
        def submit(self, build):
            built.append(build())

    future = Future()
    future.cancel()
    approval._deliver_late(Delivery(), None, future)
    assert built == [approval.build_reply("failed")]


def test_the_main_runner_stops_before_the_responder(make, monkeypatch):
    env = make()
    order = []
    for name, runner in (("main", env.app.state.runner),
                         ("responder", env.app.state.slack.runner)):
        real = runner.shutdown

        def record(name=name, real=real):
            order.append(name)
            real()

        monkeypatch.setattr(runner, "shutdown", record)
    with make_client(env.app):
        pass
    # An injected runner is the caller's to stop; this app owns both.
    assert order == ["main", "responder"]


def test_each_outcome_has_its_own_message():
    summary = ApprovalSummary(
        "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222",
        "rollout_restart", "high", "inventory-api")

    def message(kind, approve=True):
        return approval._outcome_message(
            kind, summary=summary, principal_id="bob", approve=approve)

    assert message("applied") == build_decided_message(summary, "approved", "bob")
    assert message("applied", False) == build_decided_message(summary, "rejected", "bob")
    assert message("exhausted") == build_exhausted_message(summary)
    # The graph calling a decision invalid is not a person's Reject.
    assert message("rejected") == approval.build_reply("not_accepted")
    assert message("stale") == approval.build_reply("stale")
    assert message("failed") == approval.build_reply("failed")
    assert message("anything else") == approval.build_reply("failed")
