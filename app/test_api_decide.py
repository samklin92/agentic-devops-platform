import json
import logging
import threading
import time

import pytest

import app.supervisor.graph as graph_module
from app.api import decisions
from app.api.main import create_app
from app.test_api_support import (
    HeaderAuthenticator,
    as_user,
    create_body,
    make_app,
    make_client,
    make_settings,
    shutdown,
    wait_for,
)
from app.test_supervisor_graph import FakeInvestigator, crash_loop_finding


@pytest.fixture
def app(tmp_path):
    application = make_app(tmp_path, worker_count=4, queue_limit=16)
    yield application
    shutdown(application)


@pytest.fixture
def client(app):
    return make_client(app)


def ready(client, user="alice", approvers=("bob", "carol")):
    """An incident waiting for a decision. Returns (incident_id, action_id)."""
    incident_id = client.post("/incidents", json=create_body(approvers=list(approvers)),
                              headers=as_user(user)).json()["incident_id"]
    view = wait_for(client, user, incident_id, {"awaiting_approval"})
    return incident_id, view["proposed_action"]["action_id"]


def decide(client, incident_id, user="bob", **body):
    return client.post(f"/incidents/{incident_id}/decision", json=body, headers=as_user(user))


def audit(client, incident_id, user="alice"):
    return [e["event"] for e in client.get(f"/incidents/{incident_id}/audit",
                                           headers=as_user(user)).json()["entries"]]


# ---- the flows ----


def test_a_valid_approval_executes_and_returns_the_finished_incident(client):
    incident_id, action_id = ready(client)
    response = decide(client, incident_id, approved=True, action_id=action_id, reason="restart it")
    assert response.status_code == 200
    view = response.json()
    assert view["run_state"] == "finished" and view["status"] == "completed"
    assert view["approval"]["status"] == "approved"
    assert view["approval"]["decided_by"] == "bob"
    assert view["approval"]["reason"] == "restart it"
    assert view["execution"]["simulated"] is True
    assert view["report"]["outcome"] == "action_executed_simulated"
    assert view["pending_approval"] is None
    events = audit(client, incident_id)
    assert events.count("approval_granted") == 1 and events.count("execution_simulated") == 1


def test_a_valid_rejection_finishes_without_executing(client):
    incident_id, action_id = ready(client)
    view = decide(client, incident_id, approved=False, action_id=action_id, reason="not now").json()
    assert view["run_state"] == "finished"
    assert view["approval"]["status"] == "rejected" and view["execution"] is None
    assert view["report"]["outcome"] == "action_rejected"


def test_a_second_approver_can_decide_instead_of_the_first(client):
    incident_id, action_id = ready(client)
    view = decide(client, incident_id, user="carol", approved=True, action_id=action_id).json()
    assert view["approval"]["decided_by"] == "carol"


def test_after_a_decision_every_further_decision_is_409(client):
    incident_id, action_id = ready(client)
    assert decide(client, incident_id, approved=True, action_id=action_id).status_code == 200
    for user, body in (("bob", {"approved": True, "action_id": action_id}),
                       ("carol", {"approved": False, "action_id": action_id}),
                       ("bob", {"approved": "junk"})):
        response = decide(client, incident_id, user=user, **body)
        assert response.status_code == 409
        assert response.json()["error"]["code"] == "not_awaiting_approval"
    events = audit(client, incident_id)
    assert events.count("approval_granted") + events.count("approval_rejected") == 1
    assert events.count("execution_simulated") == 1


def test_a_decision_on_an_incident_still_running_is_409(tmp_path):
    release = threading.Event()
    entered = threading.Event()

    def slow(incident):
        entered.set()
        release.wait(20)
        return crash_loop_finding()

    application = make_app(tmp_path, investigators={"kubernetes": slow})
    try:
        client = make_client(application)
        incident_id = client.post("/incidents", json=create_body(), headers=as_user("alice")).json()["incident_id"]
        assert entered.wait(10)
        response = decide(client, incident_id, approved=True, action_id="x")
        assert response.status_code == 409
        assert response.json()["error"]["code"] == "not_awaiting_approval"
        release.set()
    finally:
        release.set()
        shutdown(application)


# ---- invalid decisions are recorded by the graph and asked for again ----


def test_a_wrong_type_is_rejected_by_the_graph_and_counted(client):
    incident_id, action_id = ready(client)
    response = decide(client, incident_id, approved="yes", action_id=action_id)
    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "decision_rejected"
    assert error["details"] == [{"code": "approved_not_bool", "attempt": 1,
                                 "attempts_remaining": 4, "run_state": "awaiting_approval"}]
    view = client.get(f"/incidents/{incident_id}", headers=as_user("alice")).json()
    assert view["run_state"] == "awaiting_approval"
    assert view["approval_attempts"] == 1
    assert view["pending_approval"]["attempt"] == 2
    assert view["pending_approval"]["last_rejection"] == "approved_not_bool"
    assert audit(client, incident_id).count("approval_attempt_rejected") == 1


@pytest.mark.parametrize(
    "body, code",
    [
        ({"approved": 1}, "approved_not_bool"),
        ({"action_id": "{id}"}, "approved_not_bool"),
        ({"approved": True}, "action_id_missing"),
        ({"approved": True, "action_id": ""}, "action_id_missing"),
        ({"approved": True, "action_id": 7}, "action_id_missing"),
        ({"approved": True, "action_id": "not-the-pending-action"}, "action_id_mismatch"),
    ],
)
def test_each_kind_of_invalid_decision_is_named_by_the_graph(client, body, code):
    incident_id, action_id = ready(client)
    body = {k: (action_id if v == "{id}" else v) for k, v in body.items()}
    error = decide(client, incident_id, **body).json()["error"]
    assert error["code"] == "decision_rejected"
    assert error["details"][0]["code"] == code


def test_a_valid_decision_still_works_after_an_invalid_one(client):
    incident_id, action_id = ready(client)
    assert decide(client, incident_id, approved="yes", action_id=action_id).status_code == 422
    view = decide(client, incident_id, user="carol", approved=True, action_id=action_id).json()
    assert view["approval"]["decided_by"] == "carol" and view["approval_attempts"] == 1
    events = audit(client, incident_id)
    assert events.count("approval_attempt_rejected") == 1 and events.count("execution_simulated") == 1


def test_the_fifth_invalid_decision_exhausts_the_approval_and_nothing_revives_it(client):
    incident_id, action_id = ready(client)
    for number in range(1, 5):
        error = decide(client, incident_id, approved="yes", action_id=action_id).json()["error"]
        assert error["details"][0]["attempt"] == number
        assert error["details"][0]["attempts_remaining"] == 5 - number
    last = decide(client, incident_id, approved="yes", action_id=action_id)
    assert last.status_code == 422
    detail = last.json()["error"]["details"][0]
    assert detail["attempts_remaining"] == 0
    assert detail["run_state"] == "finished"
    assert detail["outcome"] == "approval_attempts_exhausted"

    view = client.get(f"/incidents/{incident_id}", headers=as_user("alice")).json()
    assert view["run_state"] == "finished" and view["report"]["outcome"] == "approval_attempts_exhausted"
    assert view["approval"] is None and view["execution"] is None

    revive = decide(client, incident_id, approved=True, action_id=action_id)
    assert revive.status_code == 409
    assert "execution_simulated" not in audit(client, incident_id)


# ---- who may decide ----


def test_the_decision_needs_a_login(client):
    incident_id, action_id = ready(client)
    response = client.post(f"/incidents/{incident_id}/decision", json={"approved": True, "action_id": action_id})
    assert response.status_code == 401


def test_an_approver_who_is_not_assigned_cannot_even_see_the_incident(client):
    incident_id, action_id = ready(client, approvers=("bob",))
    response = decide(client, incident_id, user="carol", approved=True, action_id=action_id)
    assert response.status_code == 404
    unknown = decide(client, "no-such-incident", user="carol", approved=True)
    assert response.json() == unknown.json()
    assert audit(client, incident_id).count("approval_granted") == 0


def test_the_creator_may_not_decide_their_own_incident_under_four_eyes(client):
    incident_id, action_id = ready(client, user="erin", approvers=("erin", "bob"))
    response = decide(client, incident_id, user="erin", approved=True, action_id=action_id)
    assert response.status_code == 403
    assert response.json()["error"]["message"] == "The creator of an incident may not decide it."
    assert audit(client, incident_id, user="erin").count("approval_granted") == 0
    assert decide(client, incident_id, user="bob", approved=True, action_id=action_id).status_code == 200


def test_the_creator_may_decide_when_self_approval_is_allowed(tmp_path):
    application = make_app(tmp_path, allow_self_approval=True)
    try:
        client = make_client(application)
        incident_id, action_id = ready(client, user="erin", approvers=("erin",))
        view = decide(client, incident_id, user="erin", approved=True, action_id=action_id).json()
        assert view["approval"]["decided_by"] == "erin"
    finally:
        shutdown(application)


@pytest.mark.parametrize("user", ["alice", "dave"])
def test_involved_principals_without_the_approver_role_are_forbidden(tmp_path, user):
    principals = {"alice": frozenset({"operator", "approver"}), "bob": frozenset({"approver"}),
                  "dave": frozenset({"viewer"})}
    application = make_app(tmp_path, authenticator=HeaderAuthenticator(principals))
    try:
        client = make_client(application)
        incident_id = client.post("/incidents", json=create_body(approvers=["bob"]),
                                  headers=as_user("alice")).json()["incident_id"]
        action_id = wait_for(client, "alice", incident_id, {"awaiting_approval"})["proposed_action"]["action_id"]
        # dave is a viewer and not assigned; alice created it. Neither may decide.
        response = decide(client, incident_id, user=user, approved=True, action_id=action_id)
        assert response.status_code in (403, 404)
        assert response.json()["error"]["code"] in ("forbidden", "not_found")
    finally:
        shutdown(application)


def test_an_assigned_principal_without_the_approver_role_is_forbidden(tmp_path):
    # An incident whose approver list names a principal who later lost the role.
    principals = {"alice": frozenset({"operator"}), "bob": frozenset({"approver"})}
    application = make_app(tmp_path, authenticator=HeaderAuthenticator(principals))
    try:
        client = make_client(application)
        incident_id = client.post("/incidents", json=create_body(approvers=["bob"]),
                                  headers=as_user("alice")).json()["incident_id"]
        action_id = wait_for(client, "alice", incident_id, {"awaiting_approval"})["proposed_action"]["action_id"]
        application.state.authenticator.principals["bob"] = frozenset({"viewer"})
        response = decide(client, incident_id, user="bob", approved=True, action_id=action_id)
        assert response.status_code == 403
        assert response.json()["error"]["message"] == "You may not decide this incident."
    finally:
        shutdown(application)


# ---- the identity of the decider ----


def test_the_decider_is_the_authenticated_principal_whatever_the_body_says(client):
    incident_id, action_id = ready(client)
    response = decide(client, incident_id, approved=True, action_id=action_id, decided_by="mallory")
    assert response.status_code == 422
    assert response.json()["error"]["details"] == [{"loc": ["body", "*"], "type": "extra_forbidden"}]
    assert "mallory" not in response.text
    # Refused before the graph: no attempt was recorded and nothing changed.
    view = client.get(f"/incidents/{incident_id}", headers=as_user("alice")).json()
    assert view["run_state"] == "awaiting_approval" and view["approval_attempts"] == 0


@pytest.mark.parametrize("extra", ["role", "incident_id", "created_by", "approvers", "zzz_unknown_key"])
def test_unknown_keys_are_refused_before_the_graph(client, extra):
    incident_id, action_id = ready(client)
    response = client.post(f"/incidents/{incident_id}/decision",
                           json={"approved": True, "action_id": action_id, extra: 1},
                           headers=as_user("bob"))
    assert response.status_code == 422
    assert extra not in response.text
    assert client.get(f"/incidents/{incident_id}", headers=as_user("alice")).json()["approval_attempts"] == 0


@pytest.mark.parametrize("payload", [None, [1], "yes", 3, True])
def test_a_body_that_is_not_an_object_is_refused_after_authorization(client, payload):
    incident_id, action_id = ready(client)
    assert client.post(f"/incidents/{incident_id}/decision", json=payload,
                       headers=as_user("bob")).status_code == 422
    # Authorization still comes first: an outsider learns nothing from the body check.
    assert client.post(f"/incidents/{incident_id}/decision", json=payload,
                       headers=as_user("dave")).status_code == 404
    assert client.post(f"/incidents/{incident_id}/decision", json=payload).status_code == 401


def test_an_empty_object_is_a_decision_the_graph_rejects(client):
    incident_id, _ = ready(client)
    error = decide(client, incident_id).json()["error"]
    assert error["details"][0]["code"] == "approved_not_bool"


def test_the_reason_may_be_anything_and_is_kept_only_when_it_is_text(client):
    incident_id, action_id = ready(client)
    view = decide(client, incident_id, approved=True, action_id=action_id, reason={"a": 1}).json()
    assert view["approval"]["reason"] is None


# ---- capacity, the claim and timeouts ----


def test_a_full_runner_answers_503_and_leaves_the_incident_waiting(tmp_path):
    state = {"calls": 0}
    release = threading.Event()

    def investigator(incident):
        state["calls"] += 1
        if state["calls"] > 1:
            release.wait(20)
        return crash_loop_finding()

    application = make_app(tmp_path, investigators={"kubernetes": investigator},
                           worker_count=1, queue_limit=0)
    try:
        client = make_client(application)
        incident_id, action_id = ready(client)
        # Occupy the only worker with another incident.
        client.post("/incidents", json=create_body(), headers=as_user("alice"))
        deadline = time.time() + 10
        while state["calls"] < 2 and time.time() < deadline:
            time.sleep(0.01)

        response = decide(client, incident_id, approved=True, action_id=action_id)
        assert response.status_code == 503
        assert response.headers["retry-after"] == "5"
        # The claim was never taken, so the incident still waits for a decision.
        assert application.state.registry.get(incident_id).run_state == "awaiting_approval"
        release.set()
        deadline = time.time() + 10
        while application.state.runner.in_flight and time.time() < deadline:
            time.sleep(0.01)
        assert decide(client, incident_id, approved=True, action_id=action_id).status_code == 200
    finally:
        release.set()
        shutdown(application)


@pytest.fixture
def held(monkeypatch):
    """Hold every decision inside the graph until released."""
    entered, release = threading.Event(), threading.Event()
    real = decisions.invoke_graph

    def slow(graph, graph_input, incident_id):
        entered.set()
        release.wait(20)
        return real(graph, graph_input, incident_id)

    monkeypatch.setattr(decisions, "invoke_graph", slow)
    yield SimpleHold(entered, release)
    release.set()


class SimpleHold:
    def __init__(self, entered, release):
        self.entered, self.release = entered, release


@pytest.mark.slow
def test_a_slow_decision_answers_202_and_carries_on_in_the_background(tmp_path, held):
    application = make_app(tmp_path, decision_timeout_seconds=1)
    try:
        client = make_client(application)
        incident_id, action_id = ready(client)
        started = time.time()
        response = decide(client, incident_id, approved=True, action_id=action_id)
        assert response.status_code == 202
        assert time.time() - started < 5
        assert response.json() == {"incident_id": incident_id, "run_state": "deciding"}
        assert response.headers["location"] == f"/incidents/{incident_id}"
        assert client.get(f"/incidents/{incident_id}", headers=as_user("alice")).json()["run_state"] == "deciding"

        # While it is being applied, a second decision is told so.
        second = decide(client, incident_id, user="carol", approved=False, action_id=action_id)
        assert second.status_code == 409
        assert second.json()["error"]["code"] == "decision_in_progress"

        held.release.set()
        view = wait_for(client, "alice", incident_id, {"finished"})
        assert view["approval"]["decided_by"] == "bob" and view["execution"]["simulated"] is True
        events = audit(client, incident_id)
        assert events.count("approval_granted") == 1 and events.count("execution_simulated") == 1
    finally:
        held.release.set()
        shutdown(application)


def test_a_failure_applying_a_decision_is_a_generic_500_and_a_retryable_incident(tmp_path, monkeypatch, caplog):
    application = make_app(tmp_path)
    try:
        client = make_client(application)
        incident_id, action_id = ready(client)
        monkeypatch.setattr(decisions, "invoke_graph",
                            lambda *a, **k: (_ for _ in ()).throw(RuntimeError("locked at /srv/secret")))
        with caplog.at_level(logging.ERROR, logger="app.api"):
            response = decide(client, incident_id, approved=True, action_id=action_id)

        assert response.status_code == 500
        assert response.json()["error"]["code"] == "decision_failed"
        assert "/srv/secret" not in response.text and "/srv/secret" in caplog.text

        view = client.get(f"/incidents/{incident_id}", headers=as_user("alice")).json()
        assert view["run_state"] == "awaiting_approval"
        assert view["last_error_code"] is None
    finally:
        shutdown(application)


# ---- concurrency: exactly one decision is ever recorded ----


def race(client, incident_id, bodies_and_users):
    """Send all decisions at the same moment. Returns the responses."""
    start = threading.Barrier(len(bodies_and_users))
    responses = [None] * len(bodies_and_users)

    def go(index, user, body):
        start.wait()
        responses[index] = decide(client, incident_id, user=user, **body)

    threads = [threading.Thread(target=go, args=(i, u, b)) for i, (u, b) in enumerate(bodies_and_users)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    return responses


def test_many_simultaneous_approvals_execute_exactly_once(client):
    incident_id, action_id = ready(client)
    users = ["bob", "carol"] * 4
    responses = race(client, incident_id, [(u, {"approved": True, "action_id": action_id}) for u in users])

    statuses = sorted(r.status_code for r in responses)
    assert statuses == [200] + [409] * 7
    winner = next(r for r, u in zip(responses, users) if r.status_code == 200)
    for r in responses:
        if r.status_code == 409:
            assert r.json()["error"]["code"] in ("decision_in_progress", "not_awaiting_approval")
    events = audit(client, incident_id)
    assert events.count("approval_granted") == 1 and events.count("execution_simulated") == 1
    users_by_response = dict(zip(map(id, responses), users))
    assert winner.json()["approval"]["decided_by"] == users_by_response[id(winner)]


@pytest.mark.parametrize("round_number", range(8))
def test_an_approval_and_a_rejection_at_once_record_exactly_one_and_tell_the_loser(client, round_number):
    """The lost decision: both callers used to get success and one vanished."""
    incident_id, action_id = ready(client)
    responses = race(client, incident_id, [
        ("bob", {"approved": True, "action_id": action_id}),
        ("carol", {"approved": False, "action_id": action_id}),
    ])
    assert sorted(r.status_code for r in responses) == [200, 409]
    winner = next(r for r in responses if r.status_code == 200).json()
    events = audit(client, incident_id)
    granted, rejected = events.count("approval_granted"), events.count("approval_rejected")
    assert granted + rejected == 1
    # What was recorded is what the caller who was told "200" asked for.
    assert winner["approval"]["status"] == ("approved" if granted else "rejected")
    assert events.count("execution_simulated") == granted


def test_simultaneous_invalid_decisions_are_each_counted_once_or_refused(client):
    incident_id, action_id = ready(client)
    responses = race(client, incident_id,
                     [("bob", {"approved": "yes", "action_id": action_id})] * 6)
    rejected = [r for r in responses if r.status_code == 422]
    refused = [r for r in responses if r.status_code == 409]
    assert len(rejected) + len(refused) == 6 and rejected
    view = client.get(f"/incidents/{incident_id}", headers=as_user("alice")).json()
    assert view["approval_attempts"] == len(rejected)
    assert audit(client, incident_id).count("approval_attempt_rejected") == len(rejected)
    assert view["run_state"] == "awaiting_approval"


def test_decisions_on_different_incidents_do_not_block_each_other(client):
    first = ready(client)
    second = ready(client)
    responses = []

    def go(pair):
        responses.append(decide(client, pair[0], approved=True, action_id=pair[1]))

    threads = [threading.Thread(target=go, args=(p,)) for p in (first, second)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(r.status_code for r in responses) == [200, 200]


def test_a_failure_inside_the_approval_step_hands_the_incident_to_a_human(tmp_path, monkeypatch, caplog):
    """Bob's decision failed inside the step. The framework still holds it.

    The incident must not go back to waiting, or carol's rejection would be
    answered with bob's stored approval and the action would run.
    """
    application = make_app(tmp_path)
    try:
        client = make_client(application)
        incident_id, action_id = ready(client)
        monkeypatch.setattr(graph_module, "parse_decision",
                            lambda raw, pending: (_ for _ in ()).throw(RuntimeError("failed in /srv/secret")))
        with caplog.at_level(logging.ERROR, logger="app.api"):
            first = decide(client, incident_id, user="bob", approved=True, action_id=action_id)
        monkeypatch.undo()

        assert first.status_code == 500
        assert first.json()["error"]["code"] == "decision_failed"
        assert "/srv/secret" not in first.text
        view = client.get(f"/incidents/{incident_id}", headers=as_user("alice")).json()
        assert view["run_state"] == "interrupted" and view["last_error_code"] == "resume_pending"

        second = decide(client, incident_id, user="carol", approved=False, action_id=action_id)
        assert second.status_code == 409
        assert second.json()["error"]["code"] == "not_awaiting_approval"
        view = client.get(f"/incidents/{incident_id}", headers=as_user("alice")).json()
        assert view["approval"] is None and view["execution"] is None
        events = audit(client, incident_id)
        assert events.count("approval_granted") + events.count("approval_rejected") == 0
        assert events.count("execution_simulated") == 0
    finally:
        shutdown(application)


def test_after_a_failure_that_stored_nothing_a_different_approver_is_recorded_correctly(tmp_path, monkeypatch):
    application = make_app(tmp_path)
    try:
        client = make_client(application)
        incident_id, action_id = ready(client)
        real = decisions.invoke_graph
        monkeypatch.setattr(decisions, "invoke_graph",
                            lambda *a, **k: (_ for _ in ()).throw(RuntimeError("could not start")))
        assert decide(client, incident_id, user="bob", approved=True, action_id=action_id).status_code == 500
        monkeypatch.setattr(decisions, "invoke_graph", real)

        view = decide(client, incident_id, user="carol", approved=False, action_id=action_id).json()
        assert (view["approval"]["status"], view["approval"]["decided_by"]) == ("rejected", "carol")
        assert view["execution"] is None
    finally:
        shutdown(application)
