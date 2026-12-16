# Tests for Slack attribution in the audit log (M4 step 4c-1).
#
# They use a hand-made Request and a list sink, so no app is needed, and they
# pin that a request without a Slack identity produces exactly the old events.

from types import SimpleNamespace

import pytest
from starlette.requests import Request

from app.api.audit import (
    FIELDS,
    SLACK_REJECTION_REASONS,
    build_event,
    emit_event,
    emit_slack_rejection,
    set_slack_identity,
)

TEAM = "T012ABCDE"
USER = "U0000ALICE"


class Sink:
    def __init__(self):
        self.events = []

    def emit(self, event):
        self.events.append(event)


class _SneakyStr(str):
    pass


def make_request(sink=None):
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/integrations/slack/interactions",
        "headers": [],
        "query_string": b"",
        "client": ("203.0.113.7", 4000),
        "app": SimpleNamespace(state=SimpleNamespace(audit_sink=sink or Sink())),
    }
    return Request(scope)


# ---- attribution ----


def test_a_verified_slack_identity_is_added_to_every_event_of_the_request():
    sink = Sink()
    request = make_request(sink)
    request.state.principal_id = "bob"
    set_slack_identity(request, TEAM, USER)
    emit_event(request, "rate_limited", bucket="principal", retry_after=3, status=429)
    emit_event(request, "decision_outcome", decision="applied", run_state="completed")
    assert len(sink.events) == 2
    for event in sink.events:
        assert event["via"] == "slack"
        assert event["slack_team"] == TEAM and event["slack_user"] == USER
        assert event["principal"] == "bob"


def test_a_request_without_a_slack_identity_has_exactly_the_old_event():
    request = make_request()
    plain = build_event(request, "decision_outcome", decision="applied")
    assert not [key for key in plain if key == "via" or key.startswith("slack_")]
    set_slack_identity(request, TEAM, USER)
    attributed = build_event(request, "decision_outcome", decision="applied")
    assert set(attributed) - set(plain) == {"via", "slack_team", "slack_user"}
    assert {k: v for k, v in attributed.items() if k in plain and k != "ts"} == {
        k: v for k, v in plain.items() if k != "ts"
    }


def test_the_audit_fields_are_unchanged():
    assert FIELDS == frozenset({
        "status", "code", "reason", "bucket", "retry_after", "incident_id",
        "run_state", "outcome", "attempt", "attempts_remaining", "decision",
    })


def test_attribution_cannot_be_smuggled_in_as_an_event_field():
    with pytest.raises(ValueError):
        build_event(make_request(), "x", via="slack")
    with pytest.raises(ValueError):
        build_event(make_request(), "x", slack_user=USER)


# ---- the setter ----


BAD_TEAMS = [
    "t012abcde", "X012ABCDE", "U012ABCDE", "T", "T0", "T012 ABCDE", "T012ABCDE\n", "",
    None, 5, b"T012ABCDE", _SneakyStr(TEAM), "T" + "A" * 64,
]
BAD_USERS = [
    "u0000alice", "T0000ALICE", "A0000ALICE", "U", "U0", "U0000 ALICE", "U0000ALICE\n", "",
    None, 5, b"U0000ALICE", _SneakyStr(USER), "U" + "A" * 64,
]


@pytest.mark.parametrize("team", BAD_TEAMS)
def test_a_bad_team_id_is_refused_and_nothing_is_set(team):
    request = make_request()
    with pytest.raises(ValueError):
        set_slack_identity(request, team, USER)
    assert not hasattr(request.state, "slack_identity")


@pytest.mark.parametrize("user", BAD_USERS)
def test_a_bad_user_id_is_refused_and_nothing_is_set(user):
    request = make_request()
    with pytest.raises(ValueError):
        set_slack_identity(request, TEAM, user)
    assert not hasattr(request.state, "slack_identity")


@pytest.mark.parametrize("team, user", [("E012ABCDE", "W012ABCDE"), ("T" + "A" * 63, "U" + "A" * 63)])
def test_enterprise_and_maximum_length_ids_are_accepted(team, user):
    request = make_request()
    set_slack_identity(request, team, user)
    assert request.state.slack_identity == (team, user)


def test_the_identity_cannot_be_replaced_once_set():
    request = make_request()
    set_slack_identity(request, TEAM, USER)
    with pytest.raises(ValueError):
        set_slack_identity(request, "T0OTHER99", "U0000OTHER")
    assert request.state.slack_identity == (TEAM, USER)


@pytest.mark.parametrize(
    "value",
    [
        "T012ABCDE:U0000ALICE", ["T012ABCDE", "U0000ALICE"], (TEAM,), (TEAM, USER, "x"),
        (TEAM, "<script>"), ("evil\nFAKE", USER), (_SneakyStr(TEAM), USER), (TEAM, 5), 5,
    ],
)
def test_an_identity_set_around_the_setter_is_refused_when_an_event_is_built(value):
    request = make_request()
    request.state.slack_identity = value
    with pytest.raises(ValueError):
        build_event(request, "x")


# ---- the rejection event ----


def test_the_rejection_reasons_are_a_closed_set():
    assert SLACK_REJECTION_REASONS == {
        "bad_payload", "wrong_workspace", "wrong_app", "unlinked", "link_inactive",
        "links_unavailable", "replay", "stale_action", "busy",
    }


@pytest.mark.parametrize("reason", sorted(SLACK_REJECTION_REASONS))
def test_a_rejection_is_one_event_with_its_reason(reason):
    sink = Sink()
    request = make_request(sink)
    emit_slack_rejection(request, reason)
    assert len(sink.events) == 1
    event = sink.events[0]
    assert event["event"] == "slack_interaction_rejected" and event["reason"] == reason
    assert "incident_id" not in event


def test_a_rejection_may_name_the_incident_and_carries_the_attribution():
    sink = Sink()
    request = make_request(sink)
    set_slack_identity(request, TEAM, USER)
    emit_slack_rejection(request, "stale_action", incident_id="inc-1")
    event = sink.events[0]
    assert event["incident_id"] == "inc-1" and event["via"] == "slack"
    assert event["slack_team"] == TEAM and event["slack_user"] == USER


@pytest.mark.parametrize("reason", ["forbidden", "", None, 5, "Busy", "busy ", "not_visible"])
def test_an_unknown_rejection_reason_is_refused_and_nothing_is_emitted(reason):
    sink = Sink()
    with pytest.raises(ValueError):
        emit_slack_rejection(make_request(sink), reason)
    assert sink.events == []


def test_the_module_still_never_raises_for_a_failing_sink(caplog):
    class Broken:
        def emit(self, event):
            raise RuntimeError("sink down")

    request = make_request(Broken())
    set_slack_identity(request, TEAM, USER)
    emit_slack_rejection(request, "busy")  # must not raise
    assert "Audit sink failed" in caplog.text
