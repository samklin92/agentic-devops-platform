"""The Slack endpoint up to validation (4c-5a): it decides nothing."""

import hashlib
import hmac
import json
import logging
import urllib.parse

import pytest
from fastapi.testclient import TestClient

from app.api import routes_decisions
from app.api.main import create_app
from app.api.settings import Settings
from app.api.slack import interactions
from app.api.slack.paths import INTERACTIONS_PATH
from app.test_supervisor_graph import FakeInvestigator, crash_loop_finding

SECRET = "test-signing-secret"
APP_ID, TEAM, USER = "A012ABCDE", "T012ABCDE", "U012ABCDE"
INCIDENT = "11111111-1111-4111-8111-111111111111"
ACTION = "22222222-2222-4222-8222-222222222222"
NOW = 1_800_000_000


class Sink:
    def __init__(self):
        self.events = []

    def emit(self, event):
        self.events.append(event)


def build(tmp_path, *, clock=lambda: NOW, monotonic=None, **overrides):
    values = {
        "registry_db_path": str(tmp_path / "registry.sqlite"),
        "checkpoint_db_path": str(tmp_path / "checkpoints.sqlite"),
        "slack_enabled": True, "slack_app_id": APP_ID, "slack_team_ids": (TEAM,),
        "slack_signing_secret": SECRET,
        "slack_links_path": str(tmp_path / "links.json"),
    }
    values.update(overrides)
    sink = Sink()
    app = create_app(Settings(**values), audit_sink=sink, slack_clock=clock,
                     slack_monotonic=monotonic,
                     investigators={"kubernetes": FakeInvestigator(crash_loop_finding())})
    return app, sink


@pytest.fixture
def made(tmp_path):
    apps = []

    def factory(**kwargs):
        app, sink = build(tmp_path, **kwargs)
        apps.append(app)
        return TestClient(app, raise_server_exceptions=False), sink

    yield factory
    for app in apps:
        app.state.runner.shutdown()


def document(**changes):
    value = {
        "type": "block_actions", "api_app_id": APP_ID,
        "team": {"id": TEAM}, "user": {"id": USER, "username": "someone"},
        "actions": [{"action_id": "adp_approve", "value": f"{INCIDENT}:{ACTION}"}],
        "response_url": "https://hooks.slack.com/actions/T012ABCDE/1/abc",
        "trigger_id": "ignored",
    }
    value.update(changes)
    return value


def form(value):
    text = value if isinstance(value, str) else json.dumps(value)
    return urllib.parse.urlencode({"payload": text}).encode()


def signed(body, *, secret=SECRET, timestamp=NOW):
    message = b"v0:" + str(timestamp).encode() + b":" + body
    digest = hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()
    return {"x-slack-request-timestamp": str(timestamp),
            "x-slack-signature": "v0=" + digest,
            "content-type": "application/x-www-form-urlencoded"}


def send(client, body, headers=None):
    return client.post(INTERACTIONS_PATH, content=body,
                       headers=signed(body) if headers is None else headers)


def reasons(sink):
    return [(e["event"], e.get("reason")) for e in sink.events]


# ---- mounting and startup ----


def test_the_route_does_not_exist_when_slack_is_disabled(made):
    client, _ = made(slack_enabled=False)
    assert send(client, form(document())).status_code == 404
    assert client.app.state.slack is None


def test_a_missing_secret_refuses_everything_and_logs_once(made, caplog):
    with caplog.at_level(logging.ERROR, logger="app.api"):
        client, sink = made(slack_signing_secret=None)
        body = form(document())
        for _ in range(2):
            assert send(client, body).status_code == 401
    assert caplog.text.count("without a signing secret") == 1
    assert reasons(sink) == [("authentication_failed", "no_secret")] * 2


def test_an_unset_links_path_is_logged_once_and_never_defaulted(made, caplog):
    with caplog.at_level(logging.ERROR, logger="app.api"):
        client, _ = made(slack_links_path=None)
        send(client, form(document()))
    assert client.app.state.slack.links is None
    assert caplog.text.count("without a link file") == 1
    assert SECRET not in repr(client.app.state.slack)


# ---- authentication ----


@pytest.mark.parametrize("headers, reason", [
    (lambda b: signed(b, secret="wrong"), "signature_mismatch"),
    (lambda b: signed(b, timestamp=NOW - 301), "timestamp_skew"),
    (lambda b: {}, "missing_header"),
])
def test_an_unauthentic_request_is_401(made, headers, reason):
    client, sink = made()
    body = form(document())
    response = send(client, body, headers(body))
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthorized"
    assert reasons(sink) == [("authentication_failed", reason)]


def test_the_signature_covers_the_exact_bytes(made):
    client, _ = made()
    body = form(document())
    assert send(client, body + b" ", signed(body)).status_code == 401


@pytest.mark.parametrize("name, reason", [
    ("x-slack-signature", "bad_signature"),
    ("x-slack-request-timestamp", "bad_timestamp"),
])
def test_a_repeated_signature_header_is_refused(made, name, reason):
    client, sink = made()
    body = form(document())
    good = signed(body)
    response = client.post(INTERACTIONS_PATH, content=body,
                           headers=[*good.items(), (name, good[name])])
    assert response.status_code == 401
    assert reasons(sink) == [("authentication_failed", reason)]


def test_a_valid_request_is_never_throttled_by_the_failure_bucket(made):
    client, _ = made(rate_limit_auth_failures_per_minute=1)
    body = form(document())
    bad = signed(body, secret="wrong")
    assert [send(client, body, bad).status_code for _ in range(2)] == [401, 429]
    assert send(client, body).status_code == 200


# ---- replay ----


def test_the_same_signed_request_is_processed_once(made):
    client, sink = made()
    body = form(document(type="other"))
    for _ in range(2):
        assert send(client, body).status_code == 200
    assert reasons(sink) == [("slack_interaction_rejected", "bad_payload"),
                             ("slack_interaction_rejected", "replay")]


def test_an_unverified_request_never_enters_the_replay_cache(made):
    client, _ = made()
    body = form(document())
    send(client, body, signed(body, secret="wrong"))
    assert len(client.app.state.slack.replay) == 0


def test_a_replay_is_remembered_for_the_whole_window_either_side(made):
    wall, mono = [NOW], [0.0]
    client, sink = made(clock=lambda: wall[0], monotonic=lambda: mono[0])
    body = form(document(type="other"))
    headers = signed(body, timestamp=NOW + 300)  # server clock 300 s behind
    send(client, body, headers)
    wall[0], mono[0] = NOW + 600, 600.0  # still inside the signature window
    assert send(client, body, headers).status_code == 200
    assert reasons(sink)[-1] == ("slack_interaction_rejected", "replay")


# ---- validation ----


BAD = {
    "type": document(type="view_submission"),
    "no_app": document(api_app_id=None),
    "team": document(team=None),
    "user": document(user={"id": "someone"}),
    "no_actions": document(actions=[]),
    "two_actions": document(actions=document()["actions"] * 2),
    "action": document(actions=[{"action_id": "other", "value": f"{INCIDENT}:{ACTION}"}]),
    "value": document(actions=[{"action_id": "adp_approve", "value": "x:y"}]),
    "url": document(response_url="https://example.com/actions/a"),
    "not_object": "[1]",
    "not_json": "{",
    "duplicate": '{"type": "block_actions", "type": "block_actions"}',
    "nan": '{"a": NaN}',
    "deep": "[" * 20_000,
}


@pytest.mark.parametrize("value", BAD.values(), ids=BAD.keys())
def test_an_invalid_payload_is_acknowledged_and_audited(made, value):
    client, sink = made()
    response = send(client, form(value))
    assert (response.status_code, response.content) == (200, b"")
    assert reasons(sink) == [("slack_interaction_rejected", "bad_payload")]
    assert "via" not in sink.events[0]


@pytest.mark.parametrize("body", [
    b"", b"other=1", b"payload={}&payload={}", b"payload={}&x=1", b"payload=%ff", b"\xff",
])
def test_a_body_that_is_not_one_payload_field_is_bad(made, body):
    client, sink = made()
    assert send(client, body).status_code == 200
    assert reasons(sink) == [("slack_interaction_rejected", "bad_payload")]


@pytest.mark.parametrize("changes, reason", [
    ({"api_app_id": "A999ZZZZZ"}, "wrong_app"),
    ({"team": {"id": "T999ZZZZZ"}}, "wrong_workspace"),
])
def test_another_app_or_workspace_is_refused(made, changes, reason):
    client, sink = made()
    assert send(client, form(document(**changes))).status_code == 200
    assert reasons(sink) == [("slack_interaction_rejected", reason)]


@pytest.mark.parametrize("button, approve", [("adp_approve", True), ("adp_reject", False)])
def test_a_valid_interaction_sets_identity_and_decides_nothing(
        made, monkeypatch, button, approve):
    identities, parsed, decisions = [], [], []
    real_parse = interactions.parse_interaction

    def parse(*args, **kwargs):
        parsed.append(real_parse(*args, **kwargs))
        return parsed[-1]

    monkeypatch.setattr(interactions, "parse_interaction", parse)
    monkeypatch.setattr(interactions, "set_slack_identity",
                        lambda request, team, user: identities.append((team, user)))
    monkeypatch.setattr(routes_decisions, "submit_decision",
                        lambda *a, **k: decisions.append(a))
    client, sink = made()
    actions = [{"action_id": button, "value": f"{INCIDENT}:{ACTION}"}]
    response = send(client, form(document(actions=actions)))
    assert (response.status_code, response.content) == (200, b"")
    assert identities == [(TEAM, USER)]
    [found] = parsed
    assert (found.approve, found.incident_id, found.action_id) == (approve, INCIDENT, ACTION)
    assert decisions == [] and sink.events == []


# ---- containment ----


def test_an_internal_failure_after_verification_is_still_200(made, monkeypatch, caplog):
    def boom(*args, **kwargs):
        raise RuntimeError("secret-internal-detail")

    monkeypatch.setattr(interactions, "parse_interaction", boom)
    client, sink = made()
    with caplog.at_level(logging.ERROR, logger="app.api"):
        response = send(client, form(document()))
    assert (response.status_code, response.content) == (200, b"")
    assert reasons(sink) == [("request_failed", None)]
    assert "secret-internal-detail" not in caplog.text


def test_a_streamed_oversized_body_is_still_413(made):
    client, _ = made(slack_max_body_bytes=1_024)
    response = client.post(INTERACTIONS_PATH, content=iter([b"x" * 600, b"x" * 600]))
    assert response.status_code == 413
