import json
import logging
import re
import threading

import pytest

import app.supervisor.graph as graph_module
from app.api import audit, decisions
from app.api.audit import FIELDS, MAX_TEXT, UNROUTED, LoggingAuditSink
from app.test_api_audit_support import BrokenSink, ListSink, build, client_at
from app.test_api_support import as_user, create_body, shutdown, wait_for


@pytest.fixture
def made(tmp_path):
    made = []

    def make(**kw):
        result = build(tmp_path / f"app{len(made)}", **kw)
        made.append(result[0])
        return result

    yield make
    for app in made:
        shutdown(app)


def ready(client, approvers=("bob", "carol"), user="alice"):
    incident_id = client.post("/incidents", json=create_body(approvers=list(approvers)),
                              headers=as_user(user)).json()["incident_id"]
    view = wait_for(client, user, incident_id, {"awaiting_approval"})
    return incident_id, view["proposed_action"]["action_id"]


def decide(client, incident_id, user="bob", **body):
    return client.post(f"/incidents/{incident_id}/decision", json=body, headers=as_user(user))


def only_event(sink, response):
    events = sink.for_request(response.headers["x-request-id"])
    assert len(events) == 1, events
    return events[0]


# ---- the request id ----


def test_every_response_carries_a_server_made_request_id(made):
    app, _, _ = made(max_body_bytes=2048)
    client = client_at(app)

    @app.get("/_t/boom")
    def boom():
        raise RuntimeError("unexpected")

    responses = [
        client.get("/health"),
        client.get("/nope"),
        client.get("/incidents"),
        client.get("/incidents", headers=as_user("alice")),
        client.post("/incidents", content=b"x" * 5000, headers=as_user("alice")),
        client.post("/health"),
        client.get("/_t/boom"),          # answered from outside the middleware stack
    ]
    assert [r.status_code for r in responses] == [200, 404, 401, 200, 413, 405, 500]
    ids = [r.headers["x-request-id"] for r in responses]
    assert all(re.fullmatch(r"[0-9a-f]{32}", i) for i in ids)
    assert len(set(ids)) == len(ids)


def test_an_id_sent_by_the_caller_is_never_used(made):
    app, sink, _ = made()
    client = client_at(app)
    response = client.get("/incidents", headers={"x-request-id": "forged-id\nFAKE EVENT"})
    assert response.headers["x-request-id"] != "forged-id\nFAKE EVENT"
    assert re.fullmatch(r"[0-9a-f]{32}", response.headers["x-request-id"])
    assert "forged-id" not in json.dumps(sink.events)


def test_the_id_in_the_audit_log_is_the_id_in_the_response(made):
    app, sink, _ = made()
    response = client_at(app).get("/incidents")
    assert only_event(sink, response)["request_id"] == response.headers["x-request-id"]


# ---- what an event contains ----


def test_an_event_has_the_expected_shape(made):
    app, sink, _ = made()
    response = client_at(app, "203.0.113.7").get("/incidents", headers={"x-test-principal": "ghost"})
    event = only_event(sink, response)
    assert set(event) == {"ts", "event", "request_id", "client", "principal", "method", "route", "status", "code"}
    assert event["event"] == "authentication_failed"
    assert (event["status"], event["code"]) == (401, "unauthorized")
    assert event["client"] == "203.0.113.7" and event["principal"] is None
    assert event["method"] == "GET" and event["route"] == "/incidents"
    assert event["ts"].endswith("+00:00")


def test_the_principal_is_recorded_once_it_is_known(made):
    app, sink, _ = made(rate_limit_principal_per_minute=1)
    client = client_at(app)
    client.get("/incidents", headers=as_user("alice"))
    response = client.get("/incidents", headers=as_user("alice"))
    event = only_event(sink, response)
    assert (event["event"], event["bucket"], event["principal"]) == ("rate_limited", "principal", "alice")


def test_ipv6_clients_are_recorded_by_prefix(made):
    app, sink, _ = made()
    response = client_at(app, "2001:db8:1:2:aaaa:bbbb:cccc:dddd").get("/incidents")
    assert only_event(sink, response)["client"] == "2001:db8:1:2::/64"


def test_the_route_is_the_template_never_the_url_or_the_query(made):
    app, sink, _ = made()
    client = client_at(app)
    ids = [
        client.get("/incidents/SECRET-ID-123/decision?token=sekret&x=1", headers=as_user("alice")),
        client.get("/incidents?limit=5&api_key=sekret", headers={"x-test-principal": "ghost"}),
        client.get("/totally/unknown/path?q=sekret"),
    ]
    events = [only_event(sink, r) for r in ids]
    assert [e["route"] for e in events] == ["/incidents/{incident_id}/decision", "/incidents", UNROUTED]
    assert "sekret" not in json.dumps(sink.events)
    assert "/totally" not in json.dumps(sink.events)


def test_the_incident_id_comes_from_the_path_parameter_and_is_bounded(made):
    app, sink, _ = made()
    client = client_at(app)
    response = client.get("/incidents/some-incident-id/audit", headers=as_user("alice"))
    assert only_event(sink, response)["incident_id"] == "some-incident-id"
    response = client.get("/incidents/" + "z" * 128 + "/audit", headers=as_user("alice"))
    assert len(only_event(sink, response)["incident_id"]) <= MAX_TEXT


def test_only_listed_fields_can_be_recorded(made):
    app, _, _ = made()
    from starlette.requests import Request

    request = Request({"type": "http", "method": "GET", "headers": [], "path": "/",
                       "app": app, "state": {}})
    with pytest.raises(ValueError, match="Not an audit field"):
        audit.build_event(request, "x", body="the request body")
    with pytest.raises(ValueError):
        audit.build_event(request, "x", authorization="Bearer abc")
    assert "body" not in FIELDS and "authorization" not in FIELDS and "token" not in FIELDS


def test_values_are_short_scalars(made):
    app, _, _ = made()
    from starlette.requests import Request

    request = Request({"type": "http", "method": "GET", "headers": [], "path": "/",
                       "app": app, "state": {}})
    event = audit.build_event(request, "x", code="c" * 1000, reason={"a": ["b"]}, status=429, retry_after=None)
    assert len(event["code"]) == MAX_TEXT and isinstance(event["reason"], str)
    assert event["status"] == 429 and "retry_after" not in event


# ---- each rejection is recorded exactly once ----


def run_battery(app, client):
    """Requests that are each refused for a different reason."""
    app.state.runner  # noqa: B018
    incident_id, action_id = ready(client)
    creator_id, creator_action = ready(client, user="erin", approvers=("erin", "bob"))
    done_id, done_action = ready(client, approvers=("bob",))
    decide(client, done_id, user="bob", approved=True, action_id=done_action)   # now finished

    @app.get("/_t/boom")
    def boom():
        raise RuntimeError("secret /srv/internal detail")

    cases = {
        "authentication_failed": lambda: client.get("/incidents", headers={"x-test-principal": "ghost"}),
        "forbidden_role": lambda: client.post("/incidents", json=create_body(), headers=as_user("dave")),
        "forbidden_not_approver": lambda: decide(client, incident_id, user="alice", approved=True),
        "forbidden_creator": lambda: decide(client, creator_id, user="erin", approved=True,
                                            action_id=creator_action),
        "not_found_invisible": lambda: client.get(f"/incidents/{incident_id}", headers=as_user("mallory")),
        "not_found_path": lambda: client.get("/nope"),
        "method": lambda: client.post("/health"),
        "validation": lambda: client.post("/incidents", json={}, headers=as_user("alice")),
        "bad_environment": lambda: client.post("/incidents", json=create_body(environment="elsewhere"),
                                               headers=as_user("alice")),
        "unknown_key": lambda: decide(client, incident_id, approved=True, bogus=1),
        "body_too_large": lambda: client.post("/incidents", content=b"x" * 5000, headers=as_user("alice")),
        "bad_length": lambda: client.post("/incidents", content=b"{}",
                                          headers={**as_user("alice"), "content-length": "abc"}),
        "wrong_state": lambda: decide(client, done_id, user="bob", approved=True),
        "unexpected": lambda: client.get("/_t/boom"),
    }
    return cases


def test_each_kind_of_rejection_is_recorded_exactly_once(made):
    app, sink, _ = made(max_body_bytes=2048)
    client = client_at(app)
    cases = run_battery(app, client)
    expected = {
        "authentication_failed": "authentication_failed",
        "forbidden_role": "request_rejected",
        "forbidden_not_approver": "request_rejected",
        "forbidden_creator": "request_rejected",
        "not_found_invisible": "request_rejected",
        "not_found_path": "request_rejected",
        "method": "request_rejected",
        "validation": "request_rejected",
        "bad_environment": "request_rejected",
        "unknown_key": "request_rejected",
        "body_too_large": "request_rejected",
        "bad_length": "request_rejected",
        "wrong_state": "request_rejected",
        "unexpected": "request_failed",
    }
    for name, send in cases.items():
        before = len(sink.events)
        response = send()
        events = sink.for_request(response.headers["x-request-id"])
        assert [e["event"] for e in events] == [expected[name]], (name, events)
        assert len(sink.events) == before + 1, name


def test_the_reasons_for_each_rejection_are_a_fixed_vocabulary(made):
    app, sink, _ = made(max_body_bytes=2048)
    client = client_at(app)
    reasons = {}
    for name, send in run_battery(app, client).items():
        event = only_event(sink, send())
        reasons[name] = (event["status"], event["code"], event.get("reason"))
    assert reasons == {
        "authentication_failed": (401, "unauthorized", None),
        "forbidden_role": (403, "forbidden", "role_required"),
        "forbidden_not_approver": (403, "forbidden", "not_approver"),
        "forbidden_creator": (403, "forbidden", "creator_excluded"),
        "not_found_invisible": (404, "not_found", "not_visible_or_missing"),
        "not_found_path": (404, "not_found", None),
        "method": (405, "method_not_allowed", None),
        "validation": (422, "invalid_request", "validation"),
        "bad_environment": (422, "invalid_environment", None),
        "unknown_key": (422, "invalid_request", None),
        "body_too_large": (413, "payload_too_large", "body_limit"),
        "bad_length": (400, "invalid_content_length", "body_limit"),
        "wrong_state": (409, "not_awaiting_approval", None),
        "unexpected": (500, "internal_error", None),
    }


def test_a_rate_limit_is_recorded_once_by_the_limiter_not_again_by_the_error_handler(made):
    app, sink, _ = made(rate_limit_auth_failures_per_minute=1, rate_limit_principal_per_minute=1,
                        rate_limit_decision_per_minute=1)
    client = client_at(app)
    client.get("/incidents", headers={"x-test-principal": "ghost"})
    failure = client.get("/incidents", headers={"x-test-principal": "ghost"})
    event = only_event(sink, failure)
    assert (event["event"], event["bucket"], event["status"]) == ("rate_limited", "auth_failures", 429)
    assert event["retry_after"] >= 1

    client.get("/incidents", headers=as_user("carol"))
    principal = client.get("/incidents", headers=as_user("carol"))
    assert only_event(sink, principal)["bucket"] == "principal"
    assert not any(e["event"] == "request_rejected" and e.get("code") == "rate_limited" for e in sink.events)


def test_a_limited_decision_is_recorded_once(made):
    app, sink, _ = made(rate_limit_decision_per_minute=1)
    client = client_at(app)
    incident_id, action_id = ready(client)
    decide(client, incident_id, approved="yes", action_id=action_id)
    limited = decide(client, incident_id, approved="yes", action_id=action_id)
    event = only_event(sink, limited)
    assert (event["event"], event["bucket"]) == ("rate_limited", "decision")


def test_a_503_is_recorded_once(made):
    app, sink, _ = made(worker_count=1, queue_limit=0)
    client = client_at(app)
    ticket = app.state.runner.admit()                     # hold the only slot
    try:
        response = client.post("/incidents", json=create_body(), headers=as_user("alice"))
    finally:
        ticket.release()
    event = only_event(sink, response)
    assert (response.status_code, event["event"], event["code"], event["reason"]) == (
        503, "request_rejected", "server_busy", "no_capacity")


# ---- explicit events for what succeeded ----


def test_opening_an_incident_is_recorded(made):
    app, sink, _ = made()
    response = client_at(app).post("/incidents", json=create_body(description="SECRET description text"),
                                   headers=as_user("alice"))
    event = only_event(sink, response)
    assert event["event"] == "incident_created"
    assert event["incident_id"] == response.json()["incident_id"]
    assert (event["principal"], event["route"], event["run_state"]) == ("alice", "/incidents", "queued")
    assert "SECRET" not in json.dumps(event)


@pytest.mark.slow
def test_a_decision_outcome_is_recorded_for_every_way_it_can_end(made, monkeypatch):
    app, sink, _ = made()
    client = client_at(app)

    # applied
    incident_id, action_id = ready(client)
    applied = decide(client, incident_id, approved=True, action_id=action_id)
    event = only_event(sink, applied)
    assert (event["event"], event["decision"], event["run_state"], event["outcome"], event["principal"]) == (
        "decision_outcome", "applied", "finished", "action_executed_simulated", "bob")

    # rejected, attempts left
    incident_id, action_id = ready(client)
    rejected = decide(client, incident_id, approved="yes", action_id=action_id)
    event = only_event(sink, rejected)
    assert (event["decision"], event["code"], event["attempt"], event["attempts_remaining"]) == (
        "rejected", "approved_not_bool", 1, 4)

    # exhausted
    for _ in range(3):
        decide(client, incident_id, approved="yes", action_id=action_id)
    last = decide(client, incident_id, approved="yes", action_id=action_id)
    event = only_event(sink, last)
    assert (event["decision"], event["attempts_remaining"], event["outcome"]) == (
        "exhausted", 0, "approval_attempts_exhausted")

    # stale: the checkpoint is not waiting although the registry said it was
    incident_id, action_id = ready(client)
    decide(client, incident_id, approved=True, action_id=action_id)
    with app.state.registry._connect() as connection:
        connection.execute("UPDATE incidents SET run_state = 'awaiting_approval' WHERE incident_id = ?",
                           (incident_id,))
    stale = decide(client, incident_id, approved=True, action_id=action_id)
    event = only_event(sink, stale)
    assert (stale.status_code, event["event"], event["decision"]) == (409, "decision_outcome", "stale")

    # failed
    incident_id, action_id = ready(client)
    monkeypatch.setattr(decisions, "invoke_graph",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("secret /srv/path")))
    failed = decide(client, incident_id, approved=True, action_id=action_id)
    event = only_event(sink, failed)
    assert (failed.status_code, event["event"], event["decision"]) == (500, "decision_outcome", "failed")
    assert "/srv/path" not in json.dumps(sink.events)


@pytest.mark.slow
def test_a_decision_that_times_out_is_recorded(tmp_path, monkeypatch):
    app, sink, _ = build(tmp_path, decision_timeout_seconds=1)
    entered, release = threading.Event(), threading.Event()
    real = decisions.invoke_graph

    def slow(graph, graph_input, incident_id):
        entered.set()
        release.wait(20)
        return real(graph, graph_input, incident_id)

    try:
        client = client_at(app)
        incident_id, action_id = ready(client)
        monkeypatch.setattr(decisions, "invoke_graph", slow)
        response = decide(client, incident_id, approved=True, action_id=action_id)
        event = only_event(sink, response)
        assert (response.status_code, event["event"], event["decision"], event["run_state"]) == (
            202, "decision_outcome", "timeout", "deciding")
    finally:
        release.set()
        shutdown(app)


# ---- nothing secret gets in ----


def test_no_body_header_query_exception_or_token_is_ever_recorded(made):
    app, sink, _ = made(max_body_bytes=4096)
    client = client_at(app)
    secrets = ["BODY-SECRET-1", "adp_HEADERTOKEN" + "x" * 30, "QUERY-SECRET-2", "EXC-SECRET /srv/internal"]

    @app.get("/_t/boom")
    def boom():
        raise RuntimeError(secrets[3])

    incident_id, action_id = ready(client)
    headers = {**as_user("alice"), "authorization": f"Bearer {secrets[1]}", "cookie": "session=COOKIE-SECRET"}
    client.post("/incidents", json=create_body(description=secrets[0]), headers=headers)
    client.post("/incidents", json={"description": secrets[0], "zzz": secrets[0]}, headers=headers)
    client.get(f"/incidents?limit=5&key={secrets[2]}", headers=headers)
    client.get("/_t/boom", headers=headers)
    client.get("/incidents", headers={"authorization": f"Bearer {secrets[1]}"})
    decide(client, incident_id, approved=secrets[0], action_id=action_id)
    decide(client, incident_id, approved=True, action_id=action_id, reason=secrets[0])
    dumped = json.dumps(sink.events)
    for secret in secrets + ["COOKIE-SECRET"]:
        assert secret not in dumped
    for event in sink.events:
        assert set(event) <= FIELDS | {"ts", "event", "request_id", "client", "principal", "method", "route"}


# ---- the sink may fail, the API may not ----


def test_a_failing_sink_never_changes_an_answer_and_is_logged_as_an_error(made, caplog):
    app, _, _ = made(sink=BrokenSink())
    client = client_at(app)
    with caplog.at_level(logging.ERROR, logger="app.api"):
        assert client.get("/health").status_code == 200
        assert client.get("/incidents").status_code == 401
        assert client.get("/incidents", headers=as_user("alice")).status_code == 200
        assert client.get("/nope").status_code == 404
        refused = client.post("/incidents", json={}, headers=as_user("alice"))
        assert refused.status_code == 422
        incident_id, action_id = ready(client)
        view = decide(client, incident_id, approved=True, action_id=action_id)
        assert view.status_code == 200 and view.json()["execution"]["simulated"] is True
    assert "Audit sink failed" in caplog.text
    for response in (refused, view):
        assert "log store down" not in response.text and "/srv/secret" not in response.text


def test_a_failing_sink_does_not_touch_the_decision_or_the_checkpoint(made):
    app, _, _ = made(sink=BrokenSink())
    client = client_at(app)
    incident_id, action_id = ready(client)
    decide(client, incident_id, approved="yes", action_id=action_id)
    decide(client, incident_id, user="carol", approved=True, action_id=action_id)
    entries = client.get(f"/incidents/{incident_id}/audit", headers=as_user("alice")).json()["entries"]
    events = [e["event"] for e in entries]
    assert events.count("approval_attempt_rejected") == 1
    assert events.count("approval_granted") == 1 and events.count("execution_simulated") == 1


def test_a_failing_sink_does_not_turn_a_rejection_into_a_server_error(made):
    app, _, _ = made(sink=BrokenSink(), rate_limit_auth_failures_per_minute=1)
    client = client_at(app)
    codes = [client.get("/incidents", headers={"x-test-principal": "ghost"}).status_code for _ in range(3)]
    assert codes == [401, 429, 429]


# ---- the default sink ----


def test_the_default_sink_writes_one_json_line_per_event(made, caplog):
    app, _, _ = made(sink=LoggingAuditSink())
    client = client_at(app)
    with caplog.at_level(logging.INFO, logger="app.api.audit"):
        client.get("/incidents", headers={"x-test-principal": "ghost"})
        client.get("/incidents/x%0AFAKE-LINE%0A/audit", headers=as_user("alice"))
    lines = [r.getMessage() for r in caplog.records if r.name == "app.api.audit"]
    assert len(lines) == 2
    for line in lines:
        assert "\n" not in line and line.isascii()
        event = json.loads(line)
        assert event["event"] in ("authentication_failed", "request_rejected")
    assert json.loads(lines[1])["incident_id"] == "x\nFAKE-LINE\n"       # escaped, not a new line


def test_two_apps_do_not_share_an_audit_sink(tmp_path):
    first, first_sink, _ = build(tmp_path / "a")
    second, second_sink, _ = build(tmp_path / "b")
    try:
        client_at(first).get("/incidents")
        assert len(first_sink.events) == 1 and second_sink.events == []
    finally:
        shutdown(first)
        shutdown(second)
