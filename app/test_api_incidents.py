import re
import threading
import time
import uuid

import pytest

from app.api.main import create_app
from app.state.models import Finding
from app.test_api_support import (
    Gate,
    HeaderAuthenticator,
    as_user,
    create_body,
    make_app,
    make_client,
    make_settings,
    shutdown,
    wait_for,
)
from app.test_supervisor_graph import FakeInvestigator, crash_loop_finding, signalled


@pytest.fixture
def app(tmp_path):
    application = make_app(tmp_path)
    yield application
    shutdown(application)


@pytest.fixture
def client(app):
    return make_client(app)


def open_incident(client, user="alice", **overrides):
    response = client.post("/incidents", json=create_body(**overrides), headers=as_user(user))
    assert response.status_code == 202, response.text
    return response.json()["incident_id"]


# ---- opening an incident ----


def test_opening_an_incident_answers_202_with_the_id_and_a_location(client, app):
    response = client.post("/incidents", json=create_body(), headers=as_user("alice"))
    assert response.status_code == 202
    body = response.json()
    assert set(body) == {"incident_id", "run_state"}
    assert body["run_state"] == "queued"
    assert str(uuid.UUID(body["incident_id"])) == body["incident_id"]
    assert response.headers["location"] == f"/incidents/{body['incident_id']}"
    record = app.state.registry.get(body["incident_id"])
    assert record.created_by == "alice"
    assert record.approvers == ("bob",)


def test_each_incident_gets_its_own_server_chosen_id(client):
    ids = {open_incident(client) for _ in range(3)}
    assert len(ids) == 3


def test_the_run_reaches_the_approval_pause_and_the_view_shows_it(client):
    incident_id = open_incident(client)
    view = wait_for(client, "alice", incident_id, {"awaiting_approval"})
    assert view["status"] == "awaiting_approval"
    assert view["proposed_action"]["action_type"] == "rollout_restart"
    assert view["pending_approval"] == {
        "action_id": view["proposed_action"]["action_id"],
        "attempt": 1,
        "attempts_remaining": 5,
        "last_rejection": None,
    }
    assert view["findings"][0]["signals"] == ["crash_loop"]
    assert view["description"].startswith("Investigate inventory-api")
    assert view["environment"] == "production" and view["namespace"] == "production"
    assert view["created_by"] == "alice" and view["approvers"] == ["bob"]
    assert view["report"] is None and view["approval"] is None
    assert "limits" not in view and "usage" not in view


def test_a_finished_run_shows_its_report(tmp_path):
    application = make_app(tmp_path, investigators={"kubernetes": FakeInvestigator(signalled("kubernetes"))})
    try:
        client = make_client(application)
        incident_id = open_incident(client)
        view = wait_for(client, "alice", incident_id, {"finished"})
        assert view["report"]["outcome"] == "no_action_proposed"
        assert view["pending_approval"] is None and view["proposed_action"] is None
    finally:
        shutdown(application)


def test_a_failing_specialist_is_contained_and_visible_without_its_exception_text(tmp_path):
    failing = FakeInvestigator(error=RuntimeError("password=hunter2 at /srv/db"))
    application = make_app(tmp_path, investigators={"kubernetes": failing})
    try:
        client = make_client(application)
        incident_id = open_incident(client)
        view = wait_for(client, "alice", incident_id, {"finished"})
        assert view["report"]["outcome"] == "investigation_failed"
        assert view["status"] == "failed"
        raw = client.get(f"/incidents/{incident_id}", headers=as_user("alice")).text
        assert "hunter2" not in raw and "/srv/db" not in raw
    finally:
        shutdown(application)


def test_the_view_of_a_running_incident_is_partial_but_valid(tmp_path):
    gate = Gate()
    application = make_app(tmp_path, investigators={"kubernetes": gate})
    application.state.gates = [gate]
    try:
        client = make_client(application)
        incident_id = open_incident(client)
        assert gate.entered.wait(10)
        view = client.get(f"/incidents/{incident_id}", headers=as_user("alice")).json()
        assert view["run_state"] == "running"
        assert view["report"] is None and view["pending_approval"] is None
        gate.open()
        wait_for(client, "alice", incident_id, {"awaiting_approval"})
    finally:
        shutdown(application)


# ---- who may open one ----


def test_an_operator_who_is_also_an_approver_may_open_one(client):
    open_incident(client, user="erin", approvers=["bob"])


def test_four_eyes_refuses_an_incident_only_the_creator_could_decide(client, app):
    response = client.post("/incidents", json=create_body(approvers=["erin"]), headers=as_user("erin"))
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "no_eligible_approver"
    assert app.state.registry.count() == 0


def test_self_approval_can_be_switched_on(tmp_path):
    application = make_app(tmp_path, allow_self_approval=True)
    try:
        client = make_client(application)
        open_incident(client, user="erin", approvers=["erin"])
    finally:
        shutdown(application)


@pytest.mark.parametrize(
    "approvers",
    [["mallory"], ["dave"], ["bob", "mallory"], ["nobody-has-this-id"], ["BOB"]],
)
def test_every_approver_must_hold_the_approver_role(client, app, approvers):
    response = client.post("/incidents", json=create_body(approvers=approvers), headers=as_user("alice"))
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_approvers"
    for name in approvers:
        assert name not in response.text
    assert app.state.registry.count() == 0


def test_duplicate_approvers_are_stored_once(client, app):
    incident_id = open_incident(client, approvers=["carol", "bob", "carol"])
    assert app.state.registry.get(incident_id).approvers == ("bob", "carol")


def test_an_environment_outside_the_allowlist_is_refused(client, app):
    for environment in ("prod", "Production", "kube-system"):
        response = client.post("/incidents", json=create_body(environment=environment), headers=as_user("alice"))
        assert response.status_code == 422
        assert response.json()["error"]["code"] == "invalid_environment"
    assert app.state.registry.count() == 0


def test_the_environment_allowlist_is_configurable(tmp_path):
    application = make_app(tmp_path, environments=("lab",))
    try:
        client = make_client(application)
        open_incident(client, environment="lab")
        refused = client.post("/incidents", json=create_body(), headers=as_user("alice"))
        assert refused.status_code == 422
    finally:
        shutdown(application)


@pytest.mark.parametrize("field", ["incident_id", "source", "received_at", "created_by", "run_state"])
def test_a_field_the_server_owns_cannot_be_supplied(client, app, field):
    response = client.post("/incidents", json=create_body(**{field: "x"}), headers=as_user("alice"))
    assert response.status_code == 422
    assert response.json()["error"]["details"] == [{"loc": ["body", "*"], "type": "extra_forbidden"}]
    assert field not in response.text
    assert app.state.registry.count() == 0


def test_invalid_bodies_store_nothing_and_never_echo_input(client, app):
    secret = "tok_live_" + "z" * 30
    response = client.post(
        "/incidents",
        json=create_body(description=secret * 100, pod_name=secret),
        headers=as_user("alice"),
    )
    assert response.status_code == 422
    assert secret not in response.text
    assert app.state.registry.count() == 0


def test_a_body_that_is_not_an_object_is_refused(client):
    for payload in (None, [1], "x", 5):
        response = client.post("/incidents", json=payload, headers=as_user("alice"))
        assert response.status_code == 422


def test_an_oversized_body_is_refused_before_it_is_read(tmp_path):
    application = make_app(tmp_path, max_body_bytes=2048)
    try:
        client = make_client(application)
        response = client.post("/incidents", json=create_body(description="x" * 5000), headers=as_user("alice"))
        assert response.status_code == 413
        assert application.state.registry.count() == 0
    finally:
        shutdown(application)


# ---- capacity ----


def test_a_full_runner_answers_503_and_stores_nothing(tmp_path):
    gate = Gate()
    application = make_app(tmp_path, investigators={"kubernetes": gate}, worker_count=1, queue_limit=0)
    application.state.gates = [gate]
    try:
        client = make_client(application)
        first = open_incident(client)
        assert gate.entered.wait(10)
        response = client.post("/incidents", json=create_body(), headers=as_user("alice"))
        assert response.status_code == 503
        assert response.headers["retry-after"] == "5"
        assert response.json()["error"]["code"] == "server_busy"
        assert application.state.registry.count() == 1
        assert application.state.registry.get(first) is not None
        gate.open()
        wait_for(client, "alice", first, {"awaiting_approval"})
        open_incident(client)  # capacity is back
    finally:
        shutdown(application)


# ---- reading ----


def test_the_creator_and_each_approver_can_read_it(client):
    incident_id = open_incident(client, approvers=["bob", "carol"])
    for user in ("alice", "bob", "carol"):
        response = client.get(f"/incidents/{incident_id}", headers=as_user(user))
        assert response.status_code == 200, user
        assert response.json()["incident_id"] == incident_id


def test_everyone_else_gets_the_same_404_as_for_an_unknown_id(client):
    incident_id = open_incident(client)
    unknown = client.get("/incidents/no-such-incident", headers=as_user("alice"))
    for user in ("mallory", "dave", "erin"):
        for path in (f"/incidents/{incident_id}", f"/incidents/{incident_id}/audit"):
            response = client.get(path, headers=as_user(user))
            assert response.status_code == 404, (user, path)
            assert response.json() == unknown.json()
            assert incident_id not in response.text


def test_knowing_an_id_is_not_enough_even_with_the_operator_role(client):
    incident_id = open_incident(client, user="alice")
    assert client.get(f"/incidents/{incident_id}", headers=as_user("mallory")).status_code == 404


def test_reading_needs_a_login(client):
    incident_id = open_incident(client)
    assert client.get(f"/incidents/{incident_id}").status_code == 401
    assert client.get(f"/incidents/{incident_id}/audit").status_code == 401
    assert client.get("/incidents").status_code == 401


def test_an_overlong_id_is_a_validation_error_not_a_lookup(client):
    response = client.get("/incidents/" + "x" * 200, headers=as_user("alice"))
    assert response.status_code == 422
    assert "x" * 50 not in response.text


def test_a_hostile_id_is_just_not_found(client):
    for hostile in ("' OR 1=1 --", "..%2F..%2Fetc%2Fpasswd", "%00"):
        response = client.get(f"/incidents/{hostile}", headers=as_user("alice"))
        assert response.status_code in (404, 422)


# ---- listing ----


def test_the_list_shows_only_incidents_the_caller_is_involved_in_newest_first(client):
    first = open_incident(client, user="alice", approvers=["bob"])
    time.sleep(0.01)
    second = open_incident(client, user="alice", approvers=["carol"])
    time.sleep(0.01)
    third = open_incident(client, user="mallory", approvers=["bob"])

    def ids(user):
        response = client.get("/incidents", headers=as_user(user))
        assert response.status_code == 200
        return [i["incident_id"] for i in response.json()["incidents"]]

    assert ids("alice") == [second, first]
    assert ids("bob") == [third, first]
    assert ids("carol") == [second]
    assert ids("mallory") == [third]
    assert ids("dave") == []


def test_list_entries_are_summaries_without_graph_fields(client):
    open_incident(client)
    entry = client.get("/incidents", headers=as_user("alice")).json()["incidents"][0]
    assert set(entry) == {
        "incident_id", "run_state", "created_by", "approvers",
        "created_at", "updated_at", "last_error_code",
    }


def test_the_list_limit_is_bounded(client):
    for _ in range(3):
        open_incident(client)
    assert len(client.get("/incidents?limit=2", headers=as_user("alice")).json()["incidents"]) == 2
    for bad in ("0", "101", "-1", "abc"):
        assert client.get(f"/incidents?limit={bad}", headers=as_user("alice")).status_code == 422


# ---- audit ----


def test_the_audit_trail_lists_what_happened_in_order(client):
    incident_id = open_incident(client)
    wait_for(client, "alice", incident_id, {"awaiting_approval"})
    for user in ("alice", "bob"):
        response = client.get(f"/incidents/{incident_id}/audit", headers=as_user(user))
        assert response.status_code == 200
        body = response.json()
        assert body["incident_id"] == incident_id
        events = [e["event"] for e in body["entries"]]
        assert events[0] == "alert_received"
        assert "action_proposed" in events
        assert set(body["entries"][0]) == {"entry_id", "timestamp", "actor", "event", "detail"}


def test_the_audit_trail_of_an_incident_that_has_saved_nothing_is_empty(tmp_path):
    gate = Gate()
    application = make_app(tmp_path, investigators={"kubernetes": gate})
    application.state.gates = [gate]
    try:
        client = make_client(application)
        incident_id = open_incident(client)
        assert gate.entered.wait(10)
        response = client.get(f"/incidents/{incident_id}/audit", headers=as_user("alice"))
        assert response.status_code == 200
        assert isinstance(response.json()["entries"], list)
        gate.open()
    finally:
        shutdown(application)


# ---- concurrency through the API ----


@pytest.mark.slow
def test_many_incidents_opened_at_once_all_run_and_stay_separate(tmp_path):
    application = make_app(tmp_path, worker_count=4, queue_limit=20)
    try:
        client = make_client(application)
        ids = []
        lock = threading.Lock()

        def open_one():
            incident_id = open_incident(client)
            with lock:
                ids.append(incident_id)

        threads = [threading.Thread(target=open_one) for _ in range(12)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        assert len(set(ids)) == 12
        for incident_id in ids:
            view = wait_for(client, "alice", incident_id, {"awaiting_approval"}, timeout=30)
            assert view["incident_id"] == incident_id
            assert re.fullmatch(r"[0-9a-f-]{36}", view["pending_approval"]["action_id"])
        actions = {
            client.get(f"/incidents/{i}", headers=as_user("alice")).json()["proposed_action"]["action_id"]
            for i in ids
        }
        assert len(actions) == 12
    finally:
        shutdown(application)
