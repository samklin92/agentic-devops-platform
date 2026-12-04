"""API-key authentication through the real application."""

import json
import logging
import threading

import pytest

from app.api import apikeys
from app.api.apikeys import ApiKeyAuthenticator, generate_token, hash_token
from app.api.main import create_app
from app.test_api_apikeys import Clock, KeyEnv
from app.test_api_support import create_body, make_client, make_settings, shutdown, wait_for
from app.test_supervisor_graph import FakeInvestigator, crash_loop_finding

PRINCIPALS = {
    "alice": {"roles": ["operator"]},
    "bob": {"roles": ["approver"]},
    "carol": {"roles": ["approver"]},
    "dave": {"roles": ["viewer"]},
    "erin": {"roles": ["operator", "approver"]},
}


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(apikeys, "RELOAD_INTERVAL_SECONDS", 0.0)
    keys = KeyEnv(tmp_path)
    keys.write(principals=PRINCIPALS, keys=[keys.key(n, n) for n in PRINCIPALS])
    return keys


@pytest.fixture
def app(tmp_path, env):
    application = create_app(
        make_settings(tmp_path, api_keys_path=str(env.path)),
        investigators={"kubernetes": FakeInvestigator(crash_loop_finding())},
    )
    yield application
    shutdown(application)


@pytest.fixture
def client(app):
    return make_client(app)


def auth(env, name):
    return {"Authorization": f"Bearer {env.token(name)}"}


def open_incident(client, env, user="alice", **overrides):
    response = client.post("/incidents", json=create_body(**overrides), headers=auth(env, user))
    assert response.status_code == 202, response.text
    return response.json()["incident_id"]


# ---- the key file drives the app ----


def test_a_valid_key_authenticates_and_roles_come_from_the_file(client, env):
    assert client.get("/incidents", headers=auth(env, "dave")).status_code == 200
    assert client.post("/incidents", json=create_body(), headers=auth(env, "dave")).status_code == 403
    assert client.post("/incidents", json=create_body(), headers=auth(env, "bob")).status_code == 403
    open_incident(client, env, "alice")
    open_incident(client, env, "erin", approvers=["carol"])


def test_the_whole_flow_works_with_real_keys(client, env):
    incident_id = open_incident(client, env, "alice", approvers=["bob"])
    view = wait_for_view(client, env, incident_id)
    assert view["created_by"] == "alice" and view["approvers"] == ["bob"]
    assert client.get(f"/incidents/{incident_id}", headers=auth(env, "bob")).status_code == 200
    assert client.get(f"/incidents/{incident_id}", headers=auth(env, "carol")).status_code == 404


def wait_for_view(client, env, incident_id):
    import time
    deadline = time.time() + 15
    while time.time() < deadline:
        view = client.get(f"/incidents/{incident_id}", headers=auth(env, "alice")).json()
        if view["run_state"] == "awaiting_approval":
            return view
        time.sleep(0.02)
    raise AssertionError("never reached the approval pause")


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": ""},
        {"Authorization": "Bearer"},
        {"Authorization": "Bearer nope"},
        {"Authorization": "Basic YWxpY2U6cGFzcw=="},
        {"X-Test-Principal": "alice"},
        {"Authorization": "Bearer " + generate_token()},
    ],
)
def test_anything_else_is_the_same_401(client, headers):
    response = client.get("/incidents", headers=headers)
    assert response.status_code == 401
    assert response.json() == {"error": {"code": "unauthorized", "message": "Authentication is required."}}
    assert response.headers["www-authenticate"] == "Bearer"


def test_a_token_is_never_echoed_or_logged(client, env, caplog):
    token = env.token("alice-never-listed")
    with caplog.at_level(logging.DEBUG):
        denied = client.get("/incidents", headers={"Authorization": f"Bearer {token}"})
        bad_body = client.post(
            "/incidents", json={"description": token * 3}, headers=auth(env, "alice"))
    assert token not in denied.text and token not in bad_body.text
    assert token not in caplog.text and hash_token(token) not in caplog.text


# ---- fail closed ----


def test_an_invalid_edit_locks_everyone_out_until_it_is_corrected(client, env, caplog):
    assert client.get("/incidents", headers=auth(env, "alice")).status_code == 200
    original = env.path.read_text()

    with caplog.at_level(logging.ERROR, logger="app.api"):
        env.write(raw="{ this is not json")
        for name in PRINCIPALS:
            assert client.get("/incidents", headers=auth(env, name)).status_code == 401
        assert client.post("/incidents", json=create_body(), headers=auth(env, "alice")).status_code == 401
    assert any("invalid_json" in r.getMessage() for r in caplog.records)
    assert env.token("alice") not in caplog.text

    env.write(raw=original)
    assert client.get("/incidents", headers=auth(env, "alice")).status_code == 200


def test_the_error_never_tells_a_caller_why(client, env):
    env.write(raw="{ broken")
    response = client.get("/incidents", headers=auth(env, "alice"))
    assert response.status_code == 401
    for word in ("json", "file", "key", "parse", "invalid"):
        assert word not in response.text.lower().replace("authentication", "")


def test_health_stays_up_while_authentication_is_denied(client, env):
    env.write(raw="garbage")
    assert client.get("/health").status_code == 200


def test_a_missing_file_denies_everyone(client, env):
    env.path.unlink()
    assert client.get("/incidents", headers=auth(env, "alice")).status_code == 401


def test_a_revoked_key_stops_working_at_once(client, env):
    assert client.get("/incidents", headers=auth(env, "dave")).status_code == 200
    env.write(principals=PRINCIPALS, keys=[env.key(n, n, disabled=(n == "dave")) for n in PRINCIPALS])
    assert client.get("/incidents", headers=auth(env, "dave")).status_code == 401
    assert client.get("/incidents", headers=auth(env, "alice")).status_code == 200


def test_rotation_adds_a_key_switches_the_client_then_disables_the_old_one(client, env):
    old = auth(env, "alice")
    env.write(principals=PRINCIPALS,
              keys=[env.key(n, n) for n in PRINCIPALS] + [env.key("alice-2", "alice")])
    new = auth(env, "alice-2")
    assert client.get("/incidents", headers=old).status_code == 200
    assert client.get("/incidents", headers=new).status_code == 200
    env.write(principals=PRINCIPALS,
              keys=[env.key(n, n, disabled=(n == "alice")) for n in PRINCIPALS] + [env.key("alice-2", "alice")])
    assert client.get("/incidents", headers=old).status_code == 401
    assert client.get("/incidents", headers=new).status_code == 200


# ---- approvers come from the file ----


def test_an_approver_whose_keys_are_all_disabled_cannot_be_assigned(client, env):
    env.write(principals=PRINCIPALS,
              keys=[env.key(n, n, disabled=(n == "bob")) for n in PRINCIPALS])
    refused = client.post("/incidents", json=create_body(approvers=["bob"]), headers=auth(env, "alice"))
    assert refused.status_code == 422
    assert refused.json()["error"]["code"] == "invalid_approvers"
    env.write(principals=PRINCIPALS, keys=[env.key(n, n) for n in PRINCIPALS])
    assert client.post("/incidents", json=create_body(approvers=["bob"]), headers=auth(env, "alice")).status_code == 202


def test_an_expired_key_removes_an_approver_without_a_reload(tmp_path, env):
    clock = Clock()
    env.write(principals=PRINCIPALS,
              keys=[env.key(n, n, **({"expires_at": "2026-12-02T00:00:00Z"} if n == "bob" else {}))
                    for n in PRINCIPALS])
    authenticator = ApiKeyAuthenticator(env.path, clock=clock, interval=10_000)
    application = create_app(
        make_settings(tmp_path / "x", api_keys_path=str(env.path)),
        investigators={"kubernetes": FakeInvestigator(crash_loop_finding())},
        authenticator=authenticator,
    )
    try:
        client = make_client(application)
        body = create_body(approvers=["bob", "carol"])
        assert client.post("/incidents", json=body, headers=auth(env, "alice")).status_code == 202
        clock.advance(days=2)
        body = create_body(approvers=["bob"])
        assert client.post("/incidents", json=body, headers=auth(env, "alice")).status_code == 422
        # bob's own key has expired too.
        assert client.get("/incidents", headers=auth(env, "bob")).status_code == 401
    finally:
        shutdown(application)


# ---- wiring ----


def test_without_a_key_path_nobody_can_authenticate(tmp_path):
    application = create_app(
        make_settings(tmp_path),
        investigators={"kubernetes": FakeInvestigator(crash_loop_finding())},
    )
    try:
        client = make_client(application)
        assert client.get("/incidents", headers={"Authorization": "Bearer " + generate_token()}).status_code == 401
        assert client.get("/health").status_code == 200
    finally:
        shutdown(application)


def test_an_explicit_authenticator_wins_over_the_key_path(tmp_path, env):
    class Fixed:
        def authenticate(self, request):
            from app.api.auth import Principal
            return Principal("fixed", {"viewer"})

        def known_approvers(self):
            return frozenset()

    application = create_app(
        make_settings(tmp_path / "y", api_keys_path=str(env.path)),
        investigators={"kubernetes": FakeInvestigator(crash_loop_finding())},
        authenticator=Fixed(),
    )
    try:
        assert make_client(application).get("/incidents").status_code == 200
    finally:
        shutdown(application)


def test_an_invalid_file_at_startup_still_starts_the_app_denied(tmp_path, caplog):
    bad = tmp_path / "keys.json"
    bad.write_text("nope")
    with caplog.at_level(logging.ERROR, logger="app.api"):
        application = create_app(
            make_settings(tmp_path, api_keys_path=str(bad)),
            investigators={"kubernetes": FakeInvestigator(crash_loop_finding())},
        )
    try:
        assert "invalid_json" in caplog.text
        client = make_client(application)
        assert client.get("/health").status_code == 200
        assert client.get("/incidents", headers={"Authorization": "Bearer " + generate_token()}).status_code == 401
    finally:
        shutdown(application)


@pytest.mark.slow
def test_concurrent_requests_during_reloads_never_get_a_wrong_answer(client, env):
    good = env.path.read_text()
    stop = threading.Event()
    problems = []

    def writer():
        flip = 0
        while not stop.is_set():
            env.path.write_text(good if flip % 2 == 0 else "{ half a file")
            flip += 1

    def reader():
        for _ in range(60):
            status = client.get("/incidents", headers=auth(env, "alice")).status_code
            if status not in (200, 401):
                problems.append(status)

    w = threading.Thread(target=writer)
    readers = [threading.Thread(target=reader) for _ in range(4)]
    w.start()
    [t.start() for t in readers]
    [t.join() for t in readers]
    stop.set()
    w.join()
    assert problems == []
