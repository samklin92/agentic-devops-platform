import logging
import threading
import time
from typing import Any

import pytest
from fastapi import Request
from fastapi.testclient import TestClient
from pydantic import BaseModel, ConfigDict, Field

from app.api.intake import accept_job
from app.api.main import create_app
from app.api.registry import SqliteIncidentRegistry
from app.api.runner import BoundedRunner
from app.api.settings import Settings
from app.test_supervisor_graph import FakeInvestigator, crash_loop_finding


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(max_length=10)
    count: int = 0


def make_settings(tmp_path, **overrides) -> Settings:
    values = {
        "registry_db_path": str(tmp_path / "registry.sqlite"),
        "checkpoint_db_path": str(tmp_path / "checkpoints.sqlite"),
        "worker_count": 1,
        "queue_limit": 1,
        "max_body_bytes": 2_048,
    }
    values.update(overrides)
    return Settings(**values)


FAKES = {"kubernetes": FakeInvestigator(crash_loop_finding())}


def build(tmp_path, **overrides):
    """An app with a few test-only routes that exercise the shared machinery."""
    app = create_app(make_settings(tmp_path, **overrides), investigators=FAKES)
    seen: list[Any] = []

    @app.post("/_t/strict")
    def strict(body: Strict):
        return {"ok": True}

    @app.post("/_t/object")
    def obj(body: dict[str, Any]):
        seen.append(body)
        return {"keys": sorted(body)}

    @app.get("/_t/boom")
    def boom():
        raise RuntimeError("secret-internal-detail /srv/db password=hunter2")

    @app.post("/_t/accept/{incident_id}")
    def accept(incident_id: str, request: Request):
        accept_job(
            request.app.state.runner,
            request.app.state.registry,
            incident_id=incident_id,
            created_by="alice",
            approvers=[],
            job=request.app.state.gate.wait,
        )
        return {"accepted": incident_id}

    app.state.gate = threading.Event()
    app.state.seen = seen
    return app


@pytest.fixture
def app(tmp_path):
    application = build(tmp_path)
    yield application
    application.state.gate.set()
    application.state.runner.shutdown()


@pytest.fixture
def client(app):
    return TestClient(app, raise_server_exceptions=False)


# ---- health and docs ----


def test_health_needs_no_credentials_and_reveals_nothing_else(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json"])
def test_interactive_docs_and_the_schema_are_off_by_default(client, path):
    response = client.get(path)
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"


def test_docs_can_be_switched_on(tmp_path):
    application = build(tmp_path, expose_docs=True)
    try:
        assert TestClient(application).get("/openapi.json").status_code == 200
    finally:
        application.state.runner.shutdown()


# ---- one error format ----


def test_an_unknown_path_uses_the_error_format(client):
    response = client.get("/nope")
    assert response.status_code == 404
    assert response.json() == {"error": {"code": "not_found", "message": "Not Found"}}


def test_a_wrong_method_keeps_the_allow_header(client):
    response = client.post("/health")
    assert response.status_code == 405
    assert response.json()["error"]["code"] == "method_not_allowed"
    assert "GET" in response.headers["allow"]


def test_validation_errors_give_location_and_type_only(client):
    response = client.post("/_t/strict", json={"name": "x" * 50, "count": "many"})
    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "invalid_request"
    assert {"loc": ["body", "name"], "type": "string_too_long"} in error["details"]
    assert {"loc": ["body", "count"], "type": "int_parsing"} in error["details"]
    assert set(error) == {"code", "message", "details"}
    for detail in error["details"]:
        assert set(detail) == {"loc", "type"}


def test_validation_errors_never_echo_what_the_caller_sent(client):
    hostile_key = "<script>alert('xss')</script>"
    secret = "s3cret-" + "x" * 40
    response = client.post(
        "/_t/strict", json={"name": secret, "count": secret, hostile_key: secret}
    )
    assert response.status_code == 422
    assert secret not in response.text
    assert "script" not in response.text
    assert "alert" not in response.text
    assert {"loc": ["body", "*"], "type": "extra_forbidden"} in response.json()["error"]["details"]


def test_an_unknown_field_that_looks_like_a_real_name_is_not_echoed_either(client):
    # Shaped like a legitimate field name, so only the extra-field rule can hide it.
    response = client.post("/_t/strict", json={"name": "ok", "admin_password_hint": 1})
    assert response.status_code == 422
    assert "admin_password_hint" not in response.text
    assert response.json()["error"]["details"] == [
        {"loc": ["body", "*"], "type": "extra_forbidden"}
    ]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"content": "null", "headers": {"content-type": "application/json"}},
        {"json": [1, 2, 3]},
        {"json": "approved"},
        {"json": 7},
        {"content": "", "headers": {"content-type": "application/json"}},
        {"content": "{not json", "headers": {"content-type": "application/json"}},
    ],
)
def test_a_body_that_is_not_a_json_object_is_refused_and_not_echoed(client, app, kwargs):
    response = client.post("/_t/object", **kwargs)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_request"
    assert "not json" not in response.text
    assert app.state.seen == []


def test_any_json_object_reaches_the_route_untouched(client, app):
    payload = {"approved": "yes", "action_id": 7, "weird": [None, {"a": 1}]}
    response = client.post("/_t/object", json=payload)
    assert response.status_code == 200
    assert app.state.seen == [payload]


def test_an_unexpected_failure_is_logged_in_full_and_answered_generically(client, caplog):
    with caplog.at_level(logging.ERROR, logger="app.api"):
        response = client.get("/_t/boom")
    assert response.status_code == 500
    assert response.json() == {
        "error": {
            "code": "internal_error",
            "message": "The server could not complete the request.",
        }
    }
    assert "hunter2" not in response.text
    assert "secret-internal-detail" not in response.text
    assert "hunter2" in caplog.text


# ---- body limit ----


def test_a_declared_size_over_the_limit_is_refused_before_the_route_runs(client, app):
    response = client.post("/_t/object", content=b"x" * 3_000,
                           headers={"content-type": "application/json"})
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "payload_too_large"
    assert app.state.seen == []


def test_a_streamed_body_without_a_length_is_stopped_at_the_limit(client, app):
    def chunks():
        for _ in range(10):
            yield b"x" * 500

    response = client.post("/_t/object", content=chunks(),
                           headers={"content-type": "application/json"})
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "payload_too_large"
    assert app.state.seen == []


def test_a_body_just_under_the_limit_is_accepted(client, app):
    filler = "a" * 1_900
    response = client.post("/_t/object", json={"k": filler})
    assert response.status_code == 200
    assert app.state.seen == [{"k": filler}]


def test_an_invalid_content_length_is_refused(client):
    response = client.post("/_t/object", content=b"{}",
                           headers={"content-type": "application/json",
                                    "content-length": "abc"})
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_content_length"


def test_requests_without_a_body_are_untouched_by_the_limit(client):
    assert client.get("/health").status_code == 200


# ---- admission through the app ----


def test_a_full_runner_answers_503_with_retry_after_and_stores_nothing(app, client):
    assert client.post("/_t/accept/inc-1").status_code == 200
    assert client.post("/_t/accept/inc-2").status_code == 200  # capacity 2
    registry: SqliteIncidentRegistry = app.state.registry
    assert registry.count() == 2

    response = client.post("/_t/accept/inc-3")

    assert response.status_code == 503
    assert response.headers["retry-after"] == "5"
    assert response.json()["error"]["code"] == "server_busy"
    assert registry.get("inc-3") is None
    assert registry.count() == 2


def test_retry_after_follows_the_setting(tmp_path):
    application = build(tmp_path, retry_after_seconds=30, worker_count=1, queue_limit=0)
    client = TestClient(application, raise_server_exceptions=False)
    try:
        assert client.post("/_t/accept/inc-1").status_code == 200
        response = client.post("/_t/accept/inc-2")
        assert response.status_code == 503
        assert response.headers["retry-after"] == "30"
    finally:
        application.state.gate.set()
        application.state.runner.shutdown()


def test_capacity_returns_once_a_job_finishes(app, client):
    client.post("/_t/accept/inc-1")
    client.post("/_t/accept/inc-2")
    assert client.post("/_t/accept/inc-3").status_code == 503
    app.state.gate.set()
    deadline = time.time() + 5
    while app.state.runner.in_flight and time.time() < deadline:
        time.sleep(0.01)
    assert client.post("/_t/accept/inc-4").status_code == 200


# ---- wiring ----


def test_the_app_exposes_its_components_and_a_read_only_investigator_mapping(app):
    assert app.state.settings.worker_count == 1
    assert set(app.state.investigators) == {"kubernetes"}
    with pytest.raises(TypeError):
        app.state.investigators["security"] = lambda i: None


def test_an_injected_registry_and_runner_are_used_as_given(tmp_path):
    registry = SqliteIncidentRegistry(tmp_path / "mine.sqlite")
    runner = BoundedRunner(1, 0)
    try:
        application = create_app(make_settings(tmp_path), investigators=FAKES,
                                 registry=registry, runner=runner)
        assert application.state.registry is registry
        assert application.state.runner is runner
    finally:
        runner.shutdown()


def test_the_app_shuts_down_a_runner_it_created_but_not_one_it_was_given(tmp_path):
    own = create_app(make_settings(tmp_path), investigators=FAKES)
    with TestClient(own):
        pass
    from app.api.runner import RunnerSaturated
    with pytest.raises(RunnerSaturated):
        own.state.runner.admit()

    given = BoundedRunner(1, 0)
    try:
        application = create_app(make_settings(tmp_path), investigators=FAKES, runner=given)
        with TestClient(application):
            pass
        given.admit().release()  # still open
    finally:
        given.shutdown()


def test_an_invalid_investigator_mapping_stops_the_app_from_starting(tmp_path):
    with pytest.raises(ValueError):
        create_app(make_settings(tmp_path), investigators={})
    with pytest.raises(ValueError):
        create_app(make_settings(tmp_path), investigators={"terraform": lambda i: None})


def test_two_apps_do_not_share_state(tmp_path):
    first = create_app(make_settings(tmp_path / "a"), investigators=FAKES)
    second = create_app(make_settings(tmp_path / "b"), investigators=FAKES)
    try:
        first.state.registry.create("inc-1", "alice", [])
        assert second.state.registry.get("inc-1") is None
        assert first.state.runner is not second.state.runner
    finally:
        first.state.runner.shutdown()
        second.state.runner.shutdown()


# ---- startup recovery ----


def test_a_restart_ends_queued_and_running_runs_but_not_one_awaiting_a_decision(tmp_path, caplog):
    registry = SqliteIncidentRegistry(tmp_path / "registry.sqlite")
    for name in ("queued", "running", "waiting"):
        registry.create(name, "alice", ["bob"])
    registry.transition("running", ["queued"], "running")
    registry.transition("waiting", ["queued"], "running")
    registry.transition("waiting", ["running"], "awaiting_approval")

    application = create_app(make_settings(tmp_path), investigators=FAKES, registry=registry)
    try:
        with caplog.at_level(logging.WARNING, logger="app.api"):
            with TestClient(application):
                pass
        assert registry.get("queued").run_state == "interrupted"
        assert registry.get("running").run_state == "interrupted"
        assert registry.get("running").last_error_code == "process_restarted"
        assert registry.get("waiting").run_state == "awaiting_approval"
        assert "2 interrupted" in caplog.text
    finally:
        application.state.runner.shutdown()


def test_a_start_with_nothing_to_recover_logs_nothing(tmp_path, caplog):
    application = create_app(make_settings(tmp_path), investigators=FAKES)
    with caplog.at_level(logging.WARNING, logger="app.api"):
        with TestClient(application):
            pass
    assert "interrupted" not in caplog.text
