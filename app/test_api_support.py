"""Shared helpers for the API tests. TEST ONLY.

`HeaderAuthenticator` trusts a request header, which is exactly what a real
authenticator must never do. It lives in a test module so it cannot be
imported by the application by accident.
"""

import threading
import time
from collections.abc import Mapping
from typing import Any

from fastapi import Request
from fastapi.testclient import TestClient

from app.api.auth import Principal, unauthorized
from app.api.main import create_app
from app.api.settings import Settings
from app.state.models import Finding
from app.test_supervisor_graph import FakeInvestigator, crash_loop_finding

PRINCIPALS: dict[str, frozenset[str]] = {
    "alice": frozenset({"operator"}),
    "bob": frozenset({"approver"}),
    "carol": frozenset({"approver"}),
    "dave": frozenset({"viewer"}),
    "erin": frozenset({"operator", "approver"}),
    "mallory": frozenset({"operator"}),
}


class HeaderAuthenticator:
    def __init__(self, principals: Mapping[str, frozenset[str]] | None = None) -> None:
        self.principals = dict(principals or PRINCIPALS)

    def authenticate(self, request: Request) -> Principal:
        name = request.headers.get("x-test-principal")
        if name not in self.principals:
            raise unauthorized()
        return Principal(name, self.principals[name])

    def known_approvers(self) -> frozenset[str]:
        return frozenset(n for n, roles in self.principals.items() if "approver" in roles)


def as_user(name: str) -> dict[str, str]:
    return {"x-test-principal": name}


def make_settings(tmp_path, **overrides) -> Settings:
    values = {
        "registry_db_path": str(tmp_path / "registry.sqlite"),
        "checkpoint_db_path": str(tmp_path / "checkpoints.sqlite"),
        "worker_count": 2,
        "queue_limit": 4,
        # Generous limits, so tests that fire many requests from one client are
        # not throttled. The rate-limit tests set their own, small ones.
        "rate_limit_auth_failures_per_minute": 10_000,
        "rate_limit_principal_per_minute": 100_000,
        "rate_limit_decision_per_minute": 10_000,
    }
    values.update(overrides)
    return Settings(**values)


def make_app(tmp_path, investigators=None, authenticator=None, **settings):
    return create_app(
        make_settings(tmp_path, **settings),
        investigators=investigators or {"kubernetes": FakeInvestigator(crash_loop_finding())},
        authenticator=authenticator or HeaderAuthenticator(),
    )


def make_client(app) -> TestClient:
    return TestClient(app, raise_server_exceptions=False)


def create_body(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "description": "Investigate inventory-api: pod inventory-api is in CrashLoopBackOff",
        "severity": "high",
        "environment": "production",
        "namespace": "production",
        "pod_name": "inventory-api",
        "deployment": "inventory-api",
        "approvers": ["bob"],
    }
    body.update(overrides)
    return body


def wait_for(client: TestClient, user: str, incident_id: str, states, timeout=15) -> dict:
    """Poll an incident until its run_state is one of `states`."""
    deadline = time.time() + timeout
    view: dict = {}
    while time.time() < deadline:
        response = client.get(f"/incidents/{incident_id}", headers=as_user(user))
        assert response.status_code == 200, response.text
        view = response.json()
        if view["run_state"] in states:
            return view
        time.sleep(0.02)
    raise AssertionError(f"incident stayed {view.get('run_state')!r}, wanted {states}")


class Gate:
    """An investigator that waits until released, so a test can hold a run."""

    def __init__(self, finding: Finding | None = None) -> None:
        self.finding = finding or crash_loop_finding()
        self.event = threading.Event()
        self.entered = threading.Event()

    def __call__(self, incident):
        self.entered.set()
        self.event.wait(20)
        return self.finding

    def open(self) -> None:
        self.event.set()


def shutdown(app) -> None:
    for item in getattr(app.state, "gates", []):
        item.open()
    app.state.runner.shutdown()
