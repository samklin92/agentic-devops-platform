"""Helpers for the rate-limit and audit tests. TEST ONLY."""

from fastapi.testclient import TestClient

from app.api.main import create_app
from app.api.ratelimit import build_limiters
from app.test_api_apikeys import Mono
from app.test_api_support import HeaderAuthenticator, make_settings
from app.test_supervisor_graph import FakeInvestigator, crash_loop_finding


class ListSink:
    def __init__(self):
        self.events = []

    def emit(self, event):
        self.events.append(event)

    def named(self, name):
        return [e for e in self.events if e["event"] == name]

    def for_request(self, request_id):
        return [e for e in self.events if e["request_id"] == request_id]


class BrokenSink:
    def emit(self, event):
        raise RuntimeError("log store down at /srv/secret")


def build(tmp_path, sink=None, authenticator=None, investigators=None, clock=None, **settings):
    clock = clock or Mono()
    s = make_settings(tmp_path, **settings)
    sink = sink if sink is not None else ListSink()
    app = create_app(
        s,
        investigators=investigators or {"kubernetes": FakeInvestigator(crash_loop_finding())},
        authenticator=authenticator or HeaderAuthenticator(),
        limiters=build_limiters(s, clock),
        audit_sink=sink,
    )
    return app, sink, clock


def client_at(app, address="203.0.113.5"):
    return TestClient(app, raise_server_exceptions=False, client=(address, 50000))
