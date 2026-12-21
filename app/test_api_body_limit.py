"""The body limit: one default, and a separate allowance for exact paths."""

import asyncio
import json

import pytest
from fastapi.testclient import TestClient

from app.api.body_limit import BodyLimitMiddleware
from app.api.main import create_app
from app.api.settings import Settings
from app.api.slack.paths import INTERACTIONS_PATH
from app.test_supervisor_graph import FakeInvestigator, crash_loop_finding

SMALL, LARGE = 1_024, 4_096


def drive(path, chunks, *, root_path="", declared=None, limits=None):
    """Send one request through the middleware; return (status, bytes seen, reports)."""
    seen, sent, reports = bytearray(), [], []

    async def app(scope, receive, send):
        while True:
            message = await receive()
            seen.extend(message.get("body", b""))
            if not message.get("more_body"):
                break
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    messages = [
        {"type": "http.request", "body": chunk, "more_body": i < len(chunks) - 1}
        for i, chunk in enumerate(chunks)
    ]

    async def receive():
        return messages.pop(0)

    async def send(message):
        sent.append(message)

    headers = [] if declared is None else [(b"content-length", str(declared).encode())]
    scope = {"type": "http", "method": "POST", "path": path,
             "root_path": root_path, "headers": headers}
    middleware = BodyLimitMiddleware(
        app, SMALL, lambda s, status, code: reports.append((status, code)),
        path_limits={INTERACTIONS_PATH: LARGE} if limits is None else limits,
    )
    asyncio.run(middleware(scope, receive, send))
    return sent[0]["status"], bytes(seen), reports


def both_ways(path, size, **kwargs):
    declared = drive(path, [b"x" * size], declared=size, **kwargs)
    streamed = drive(path, [b"x" * 512] * (size // 512) + [b"x" * (size % 512)], **kwargs)
    assert declared[0] == streamed[0]
    assert declared[2] == streamed[2]
    return declared[0], declared[2]


def test_the_path_is_the_agreed_one():
    assert INTERACTIONS_PATH == "/integrations/slack/interactions"


@pytest.mark.parametrize("path, limit", [(INTERACTIONS_PATH, LARGE), ("/incidents", SMALL)])
def test_each_path_accepts_its_limit_and_refuses_one_byte_more(path, limit):
    assert both_ways(path, limit) == (200, [])
    assert both_ways(path, limit + 1) == (413, [(413, "payload_too_large")])


@pytest.mark.parametrize("path", [
    INTERACTIONS_PATH + "/",
    INTERACTIONS_PATH + "x",
    INTERACTIONS_PATH + "/extra",
    INTERACTIONS_PATH.upper(),
    "/prefix" + INTERACTIONS_PATH,
])
def test_a_similar_path_gets_the_default_limit(path):
    assert both_ways(path, SMALL + 1)[0] == 413


@pytest.mark.parametrize("root_path, path, status", [
    ("/adp", "/adp" + INTERACTIONS_PATH, 200),
    # Not a prefix of the path: nothing is stripped.
    ("/other", INTERACTIONS_PATH, 200),
    # A prefix of the text but not of the segments: nothing is stripped.
    ("/adp", "/adpx" + INTERACTIONS_PATH, 413),
    ("/integrations", INTERACTIONS_PATH, 413),
])
def test_root_path_is_removed_the_way_routing_removes_it(root_path, path, status):
    assert both_ways(path, SMALL + 1, root_path=root_path)[0] == status


def test_the_bytes_reach_the_application_unchanged():
    chunks = [b"payload=%7B%22a%22%3A", b"\x00\xff\r\n", b"+" * 2_000]
    status, seen, _ = drive(INTERACTIONS_PATH, chunks)
    assert status == 200
    assert seen == b"".join(chunks)


def test_without_path_limits_every_path_has_the_default():
    assert both_ways(INTERACTIONS_PATH, SMALL + 1, limits={})[0] == 413


# ---- wiring through the app ----


class Sink:
    def __init__(self):
        self.events = []

    def emit(self, event):
        self.events.append(event)


def build(tmp_path, **overrides):
    values = {
        "registry_db_path": str(tmp_path / "registry.sqlite"),
        "checkpoint_db_path": str(tmp_path / "checkpoints.sqlite"),
        "max_body_bytes": 2_048,
        "slack_max_body_bytes": LARGE,
    }
    values.update(overrides)
    sink = Sink()
    app = create_app(Settings(**values), audit_sink=sink,
                     investigators={"kubernetes": FakeInvestigator(crash_loop_finding())})
    return app, sink


ENABLED = {"slack_enabled": True, "slack_app_id": "A012ABCDE",
           "slack_team_ids": ("T012ABCDE",)}


def post(app, path, size):
    return TestClient(app, raise_server_exceptions=False).post(path, content=b"x" * size)


def test_enabled_slack_gets_the_larger_allowance_on_its_path_only(tmp_path):
    app, _ = build(tmp_path, **ENABLED)
    try:
        # No route yet (and later an authentication failure): not a size refusal.
        assert post(app, INTERACTIONS_PATH, LARGE).status_code != 413
        assert post(app, INTERACTIONS_PATH, LARGE + 1).status_code == 413
        assert post(app, "/incidents", 2_049).status_code == 413
    finally:
        app.state.runner.shutdown()


def test_disabled_slack_never_gets_the_larger_allowance(tmp_path):
    app, _ = build(tmp_path)
    try:
        assert post(app, INTERACTIONS_PATH, 2_049).status_code == 413
    finally:
        app.state.runner.shutdown()


def test_a_slack_size_refusal_is_audited_like_any_other(tmp_path):
    app, sink = build(tmp_path, **ENABLED)
    try:
        response = post(app, INTERACTIONS_PATH, LARGE + 1)
        [event] = sink.events
        assert event["event"] == "request_rejected"
        assert (event["status"], event["code"], event["reason"]) == (
            413, "payload_too_large", "body_limit")
        assert event["route"] == "<unrouted>"
        assert event["request_id"] == response.headers["x-request-id"]
        assert "via" not in event
        assert "xxxx" not in json.dumps(event)
    finally:
        app.state.runner.shutdown()
