# Tests for app/api/slack/responder.py (M4 step 4c-3b).
#
# No network: the transport is tested with a fake opener and fake responses.

import ast
import http.client
import inspect
import io
import json
import logging
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import Future

import pytest

from app.api.runner import BoundedRunner
from app.api.slack import responder
from app.api.slack.responder import (
    INLINE_TIMEOUT_SECONDS,
    LIFETIME_SECONDS,
    MAX_PAYLOAD_BYTES,
    MAX_RESPONSE_BYTES,
    MAX_USES,
    POST_TIMEOUT_SECONDS,
    RESPONDER_REASONS,
    ResponderError,
    ResponseChannel,
    UrllibResponder,
    _NoRedirect,
    build_opener,
    log_failure,
    reserve_delivery,
    validate_response_url,
)
from app.test_api_slack_support import RecordingResponder

URL = "https://hooks.slack.com/actions/T012ABCDE/1234567890123/AbCdEfGhIjKlMnOpQrStUvWx"


class _Sneaky(str):
    pass


class Clock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


class YieldingClock:
    """Gives other threads a chance to run inside a critical section."""

    def __call__(self):
        time.sleep(0.0005)
        return 100.0


def channel(clock=None):
    return ResponseChannel(URL, clock=clock or Clock())


def app_records(caplog):
    return [record for record in caplog.records if record.name == "app.api"]


# ---- the URL ----

VALID_URLS = [
    URL,
    "https://hooks.slack.com/commands/T0/1/x",
    "https://hooks.slack.com:443/actions/T012ABCDE/123/abc",
    "https://hooks.slack.com/actions/a",
    "https://hooks.slack.com/actions/a/b/c/d",
    "https://hooks.slack.com/actions/" + "a" * 64,
]

INVALID_URLS = [
    "", "http://hooks.slack.com/actions/T/1/x", "HTTPS://hooks.slack.com/actions/T/1/x",
    "https://hooks.slack.com.evil.com/actions/T/1/x",
    "https://evilhooks.slack.com/actions/T/1/x",
    "https://hooks.slack.com@evil.com/actions/T/1/x",
    "https://evil.com@hooks.slack.com/actions/T/1/x",
    "https://user:pw@hooks.slack.com/actions/T/1/x",
    "https://HOOKS.slack.com/actions/T/1/x",
    "https://hooks.slack.com:80/actions/T/1/x",
    "https://hooks.slack.com:8443/actions/T/1/x",
    "https://hooks.slack.com:/actions/T/1/x",
    "https://[::1]/actions/T/1/x", "https://127.0.0.1/actions/T/1/x",
    "https://hooks.slack.com/services/T/1/x", "https://hooks.slack.com/actions",
    "https://hooks.slack.com/actions/", "https://hooks.slack.com/actions//x",
    "https://hooks.slack.com/actions/../x", "https://hooks.slack.com/actions/./x",
    "https://hooks.slack.com/actions/T/1/x/",
    "https://hooks.slack.com/actions/T/1/x?a=1", "https://hooks.slack.com/actions/T/1/x?",
    "https://hooks.slack.com/actions/T/1/x#f", "https://hooks.slack.com/actions/T/1/x;p",
    "https://hooks.slack.com/actions/T/1/x%2F", "https://hooks.slack.com/actions/T/1/x\\y",
    "https://hooks.slack.com/actions/T/1/x y", "https://hooks.slack.com/actions/T/1/x\n",
    " https://hooks.slack.com/actions/T/1/x", "https://hooks.slack.com/actions/T/1/x\t",
    "https://hooks.slack.com/actions/T/1/caf\u00e9",
    "https://hooks.slack.com/actions/" + "a" * 65,
    "https://hooks.slack.com/actions/a/b/c/d/e",
    "https://hooks.slack.com/actions/" + "a" * 600,
    None, 5, b"https://hooks.slack.com/actions/T/1/x", _Sneaky(URL), ["x"],
]


@pytest.mark.parametrize("url", VALID_URLS)
def test_a_slack_response_url_is_accepted(url):
    assert validate_response_url(url) == url
    ResponseChannel(url)


@pytest.mark.parametrize("url", INVALID_URLS)
def test_anything_else_is_refused(url):
    with pytest.raises(ResponderError) as error:
        validate_response_url(url)
    assert error.value.reason == "bad_url"
    with pytest.raises(ResponderError):
        ResponseChannel(url)


def test_a_refused_url_is_never_echoed_or_chained():
    with pytest.raises(ResponderError) as error:
        ResponseChannel("https://evil.example/SECRET-PATH/x")
    text = f"{error.value} {error.value!r} {error.value.args}"
    assert "SECRET" not in text and "evil" not in text
    assert error.value.__cause__ is None and error.value.__context__ is None


def test_the_longest_acceptable_url_is_accepted():
    url = "https://hooks.slack.com/actions/" + "/".join(["a" * 64] * 4)
    assert len(url) <= 512
    assert validate_response_url(url) == url


# ---- the channel ----


def test_a_channel_never_shows_its_url():
    ch = channel()
    for text in (repr(ch), str(ch), f"{ch}", f"{ch!r}"):
        assert "hooks.slack.com" not in text and "T012ABCDE" not in text


def test_a_channel_allows_five_uses_and_then_refuses():
    ch = channel()
    assert MAX_USES == 5 and ch.uses_left == 5
    for left in (4, 3, 2, 1, 0):
        assert ch._take_use() == URL
        assert ch.uses_left == left
    with pytest.raises(ResponderError) as error:
        ch._take_use()
    assert error.value.reason == "too_many_uses" and ch.uses_left == 0


def test_a_channel_expires_after_thirty_minutes_exactly():
    clock = Clock(1000.0)
    ch = channel(clock)
    assert LIFETIME_SECONDS == 1800.0
    clock.now = 1000.0 + 1799.999
    assert ch._take_use() == URL
    clock.now = 1000.0 + 1800.0
    with pytest.raises(ResponderError) as error:
        ch._take_use()
    assert error.value.reason == "expired" and ch.uses_left == 4  # no use was taken


def test_racing_threads_never_take_more_than_the_allowed_uses():
    ch = ResponseChannel(URL, clock=YieldingClock())
    outcomes = []

    def worker():
        try:
            ch._take_use()
            outcomes.append("ok")
        except ResponderError as error:
            outcomes.append(error.reason)

    threads = [threading.Thread(target=worker) for _ in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert outcomes.count("ok") == MAX_USES
    assert outcomes.count("too_many_uses") == 16 - MAX_USES


# ---- the error ----


def test_the_failure_reasons_are_a_closed_set():
    assert RESPONDER_REASONS == {
        "bad_url", "expired", "too_many_uses", "already_used", "invalid_payload",
        "timeout", "connect_failed", "redirected", "http_error", "too_large",
    }


def test_an_error_carries_its_reason_and_a_status_only_for_http_error():
    assert str(ResponderError("timeout")) == "timeout"
    assert ResponderError("timeout").status is None
    assert ResponderError("http_error", 503).status == 503
    for bad in (
        lambda: ResponderError("because"),
        lambda: ResponderError("http_error"),
        lambda: ResponderError("http_error", 99),
        lambda: ResponderError("http_error", 600),
        lambda: ResponderError("http_error", True),
        lambda: ResponderError("http_error", "500"),
        lambda: ResponderError("timeout", 500),
    ):
        with pytest.raises(ValueError):
            bad()


# ---- the transport ----


class FakeResponse:
    def __init__(self, status=200, body=b"ok", clock=None, step=0.0):
        self.status = status
        self._body = body
        self.requested = []
        self.closed = False
        self._clock = clock
        self._step = step

    def read(self, n=-1):
        self.requested.append(n)
        if self._clock is not None:
            self._clock.now += self._step
        chunk, self._body = self._body[:n], self._body[n:]
        return chunk

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.closed = True


class EndlessResponse(FakeResponse):
    def read(self, n=-1):
        self.requested.append(n)
        return b"x" * n


class FakeOpener:
    def __init__(self, response=None, error=None):
        self.response = response if response is not None else FakeResponse()
        self.error = error
        self.requests = []
        self.timeouts = []

    def open(self, request, timeout=None):
        self.requests.append(request)
        self.timeouts.append(timeout)
        if self.error is not None:
            raise self.error
        return self.response


def post(opener, payload=None, ch=None, **kw):
    ch = ch or channel()
    UrllibResponder(opener).post(ch, {"text": "hi"} if payload is None else payload, **kw)
    return ch


def failure(opener, payload=None, ch=None, **kw):
    ch = ch or channel()
    with pytest.raises(ResponderError) as error:
        UrllibResponder(opener).post(ch, {"text": "hi"} if payload is None else payload, **kw)
    return error.value, ch


def test_a_successful_post_is_one_json_post_to_the_url_with_the_default_timeout():
    opener = FakeOpener()
    ch = post(opener)
    (request,) = opener.requests
    assert request.full_url == URL and request.get_method() == "POST"
    assert request.data == b'{"text":"hi"}'
    assert request.get_header("Content-type") == "application/json; charset=utf-8"
    assert POST_TIMEOUT_SECONDS == 2.0 and INLINE_TIMEOUT_SECONDS == 1.0
    assert opener.timeouts == [2.0]
    assert ch.uses_left == 4 and opener.response.closed


def test_the_timeout_can_be_narrowed_for_the_inline_reply():
    opener = FakeOpener()
    post(opener, timeout=INLINE_TIMEOUT_SECONDS)
    assert opener.timeouts == [1.0]


@pytest.mark.parametrize("timeout", [0, -1, 10.5, True, "1", float("nan"), [1]])
def test_a_bad_timeout_is_refused_before_anything_happens(timeout):
    opener = FakeOpener()
    ch = channel()
    with pytest.raises(ValueError):
        UrllibResponder(opener).post(ch, {"text": "hi"}, timeout=timeout)
    assert opener.requests == [] and ch.uses_left == 5


def test_a_payload_is_sent_as_ascii_json():
    opener = FakeOpener()
    payload = {"text": "caf\u00e9 \U0001F680", "n": [1, 2]}
    post(opener, payload)
    body = opener.requests[0].data
    assert body.isascii() and json.loads(body) == payload


def _deep():
    nested = {}
    for _ in range(3000):
        nested = {"a": nested}
    return nested


@pytest.mark.parametrize(
    "payload",
    [None, [], "x", 5, ("a",), {"a": {1, 2}}, {"a": object()}, {"a": float("nan")},
     {"a": float("inf")}, {"text": "x" * 20000}, _deep()],
    ids=["none", "list", "str", "int", "tuple", "set", "object", "nan", "inf", "large", "deep"],
)
def test_a_bad_payload_is_refused_and_costs_no_use(payload):
    opener = FakeOpener()
    ch = channel()
    with pytest.raises(ResponderError) as error:
        UrllibResponder(opener).post(ch, payload)
    assert error.value.reason == "invalid_payload"
    assert opener.requests == [] and ch.uses_left == 5


def test_the_payload_limit_is_exact():
    base = len('{"t":""}')
    opener = FakeOpener()
    post(opener, {"t": "x" * (MAX_PAYLOAD_BYTES - base)})
    assert len(opener.requests[0].data) == MAX_PAYLOAD_BYTES
    error, _ = failure(FakeOpener(), {"t": "x" * (MAX_PAYLOAD_BYTES - base + 1)})
    assert error.reason == "invalid_payload"


@pytest.mark.parametrize("status", [201, 204, 400, 404, 429, 500, 503])
def test_any_status_but_200_is_an_http_error_with_that_status(status):
    error, ch = failure(FakeOpener(FakeResponse(status=status)))
    assert error.reason == "http_error" and error.status == status
    assert ch.uses_left == 4


@pytest.mark.parametrize("code", [400, 401, 403, 404, 429, 500, 502, 503])
def test_an_http_error_from_the_opener_keeps_its_status_and_is_closed(code):
    body = io.BytesIO(b"SECRET-BODY")
    opener = FakeOpener(error=urllib.error.HTTPError(URL, code, "msg", {}, body))
    error, _ = failure(opener)
    assert error.reason == "http_error" and error.status == code
    assert "SECRET" not in f"{error} {error!r}" and body.closed


@pytest.mark.parametrize("code", [300, 301, 302, 303, 307, 308])
def test_a_redirect_is_a_failure_and_never_followed(code):
    opener = FakeOpener(error=urllib.error.HTTPError(URL, code, "moved", {}, io.BytesIO()))
    error, _ = failure(opener)
    assert error.reason == "redirected" and len(opener.requests) == 1


def test_an_out_of_range_status_is_clamped_to_a_valid_one():
    opener = FakeOpener(error=urllib.error.HTTPError(URL, 999, "odd", {}, io.BytesIO()))
    error, _ = failure(opener)
    assert error.reason == "http_error" and error.status == 599


@pytest.mark.parametrize(
    "exc, reason",
    [
        (TimeoutError(), "timeout"),
        (socket.timeout(), "timeout"),
        (urllib.error.URLError(TimeoutError()), "timeout"),
        (urllib.error.URLError(socket.timeout()), "timeout"),
        (urllib.error.URLError(ConnectionRefusedError()), "connect_failed"),
        (urllib.error.URLError("name not known"), "connect_failed"),
        (OSError("boom"), "connect_failed"),
        (ConnectionResetError(), "connect_failed"),
        (ssl.SSLError("certificate verify failed"), "connect_failed"),
        (http.client.HTTPException("bad line"), "connect_failed"),
        (http.client.RemoteDisconnected("closed"), "connect_failed"),
    ],
    ids=lambda v: type(v).__name__ if isinstance(v, BaseException) else str(v),
)
def test_network_failures_map_to_a_closed_reason_and_cost_a_use(exc, reason):
    error, ch = failure(FakeOpener(error=exc))
    assert error.reason == reason and ch.uses_left == 4


def test_a_failure_that_is_not_a_network_failure_is_not_disguised():
    with pytest.raises(RuntimeError):
        UrllibResponder(FakeOpener(error=RuntimeError("bug"))).post(channel(), {"text": "x"})


def test_a_response_of_exactly_the_limit_is_accepted_and_one_more_byte_is_not():
    post(FakeOpener(FakeResponse(body=b"x" * MAX_RESPONSE_BYTES)))
    post(FakeOpener(FakeResponse(body=b"")))
    error, _ = failure(FakeOpener(FakeResponse(body=b"x" * (MAX_RESPONSE_BYTES + 1))))
    assert error.reason == "too_large"


def test_the_response_is_read_in_small_chunks_and_never_past_the_limit_plus_one():
    response = EndlessResponse()
    error, _ = failure(FakeOpener(response))
    assert error.reason == "too_large"
    assert sum(response.requested) == MAX_RESPONSE_BYTES + 1
    assert max(response.requested) <= 512 and len(response.requested) <= 9


def test_a_wrong_status_with_a_huge_body_is_still_reported_by_its_status():
    error, _ = failure(FakeOpener(FakeResponse(status=500, body=b"x" * 10_000)))
    assert error.reason == "http_error" and error.status == 500


def test_a_slow_response_is_cut_off_by_the_total_deadline():
    clock = Clock(0.0)
    response = FakeResponse(body=b"x" * 4096, clock=clock, step=1.0)
    ch = channel()
    with pytest.raises(ResponderError) as error:
        UrllibResponder(FakeOpener(response), clock=clock).post(ch, {"text": "x"}, timeout=2.0)
    assert error.value.reason == "timeout" and len(response.requested) == 2


def test_the_sixth_use_and_an_expired_channel_never_reach_the_network():
    opener = FakeOpener()
    ch = channel()
    for _ in range(5):
        post(opener, ch=ch)
    error, _ = failure(opener, ch=ch)
    assert error.reason == "too_many_uses" and len(opener.requests) == 5
    clock = Clock(0.0)
    old = ResponseChannel(URL, clock=clock)
    clock.now = LIFETIME_SECONDS
    opener2 = FakeOpener()
    error, _ = failure(opener2, ch=old)
    assert error.reason == "expired" and opener2.requests == []


# ---- the real opener, structurally ----


def test_the_default_opener_verifies_tls_refuses_redirects_and_ignores_proxies(monkeypatch):
    for name in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY"):
        monkeypatch.setenv(name, "http://evil.example:3128")
    opener = build_opener()
    # ProxyHandler({}) registers nothing (urllib skips it), which is the point:
    # no handler may answer for http or https except the plain ones.
    assert not any(
        isinstance(h, urllib.request.ProxyHandler) and h.proxies for h in opener.handlers
    )
    for scheme in ("http", "https"):
        names = [type(h).__name__ for h in opener.handle_open.get(scheme, [])]
        assert "ProxyHandler" not in names
    assert any(isinstance(h, _NoRedirect) for h in opener.handlers)
    assert not any(type(h) is urllib.request.HTTPRedirectHandler for h in opener.handlers)
    (https,) = [h for h in opener.handlers if isinstance(h, urllib.request.HTTPSHandler)]
    assert https._context.verify_mode == ssl.CERT_REQUIRED and https._context.check_hostname


def test_a_redirect_handler_declines_to_build_a_new_request():
    assert _NoRedirect().redirect_request(None, None, 302, "Found", {}, "https://evil.example/") is None


def test_the_responder_uses_the_real_opener_by_default():
    assert isinstance(UrllibResponder()._opener, urllib.request.OpenerDirector)


# ---- a delivery ----


@pytest.fixture
def make_runner():
    made = []

    def make(workers=1, queue_limit=1, name="slack-responder"):
        runner = BoundedRunner(workers, queue_limit, name)
        made.append(runner)
        return runner

    yield make
    for runner in made:
        runner.shutdown()


@pytest.fixture
def gate():
    event = threading.Event()
    yield event
    event.set()


def reserve(runner, rec, ch=None):
    delivery = reserve_delivery(runner, ch or channel(), rec)
    assert delivery is not None
    return delivery


def test_a_delivery_goes_reserved_consumed_completed_and_frees_its_slot(make_runner, gate):
    runner = make_runner(1, 1)
    rec = RecordingResponder(gate=gate)
    ch = channel()
    delivery = reserve(runner, rec, ch)
    assert delivery.state == "reserved" and runner.in_flight == 1
    future = delivery.submit_payload({"text": "x"})
    assert delivery.state == "consumed"
    gate.set()
    assert future.result(5) is None
    assert delivery.state == "completed" and runner.in_flight == 0
    assert rec.payloads == [{"text": "x"}] and ch.uses_left == 4


def test_a_delivery_can_be_submitted_once(make_runner):
    runner = make_runner(1, 1)
    rec = RecordingResponder()
    delivery = reserve(runner, rec)
    delivery.submit_payload({"text": "first"}).result(5)
    with pytest.raises(ResponderError) as error:
        delivery.submit_payload({"text": "second"})
    assert error.value.reason == "already_used"
    assert rec.payloads == [{"text": "first"}] and runner.in_flight == 0


def test_racing_submits_send_exactly_one_message(make_runner):
    runner = make_runner(2, 8)
    rec = RecordingResponder()
    delivery = reserve(runner, rec)
    start = threading.Barrier(8)
    futures, refused = [], []

    def worker(n):
        start.wait()
        try:
            futures.append(delivery.submit_payload({"n": n}))
        except ResponderError as error:
            refused.append(error.reason)

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(futures) == 1 and refused == ["already_used"] * 7
    futures[0].result(5)
    assert len(rec.calls) == 1 and runner.in_flight == 0


def test_an_unused_delivery_gives_its_slot_back_and_cannot_be_used_after(make_runner):
    runner = make_runner(1, 0)
    delivery = reserve(runner, RecordingResponder())
    assert runner.in_flight == 1
    delivery.release()
    delivery.release()  # safe to repeat
    assert delivery.state == "released" and runner.in_flight == 0
    with pytest.raises(ResponderError) as error:
        delivery.submit_payload({"text": "late"})
    assert error.value.reason == "already_used"


def test_release_after_submit_does_nothing(make_runner, gate):
    runner = make_runner(1, 0)
    rec = RecordingResponder(gate=gate)
    delivery = reserve(runner, rec)
    future = delivery.submit_payload({"text": "x"})
    delivery.release()
    assert runner.in_flight == 1  # the job still holds its slot
    gate.set()
    future.result(5)
    assert runner.in_flight == 0 and delivery.state == "completed"


def test_as_a_context_manager_an_unused_delivery_is_released_on_any_exit(make_runner):
    runner = make_runner(1, 0)
    with pytest.raises(RuntimeError):
        with reserve(runner, RecordingResponder()):
            assert runner.in_flight == 1
            raise RuntimeError("early return")
    assert runner.in_flight == 0


def test_as_a_context_manager_a_submitted_delivery_is_not_released_early(make_runner, gate):
    runner = make_runner(1, 0)
    rec = RecordingResponder(gate=gate)
    with reserve(runner, rec) as delivery:
        future = delivery.submit_payload({"text": "x"})
    assert runner.in_flight == 1
    gate.set()
    future.result(5)
    assert runner.in_flight == 0


@pytest.mark.parametrize(
    "error, line",
    [
        (ResponderError("timeout"), "Slack response not delivered: reason=timeout"),
        (ResponderError("connect_failed"), "Slack response not delivered: reason=connect_failed"),
        (ResponderError("redirected"), "Slack response not delivered: reason=redirected"),
        (ResponderError("http_error", 500), "Slack response not delivered: reason=http_error status=500"),
    ],
)
def test_a_failed_delivery_logs_one_line_and_changes_nothing_else(make_runner, caplog, error, line):
    runner = make_runner(1, 1)
    rec = RecordingResponder(fail_with=error)
    delivery = reserve(runner, rec)
    with caplog.at_level(logging.DEBUG, logger="app.api"):
        future = delivery.submit_payload({"text": "PAYLOAD-SECRET"})
        assert future.result(5) is None  # the failure never escapes the job
    assert delivery.state == "failed" and runner.in_flight == 0
    lines = [r.getMessage() for r in app_records(caplog)]
    assert lines == [line]
    assert "status" not in line or error.reason == "http_error"
    for secret in ("hooks.slack.com", "T012ABCDE", "PAYLOAD-SECRET", URL):
        assert secret not in caplog.text


def test_an_unexpected_failure_is_logged_by_type_only(make_runner, caplog):
    runner = make_runner(1, 1)
    rec = RecordingResponder(fail_with=RuntimeError("SECRET hooks.slack.com/actions/T/1/x"))
    delivery = reserve(runner, rec)
    with caplog.at_level(logging.DEBUG, logger="app.api"):
        delivery.submit_payload({"text": "x"}).result(5)
    assert delivery.state == "failed" and runner.in_flight == 0
    assert [r.getMessage() for r in app_records(caplog)] == [
        "Slack response failed unexpectedly (RuntimeError)."
    ]
    assert "SECRET" not in caplog.text and "hooks.slack.com" not in caplog.text


def test_a_builder_that_returns_nothing_sends_nothing(make_runner):
    runner = make_runner(1, 1)
    rec = RecordingResponder()
    ch = channel()
    delivery = reserve(runner, rec, ch)
    delivery.submit(lambda: None).result(5)
    assert rec.calls == [] and delivery.state == "completed" and ch.uses_left == 5


def test_a_builder_that_raises_is_a_contained_failure(make_runner, caplog):
    runner = make_runner(1, 1)
    delivery = reserve(runner, RecordingResponder())

    def build():
        raise ValueError("SECRET")

    with caplog.at_level(logging.DEBUG, logger="app.api"):
        assert delivery.submit(build).result(5) is None
    assert delivery.state == "failed" and runner.in_flight == 0
    assert "SECRET" not in caplog.text


def test_an_expired_channel_fails_at_send_time_not_before(make_runner, caplog):
    runner = make_runner(1, 1)
    clock = Clock(0.0)
    rec = RecordingResponder()
    delivery = reserve(runner, rec, ResponseChannel(URL, clock=clock))
    clock.now = LIFETIME_SECONDS
    with caplog.at_level(logging.DEBUG, logger="app.api"):
        delivery.submit_payload({"text": "x"}).result(5)
    assert rec.calls == [] and delivery.state == "failed"
    assert [r.getMessage() for r in app_records(caplog)] == [
        "Slack response not delivered: reason=expired"
    ]


def test_a_runner_that_cannot_start_the_job_frees_the_slot_and_fails_the_delivery(make_runner):
    runner = make_runner(1, 1)
    delivery = reserve(runner, RecordingResponder())
    runner.shutdown()
    with pytest.raises(RuntimeError):
        delivery.submit_payload({"text": "x"})
    assert delivery.state == "failed" and runner.in_flight == 0


def test_capacity_is_the_total_of_outstanding_deliveries(make_runner, gate):
    runner = make_runner(1, 1)  # two outstanding in all
    rec = RecordingResponder(gate=gate)
    first = reserve(runner, rec)
    second = reserve(runner, rec)
    assert reserve_delivery(runner, channel(), rec) is None
    assert runner.in_flight == 2
    first.release()
    assert reserve_delivery(runner, channel(), rec) is not None
    second.release()


def test_a_full_pool_or_a_closed_runner_gives_no_delivery(make_runner):
    runner = make_runner(1, 0)
    held = reserve(runner, RecordingResponder())
    assert reserve_delivery(runner, channel(), RecordingResponder()) is None
    held.release()
    runner.shutdown()
    assert reserve_delivery(runner, channel(), RecordingResponder()) is None


def test_the_message_is_built_and_posted_on_the_responders_own_thread(make_runner):
    runner = make_runner(1, 1)
    rec = RecordingResponder()
    delivery = reserve(runner, rec)
    built_on = []
    result = Future()

    def build():
        built_on.append(threading.current_thread().name)
        return {"text": result.result()}

    result.add_done_callback(lambda f: delivery.submit(build))  # only enqueues
    result.set_result("late answer")  # runs the callback on this thread
    deadline = time.time() + 5
    while not rec.calls and time.time() < deadline:
        time.sleep(0.01)
    assert rec.payloads == [{"text": "late answer"}]
    main = threading.current_thread().name
    assert built_on and built_on[0] != main and built_on[0].startswith("slack-responder")
    assert rec.calls[0].thread.startswith("slack-responder")


# ---- the recording double ----


def test_the_recorder_takes_uses_and_keeps_a_copy():
    rec = RecordingResponder()
    ch = channel()
    payload = {"blocks": [1]}
    rec.post(ch, payload, timeout=1.0)
    payload["blocks"].append(2)
    assert rec.payloads == [{"blocks": [1]}] and ch.uses_left == 4
    assert rec.calls[0].url == URL and rec.calls[0].timeout == 1.0


def test_the_recorder_can_fail_on_demand_after_recording():
    rec = RecordingResponder(fail_with=ResponderError("timeout"))
    with pytest.raises(ResponderError):
        rec.post(channel(), {"text": "x"})
    assert len(rec.calls) == 1


# ---- logging and purity ----


def test_log_failure_names_the_reason_and_only_an_http_error_names_a_status(caplog):
    with caplog.at_level(logging.DEBUG, logger="app.api"):
        for reason in sorted(RESPONDER_REASONS - {"http_error"}):
            log_failure(ResponderError(reason))
        log_failure(ResponderError("http_error", 418))
    records = app_records(caplog)
    lines = [r.getMessage() for r in records]
    assert lines[-1] == "Slack response not delivered: reason=http_error status=418"
    assert all("status" not in line for line in lines[:-1])
    assert len(lines) == len(RESPONDER_REASONS)
    assert all(r.levelno == logging.WARNING for r in records)


def test_the_module_imports_only_the_standard_library_and_the_runner():
    tree = ast.parse(inspect.getsource(responder))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module)
    assert imported == {
        "http.client", "json", "logging", "re", "socket", "ssl", "threading", "time",
        "urllib.error", "urllib.parse", "urllib.request", "collections.abc",
        "concurrent.futures", "typing", "app.api.runner",
    }
