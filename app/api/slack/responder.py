"""Delivering messages to Slack's `response_url`.

Nothing here decides anything. The interaction handler decides; this module
only carries a finished message to Slack, once, and a failure to deliver never
changes the state of any incident.

Three pieces, each with one job:

`ResponseChannel` holds one `response_url`. The URL is validated when the
channel is made (https, exactly `hooks.slack.com`, port absent or 443, no
userinfo, query or fragment, an `/actions/` or `/commands/` path of plain id
characters, at most 512 characters) and is never logged, repr'd or echoed in
an error. It allows at most five uses within thirty minutes, and takes a use
atomically, so two threads cannot both have the last one.

`UrllibResponder` is the transport. TLS is verified, redirects are refused
(a 3xx is a failure), environment proxy settings are ignored, the request
body is capped at 16 KB, and the response is read in small chunks that stop
the moment 4 KB have been exceeded, under a total deadline. The response body
is never parsed or logged. Every failure is a `ResponderError` with a reason
from a closed set. The per-step timeout applies to each blocking step
(connect, handshake, each read); the deadline bounds reading overall.

`Delivery` is one reserved, single-use way to send. It wraps an `Admission`
from a `BoundedRunner` (so capacity is reserved before anything is claimed)
and a channel, and moves reserved -> consumed -> completed or failed. It can
be submitted once; an unspent one is released, and as a context manager it is
released on any exit, so capacity cannot leak. `submit` takes a *builder*
that runs on the responder's own worker, so a done-callback only enqueues and
the message is built, and posted, off the event loop and off the graph worker.

A failed delivery writes one log line with its reason (and the status, for an
http_error only). The URL, the payload, the response and any signature are
never logged. Retrying and recovery are M5.
"""

import http.client
import json
import logging
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from concurrent.futures import Future
from typing import Any, Protocol

from app.api.runner import Admission, BoundedRunner, RunnerSaturated

logger = logging.getLogger("app.api")

RESPONSE_HOST = "hooks.slack.com"
MAX_URL_LENGTH = 512
MAX_USES = 5
LIFETIME_SECONDS = 1800.0
POST_TIMEOUT_SECONDS = 2.0
INLINE_TIMEOUT_SECONDS = 1.0
MAX_TIMEOUT_SECONDS = 10.0
MAX_RESPONSE_BYTES = 4096
MAX_PAYLOAD_BYTES = 16384
_READ_CHUNK = 512

RESPONDER_REASONS = frozenset({
    "bad_url", "expired", "too_many_uses", "already_used", "invalid_payload",
    "timeout", "connect_failed", "redirected", "http_error", "too_large",
})

_PATH = re.compile(r"/(actions|commands)(/[A-Za-z0-9_-]{1,64}){1,4}")


class ResponderError(Exception):
    """A response was not delivered. `reason` is one of RESPONDER_REASONS.

    Only an http_error carries a status. Nothing from the URL, the payload or
    the response is ever part of the error.
    """

    def __init__(self, reason: str, status: int | None = None) -> None:
        if reason not in RESPONDER_REASONS:
            raise ValueError("Unknown responder failure reason.")
        if reason == "http_error":
            if type(status) is not int or not 100 <= status <= 599:
                raise ValueError("An http_error needs a status.")
        elif status is not None:
            raise ValueError("Only an http_error carries a status.")
        super().__init__(reason)
        self.reason = reason
        self.status = status


def log_failure(error: ResponderError) -> None:
    """One log line for one failed delivery: the reason, and the status if any."""
    if error.reason == "http_error":
        logger.warning(
            "Slack response not delivered: reason=%s status=%d", error.reason, error.status
        )
    else:
        logger.warning("Slack response not delivered: reason=%s", error.reason)


# ---- the channel ----


def validate_response_url(url: Any) -> str:
    """The URL if it is an acceptable Slack response_url, else ResponderError.

    The error never contains the URL.
    """
    if (
        type(url) is not str
        or not 1 <= len(url) <= MAX_URL_LENGTH
        or not url.isascii()
        or not url.isprintable()
        or any(ch.isspace() for ch in url)
        or any(ch in url for ch in "?#;\\%@")
        or not url.startswith("https://")
    ):
        raise ResponderError("bad_url")
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        raise ResponderError("bad_url") from None
    if (
        parts.scheme != "https"
        or parts.netloc not in (RESPONSE_HOST, f"{RESPONSE_HOST}:443")
        or parts.query
        or parts.fragment
        or _PATH.fullmatch(parts.path) is None
    ):
        raise ResponderError("bad_url")
    return url


class ResponseChannel:
    """One validated response_url, with at most MAX_USES uses in LIFETIME_SECONDS."""

    def __init__(self, url: str, *, clock: Callable[[], float] = time.monotonic) -> None:
        self._url = validate_response_url(url)
        self._clock = clock
        self._created = clock()
        self._lock = threading.Lock()
        self._uses = 0

    def __repr__(self) -> str:
        return "ResponseChannel(<hidden>)"

    @property
    def uses_left(self) -> int:
        with self._lock:
            return MAX_USES - self._uses

    def _take_use(self) -> str:
        """Take one use, atomically, and return the URL to send to."""
        with self._lock:
            if self._uses >= MAX_USES:
                raise ResponderError("too_many_uses")
            if self._clock() - self._created >= LIFETIME_SECONDS:
                raise ResponderError("expired")
            self._uses += 1
            return self._url


# ---- the transport ----


class SlackResponder(Protocol):
    def post(
        self,
        channel: ResponseChannel,
        payload: Mapping[str, Any],
        *,
        timeout: float | None = None,
    ) -> None: ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # a redirect is an error, never followed


def build_opener() -> urllib.request.OpenerDirector:
    """TLS verified, no redirects, and no proxy taken from the environment."""
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirect(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
    )


def _encode(payload: Any) -> bytes:
    if not isinstance(payload, dict):
        raise ResponderError("invalid_payload")
    try:
        body = json.dumps(
            payload, separators=(",", ":"), ensure_ascii=True, allow_nan=False
        ).encode("ascii")
    except (TypeError, ValueError, RecursionError):
        raise ResponderError("invalid_payload") from None
    if len(body) > MAX_PAYLOAD_BYTES:
        raise ResponderError("invalid_payload")
    return body


def _timeout(value: Any) -> float:
    if value is None:
        return POST_TIMEOUT_SECONDS
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not 0 < value <= MAX_TIMEOUT_SECONDS
    ):
        raise ValueError("timeout must be a number from 0 to 10 seconds.")
    return float(value)


class UrllibResponder:
    def __init__(
        self,
        opener: Any = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._opener = opener if opener is not None else build_opener()
        self._clock = clock

    def post(
        self,
        channel: ResponseChannel,
        payload: Mapping[str, Any],
        *,
        timeout: float | None = None,
    ) -> None:
        limit = _timeout(timeout)
        body = _encode(payload)  # a bad payload costs no use of the channel
        url = channel._take_use()
        request = urllib.request.Request(
            url,
            data=body,
            method="POST",
            headers={"Content-Type": "application/json; charset=utf-8"},
        )
        deadline = self._clock() + limit
        try:
            with self._opener.open(request, timeout=limit) as response:
                status = response.status
                data = self._read(response, deadline)
        except ResponderError:
            raise
        except urllib.error.HTTPError as error:
            code = error.code
            error.close()
            if 300 <= code < 400:
                raise ResponderError("redirected") from None
            raise ResponderError("http_error", code if 100 <= code <= 599 else 599) from None
        except (TimeoutError, socket.timeout):
            raise ResponderError("timeout") from None
        except urllib.error.URLError as error:
            if isinstance(error.reason, (TimeoutError, socket.timeout)):
                raise ResponderError("timeout") from None
            raise ResponderError("connect_failed") from None
        except (OSError, http.client.HTTPException):
            raise ResponderError("connect_failed") from None
        if status != 200:
            raise ResponderError("http_error", status if 100 <= status <= 599 else 599)
        if len(data) > MAX_RESPONSE_BYTES:
            raise ResponderError("too_large")

    def _read(self, response: Any, deadline: float) -> bytes:
        """Read at most MAX_RESPONSE_BYTES + 1 bytes, in small chunks, by a deadline."""
        data = b""
        while len(data) <= MAX_RESPONSE_BYTES:
            if self._clock() >= deadline:
                raise ResponderError("timeout")
            chunk = response.read(min(_READ_CHUNK, MAX_RESPONSE_BYTES + 1 - len(data)))
            if not chunk:
                break
            data += chunk
        return data


# ---- one reserved, single-use delivery ----


class Delivery:
    """A reserved slot plus a channel: send once, or release.

    States: reserved -> consumed -> completed | failed, or reserved -> released.
    """

    def __init__(
        self, admission: Admission, channel: ResponseChannel, responder: SlackResponder
    ) -> None:
        self._admission = admission
        self._channel = channel
        self._responder = responder
        self._lock = threading.Lock()
        self._state = "reserved"

    @property
    def state(self) -> str:
        with self._lock:
            return self._state

    def submit(self, build: Callable[[], Mapping[str, Any] | None]) -> Future:
        """Send once. `build` runs on the responder's worker; None sends nothing.

        Raises ResponderError("already_used") on any later call, and whatever
        the runner raises if it cannot start the job (the slot is then freed).
        """
        with self._lock:
            if self._state != "reserved":
                raise ResponderError("already_used")
            self._state = "consumed"
        try:
            return self._admission.submit(self._run, build)
        except BaseException:
            self._set("failed")
            raise

    def submit_payload(self, payload: Mapping[str, Any]) -> Future:
        return self.submit(lambda: payload)

    def release(self) -> None:
        """Give the slot back if nothing was submitted. Safe to repeat."""
        with self._lock:
            if self._state != "reserved":
                return
            self._state = "released"
        self._admission.release()

    def __enter__(self) -> "Delivery":
        return self

    def __exit__(self, *exc: object) -> None:
        self.release()

    def _set(self, state: str) -> None:
        with self._lock:
            self._state = state

    def _run(self, build: Callable[[], Mapping[str, Any] | None]) -> None:
        try:
            payload = build()
            if payload is not None:
                self._responder.post(self._channel, payload)
        except ResponderError as error:
            self._set("failed")
            log_failure(error)
            return
        except Exception as error:
            self._set("failed")
            logger.error("Slack response failed unexpectedly (%s).", type(error).__name__)
            return
        self._set("completed")


def reserve_delivery(
    runner: BoundedRunner, channel: ResponseChannel, responder: SlackResponder
) -> Delivery | None:
    """Reserve a slot and return a Delivery, or None when the pool is full."""
    try:
        admission = runner.admit()
    except RunnerSaturated:
        return None
    return Delivery(admission, channel, responder)
