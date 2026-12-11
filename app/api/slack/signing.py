"""Verification of Slack request signatures (the `v0` scheme).

Slack signs the string `v0:<timestamp>:<raw body>` with HMAC-SHA256, keyed by
the app's signing secret (a plain UTF-8 string), and sends the result as
`X-Slack-Signature: v0=<hex>` next to `X-Slack-Request-Timestamp`.
Reference: https://docs.slack.dev/authentication/verifying-requests-from-slack

`verify` is pure. It does no I/O and no logging, has no clock of its own (the
caller passes `now`), and takes the body as the exact bytes received, because
the signature covers those bytes and nothing parsed from them. It returns None
for an authentic request and raises `SignatureError` for anything else.

`SignatureError.reason` is one of a closed set of codes. It is for the audit
log; the caller answers every failure with the same generic 401. The error
never carries the secret, the signature, the timestamp or any of the body.

The checks, in this order:

1. The call itself is well formed (`max_skew_seconds`, `now`). A bad value here
   is a programming or configuration error, so it raises ValueError, not a
   SignatureError.
2. There is a usable secret. An empty key would let anyone compute a valid
   signature, so a missing or blank secret refuses everything.
3. Both headers are present and have the exact documented shape, and the body
   is `bytes`.
4. The signature matches, compared in constant time.
5. Only then the timestamp window. A request that fails this check is
   therefore known to be authentic but old (or the clocks differ), which is
   what an operator needs to know; a forged request never reaches it.
"""

import hashlib
import hmac
import math
import re

SIGNATURE_VERSION = "v0"
SIGNATURE_HEADER = "x-slack-signature"
TIMESTAMP_HEADER = "x-slack-request-timestamp"
MAX_SKEW_SECONDS = 300

REASONS = frozenset(
    {
        "no_secret",
        "missing_header",
        "bad_timestamp",
        "bad_signature",
        "bad_body",
        "signature_mismatch",
        "timestamp_skew",
    }
)

_TIMESTAMP = re.compile(r"[0-9]{1,12}")
_SIGNATURE = re.compile(r"v0=[0-9a-f]{64}")


class SignatureError(Exception):
    """The request is not authentic. `reason` is one of REASONS."""

    def __init__(self, reason: str) -> None:
        if reason not in REASONS:
            raise ValueError("Unknown signature failure reason.")
        super().__init__(reason)
        self.reason = reason


def verify(
    secret: str,
    timestamp: str | None,
    signature: str | None,
    raw_body: bytes,
    now: float,
    *,
    max_skew_seconds: int = MAX_SKEW_SECONDS,
) -> None:
    """Return None if the request is authentic, else raise SignatureError.

    `timestamp` and `signature` are the header values as received (None when
    the header is absent). `now` is seconds since the epoch.
    """
    if type(max_skew_seconds) is not int or not 0 < max_skew_seconds <= MAX_SKEW_SECONDS:
        raise ValueError("max_skew_seconds must be an integer from 1 to 300.")
    if (
        isinstance(now, bool)
        or not isinstance(now, (int, float))
        or not math.isfinite(now)
    ):
        raise ValueError("now must be a finite number of seconds.")

    if type(secret) is not str or not secret.strip():
        raise SignatureError("no_secret")
    try:
        key = secret.encode("utf-8")
    except UnicodeEncodeError:
        raise SignatureError("no_secret") from None

    if timestamp is None or signature is None:
        raise SignatureError("missing_header")
    if type(timestamp) is not str or _TIMESTAMP.fullmatch(timestamp) is None:
        raise SignatureError("bad_timestamp")
    if type(signature) is not str or _SIGNATURE.fullmatch(signature) is None:
        raise SignatureError("bad_signature")
    if type(raw_body) is not bytes:
        raise SignatureError("bad_body")

    message = b"v0:" + timestamp.encode("ascii") + b":" + raw_body
    digest = hmac.new(key, message, hashlib.sha256).hexdigest()
    expected = f"{SIGNATURE_VERSION}={digest}"
    if not hmac.compare_digest(expected.encode("ascii"), signature.encode("ascii")):
        raise SignatureError("signature_mismatch")

    if abs(now - int(timestamp)) > max_skew_seconds:
        raise SignatureError("timestamp_skew")
