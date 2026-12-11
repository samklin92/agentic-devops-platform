# Tests for app/api/slack/signing.py (M4 step 4a).

import hashlib
import hmac
import json
import logging
import urllib.parse

import pytest
from pydantic import SecretStr

from app.api.slack import signing
from app.api.slack.signing import (
    MAX_SKEW_SECONDS,
    REASONS,
    SIGNATURE_HEADER,
    TIMESTAMP_HEADER,
    SignatureError,
    verify,
)

# ---- Slack's worked example, pinned verbatim ----
# From "Validating a request" at
# https://docs.slack.dev/authentication/verifying-requests-from-slack
# (fetched during M4 step 4a). Do not retype these from memory; if Slack ever
# changes the page, replace all four values together from the page.
DOC_SECRET = "8f742231b10e8888abcd99yyyzzz85a5"
DOC_TIMESTAMP = "1531420618"
DOC_BODY = (
    b"token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow"
    b"&channel_id=G8PSS9T3V&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner"
    b"&command=%2Fwebhook-collect&text=&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands"
    b"%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN"
    b"&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c"
)
DOC_SIGNATURE = "v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503"
DOC_NOW = int(DOC_TIMESTAMP)

# ---- helpers (an independent recipe, never a call into the module) ----

SECRET = "test-signing-secret-0123456789abcdef"
NOW = 1_800_000_000
TS = str(NOW)
BODY = b"payload=%7B%22type%22%3A%22block_actions%22%7D"
FORGED = "v0=" + "0" * 64
_AUTO = object()


def sign(secret: str, timestamp: str, body: bytes) -> str:
    base = b"v0:" + timestamp.encode() + b":" + body
    return "v0=" + hmac.new(secret.encode(), base, hashlib.sha256).hexdigest()


def call(*, secret=SECRET, timestamp=TS, signature=_AUTO, body=BODY, now=NOW, **kw):
    if signature is _AUTO:
        signature = sign(SECRET, str(timestamp), body if isinstance(body, bytes) else b"")
    return verify(secret, timestamp, signature, body, now, **kw)


def reason(**kw) -> str:
    with pytest.raises(SignatureError) as error:
        call(**kw)
    return error.value.reason


# ---- Slack's example ----


def test_the_worked_example_from_slacks_documentation_verifies():
    assert verify(DOC_SECRET, DOC_TIMESTAMP, DOC_SIGNATURE, DOC_BODY, DOC_NOW) is None


def test_our_independent_recipe_reproduces_slacks_published_signature():
    assert sign(DOC_SECRET, DOC_TIMESTAMP, DOC_BODY) == DOC_SIGNATURE


def test_the_worked_example_is_authentic_but_stale_today():
    assert reason_of_doc(now=NOW) == "timestamp_skew"


def reason_of_doc(now):
    with pytest.raises(SignatureError) as error:
        verify(DOC_SECRET, DOC_TIMESTAMP, DOC_SIGNATURE, DOC_BODY, now)
    return error.value.reason


@pytest.mark.parametrize(
    "secret, timestamp, signature, body",
    [
        (DOC_SECRET[:-1] + "6", DOC_TIMESTAMP, DOC_SIGNATURE, DOC_BODY),
        (DOC_SECRET, "1531420619", DOC_SIGNATURE, DOC_BODY),
        (DOC_SECRET, DOC_TIMESTAMP, DOC_SIGNATURE[:-1] + "4", DOC_BODY),
        (DOC_SECRET, DOC_TIMESTAMP, DOC_SIGNATURE, DOC_BODY + b"&x=1"),
        (DOC_SECRET, DOC_TIMESTAMP, DOC_SIGNATURE, DOC_BODY[:-1]),
        (DOC_SECRET, DOC_TIMESTAMP, DOC_SIGNATURE, DOC_BODY.replace(b"%2F", b"/", 1)),
    ],
)
def test_any_single_change_to_the_worked_example_is_a_mismatch(
    secret, timestamp, signature, body
):
    with pytest.raises(SignatureError) as error:
        verify(secret, timestamp, signature, body, DOC_NOW)
    assert error.value.reason == "signature_mismatch"


# ---- bodies we sign ourselves ----


def _block_actions_body(ensure_ascii: bool) -> bytes:
    payload = {
        "type": "block_actions",
        "user": {"id": "U012ABCDEF", "name": "José Müller 日本語 🚀"},
        "team": {"id": "T012ABCDE"},
        "api_app_id": "A012ABC",
        "actions": [
            {
                "action_id": "adp_approve",
                "value": "inc-1:act-1",
                "text": {"type": "plain_text", "text": "Approve ✅ 100% «ok» a+b=c & d"},
            }
        ],
        "response_url": "https://hooks.slack.com/actions/T012ABCDE/1234567890/abcdefghijklmnop",
    }
    text = json.dumps(payload, ensure_ascii=ensure_ascii)
    return urllib.parse.urlencode({"payload": text}).encode("ascii")


@pytest.mark.parametrize("ensure_ascii", [False, True])
def test_a_block_actions_body_with_non_ascii_and_percent_encoding_verifies(ensure_ascii):
    body = _block_actions_body(ensure_ascii)
    assert body.isascii() and b"%" in body
    decoded = urllib.parse.parse_qs(body.decode("ascii"))["payload"][0]
    assert json.loads(decoded)["user"]["name"] == "José Müller 日本語 🚀"
    assert call(body=body) is None


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"payload=\xc3\xa9%20%25+%2B",
        b"payload=\xff\xfe\x00\x80",
        b"a=1\r\n\r\n",
        b"\x00" * 64,
        b"x" * (1 << 20),
    ],
    ids=["empty", "utf8-and-escapes", "invalid-utf8", "crlf", "nul-bytes", "one-mebibyte"],
)
def test_the_signature_is_over_the_bytes_exactly_as_received(body):
    assert call(body=body) is None


def test_a_body_that_was_parsed_and_re_encoded_no_longer_verifies():
    raw = b"payload=%7B%22a%22%3A%22%7E%22%7D"
    parsed = urllib.parse.parse_qs(raw.decode("ascii"))
    reencoded = urllib.parse.urlencode(parsed, doseq=True).encode("ascii")
    assert reencoded != raw  # %7E (a tilde) comes back as a literal "~"
    assert call(body=raw) is None
    assert reason(body=reencoded, signature=sign(SECRET, TS, raw)) == "signature_mismatch"


@pytest.mark.parametrize("index", range(len(BODY)))
def test_changing_any_single_byte_of_the_body_is_a_mismatch(index):
    changed = bytearray(BODY)
    changed[index] ^= 0x01
    assert reason(body=bytes(changed), signature=sign(SECRET, TS, BODY)) == "signature_mismatch"


# ---- the negative matrix ----


def test_a_wrong_secret_is_a_mismatch():
    assert reason(secret=SECRET + "x") == "signature_mismatch"
    assert reason(secret=SECRET[:-1]) == "signature_mismatch"


def test_a_timestamp_that_was_not_signed_is_a_mismatch():
    signature = sign(SECRET, TS, BODY)
    assert reason(timestamp=str(NOW + 1), signature=signature) == "signature_mismatch"


def test_a_signature_for_another_body_is_a_mismatch():
    assert reason(signature=sign(SECRET, TS, BODY + b"&x=1")) == "signature_mismatch"
    assert reason(signature=FORGED) == "signature_mismatch"


@pytest.mark.parametrize(
    "signature",
    [
        "",
        "v0=",
        "v1=" + "a" * 64,
        "V0=" + "a" * 64,
        "a" * 64,
        "v0=" + "a" * 63,
        "v0=" + "a" * 65,
        "v0=" + "A" * 64,
        "v0=" + "g" * 64,
        " v0=" + "a" * 64,
        "v0=" + "a" * 64 + " ",
        "v0=" + "a" * 64 + "\n",
        "v0=" + "é" * 64,
        "v0=" + "a" * 32 + "\x00" + "a" * 31,
        123,
        b"v0=" + b"a" * 64,
    ],
)
def test_a_signature_that_is_not_exactly_v0_and_64_lowercase_hex_is_refused(signature):
    assert reason(signature=signature) == "bad_signature"


def test_the_uppercase_form_of_a_valid_signature_is_refused():
    assert reason(signature=sign(SECRET, TS, BODY).upper().replace("V0=", "v0=")) == "bad_signature"


@pytest.mark.parametrize(
    "timestamp",
    [
        "",
        "abc",
        "-1",
        "+1",
        " 1531420618",
        "1531420618 ",
        "1531420618\n",
        "15314.20618",
        "1531420618.0",
        "0x5b4a8d2a",
        "１５３１４２０６１８",
        "1" * 13,
        1531420618,
        b"1531420618",
    ],
)
def test_a_timestamp_that_is_not_plain_ascii_digits_is_refused(timestamp):
    assert reason(timestamp=timestamp) == "bad_timestamp"


def test_a_missing_header_is_refused():
    assert reason(timestamp=None) == "missing_header"
    assert reason(signature=None) == "missing_header"
    assert reason(timestamp=None, signature=None) == "missing_header"


@pytest.mark.parametrize(
    "body", ["payload=x", bytearray(b"payload=x"), memoryview(b"payload=x"), None, 5]
)
def test_only_bytes_are_accepted_as_a_body(body):
    assert reason(body=body, signature=FORGED) == "bad_body"


@pytest.mark.parametrize(
    "secret", ["", " ", "   ", "\t\n", None, 123, b"secret", SecretStr("secret"), "\ud800abc"]
)
def test_a_missing_or_unusable_secret_refuses_everything(secret):
    assert reason(secret=secret) == "no_secret"


def test_a_request_signed_with_an_empty_key_does_not_verify():
    forged = sign("", TS, BODY)
    for secret in ("", "   "):
        with pytest.raises(SignatureError) as error:
            verify(secret, TS, forged, BODY, NOW)
        assert error.value.reason == "no_secret"


# ---- the timestamp window ----


@pytest.mark.parametrize("delta", [0, 1, -1, 299, -299, 300, -300, 299.9, -299.9])
def test_a_timestamp_within_300_seconds_either_way_is_accepted(delta):
    assert call(now=NOW + delta) is None


@pytest.mark.parametrize("delta", [300.5, -300.5, 301, -301, 3600, -3600, 86400 * 365])
def test_a_timestamp_more_than_300_seconds_away_either_way_is_refused(delta):
    assert reason(now=NOW + delta) == "timestamp_skew"


def test_a_narrower_window_can_be_configured_but_never_a_wider_one():
    assert call(now=NOW + 60, max_skew_seconds=60) is None
    assert reason(now=NOW + 61, max_skew_seconds=60) == "timestamp_skew"
    assert reason(now=NOW - 61, max_skew_seconds=60) == "timestamp_skew"
    assert MAX_SKEW_SECONDS == 300


@pytest.mark.parametrize("value", [0, -1, 301, 1000, True, 1.5, "300", None])
def test_a_bad_window_is_a_programming_error(value):
    with pytest.raises(ValueError):
        call(max_skew_seconds=value)


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf"), "1", None, True])
def test_a_bad_clock_value_is_a_programming_error(value):
    with pytest.raises(ValueError):
        call(now=value)


def test_a_stale_forgery_is_a_mismatch_and_a_stale_authentic_request_is_a_skew():
    assert reason(now=NOW + 10_000, signature=FORGED) == "signature_mismatch"
    assert reason(now=NOW + 10_000) == "timestamp_skew"
    assert reason(signature=FORGED) == "signature_mismatch"


# ---- the contract ----


def test_the_header_names_are_the_documented_lowercase_names():
    assert SIGNATURE_HEADER == "x-slack-signature"
    assert TIMESTAMP_HEADER == "x-slack-request-timestamp"


def test_the_reason_codes_are_a_closed_set():
    assert REASONS == {
        "no_secret",
        "missing_header",
        "bad_timestamp",
        "bad_signature",
        "bad_body",
        "signature_mismatch",
        "timestamp_skew",
    }
    with pytest.raises(ValueError):
        SignatureError("because")


def test_every_failure_is_a_signature_error_with_a_known_reason():
    cases = [
        dict(secret=None),
        dict(timestamp=None),
        dict(timestamp="x"),
        dict(signature=None),
        dict(signature="nope"),
        dict(signature=FORGED),
        dict(body="text", signature=FORGED),
        dict(now=NOW + 10_000),
    ]
    for kw in cases:
        with pytest.raises(SignatureError) as error:
            call(**kw)
        assert error.value.reason in REASONS


def test_an_error_carries_only_its_reason():
    secret = "very-secret-value-xyz"
    body = b"payload=SENSITIVE"
    with pytest.raises(SignatureError) as error:
        verify(secret, TS, FORGED, body, NOW)
    text = " ".join([str(error.value), repr(error.value), repr(error.value.args)])
    for leaked in (secret, FORGED, "SENSITIVE", TS):
        assert leaked not in text
    assert str(error.value) == error.value.reason


def test_verify_never_logs(caplog):
    caplog.set_level(logging.DEBUG)
    assert call() is None
    for kw in (dict(signature=FORGED), dict(timestamp=None), dict(now=NOW + 10_000)):
        with pytest.raises(SignatureError):
            call(**kw)
    assert caplog.records == []


def test_the_comparison_is_constant_time_on_bytes(monkeypatch):
    seen = []
    real = hmac.compare_digest

    def spy(a, b):
        seen.append((type(a), type(b)))
        return real(a, b)

    monkeypatch.setattr(signing.hmac, "compare_digest", spy)
    assert call() is None
    assert seen == [(bytes, bytes)]
