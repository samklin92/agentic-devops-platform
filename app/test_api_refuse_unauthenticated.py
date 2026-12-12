# Tests for refuse_unauthenticated and current_principal (M4 step 4c-0).
#
# Characterization only: they pin what the failed-authentication branch of
# current_principal did before the extraction, with fake limiters and requests.

import inspect
from types import SimpleNamespace

import pytest

from app.api import auth
from app.api.auth import Principal, current_principal, refuse_unauthenticated, unauthorized
from app.api.errors import ApiError

ALICE = Principal("alice", {"viewer"})
CLIENT = "203.0.113.7"


class FakeLimiter:
    def __init__(self, retry=None):
        self.retry = retry
        self.keys = []

    def consume(self, key):
        self.keys.append(key)
        return self.retry


def make_request(auth_limiter, authenticator=None, principal_limiter=None):
    limiters = SimpleNamespace(
        auth_failures=auth_limiter, principal=principal_limiter or FakeLimiter()
    )
    state = SimpleNamespace(limiters=limiters, authenticator=authenticator)
    return SimpleNamespace(
        client=SimpleNamespace(host=CLIENT),
        app=SimpleNamespace(state=state),
        state=SimpleNamespace(),
    )


@pytest.fixture
def events(monkeypatch):
    recorded = []
    monkeypatch.setattr(
        auth, "emit_event", lambda request, name, **fields: recorded.append((name, fields))
    )
    return recorded


def raiser(error):
    def authenticate(request):
        raise error

    return SimpleNamespace(authenticate=authenticate)


# ---- the helper ----


def test_within_budget_the_callers_own_401_is_raised_audited_and_charged_to_the_address(events):
    limiter = FakeLimiter()
    request = make_request(limiter)
    error = unauthorized()
    with pytest.raises(ApiError) as raised:
        refuse_unauthenticated(request, error)
    assert raised.value is error
    assert error.status_code == 401 and error.audited is True
    assert limiter.keys == [CLIENT]
    assert events == [("authentication_failed", {"status": 401, "code": "unauthorized"})]


def test_past_the_budget_the_answer_is_an_audited_429_without_the_original_context(events):
    limiter = FakeLimiter(retry=9)
    request = make_request(limiter)
    error = unauthorized()
    with pytest.raises(ApiError) as raised:
        try:
            raise error
        except ApiError as caught:
            refuse_unauthenticated(request, caught)
    assert raised.value is not error
    assert raised.value.status_code == 429 and raised.value.audited is True
    assert raised.value.__suppress_context__ is True
    assert error.audited is False  # the original was not the answer
    assert limiter.keys == [CLIENT]
    assert events == [
        ("rate_limited", {"bucket": "auth_failures", "retry_after": 9, "status": 429})
    ]


def test_a_reason_is_recorded_on_the_401_event_only(events):
    refused = FakeLimiter()
    with pytest.raises(ApiError):
        refuse_unauthenticated(make_request(refused), unauthorized(), reason="signature_mismatch")
    throttled = FakeLimiter(retry=3)
    with pytest.raises(ApiError):
        refuse_unauthenticated(make_request(throttled), unauthorized(), reason="signature_mismatch")
    assert events == [
        ("authentication_failed",
         {"status": 401, "code": "unauthorized", "reason": "signature_mismatch"}),
        ("rate_limited", {"bucket": "auth_failures", "retry_after": 3, "status": 429}),
    ]


def test_the_helper_takes_the_request_the_error_and_a_keyword_only_reason():
    parameters = inspect.signature(refuse_unauthenticated).parameters
    assert list(parameters) == ["request", "error", "reason"]
    assert parameters["reason"].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["reason"].default is None


# ---- current_principal ----


def test_current_principal_hands_a_401_to_the_helper_with_no_reason(monkeypatch):
    calls = []
    error = unauthorized()

    def helper(request, caught, **kw):
        calls.append((request, caught, kw))
        raise caught

    monkeypatch.setattr(auth, "refuse_unauthenticated", helper)
    request = make_request(FakeLimiter(), authenticator=raiser(error))
    with pytest.raises(ApiError) as raised:
        current_principal(request)
    assert raised.value is error
    assert calls == [(request, error, {})]


def test_a_failed_login_is_charged_to_the_address_end_to_end(events):
    limiter = FakeLimiter()
    request = make_request(limiter, authenticator=raiser(unauthorized()))
    with pytest.raises(ApiError) as raised:
        current_principal(request)
    assert raised.value.status_code == 401 and raised.value.audited is True
    assert limiter.keys == [CLIENT]
    assert events == [("authentication_failed", {"status": 401, "code": "unauthorized"})]
    assert not hasattr(request.state, "principal_id")


def test_an_error_that_is_not_a_401_is_not_charged_and_passes_through(events):
    limiter = FakeLimiter()
    boom = ApiError(500, "internal", "broken")
    request = make_request(limiter, authenticator=raiser(boom))
    with pytest.raises(ApiError) as raised:
        current_principal(request)
    assert raised.value is boom and boom.audited is False
    assert limiter.keys == []
    assert events == []


def test_a_valid_login_never_touches_the_failed_authentication_bucket(events):
    failures = FakeLimiter(retry=5)  # would refuse if it were ever used
    principal_bucket = FakeLimiter()
    request = make_request(
        failures,
        authenticator=SimpleNamespace(authenticate=lambda r: ALICE),
        principal_limiter=principal_bucket,
    )
    assert current_principal(request) is ALICE
    assert failures.keys == []
    assert principal_bucket.keys == ["alice"]
    assert request.state.principal_id == "alice"
