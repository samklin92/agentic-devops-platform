# Tests for charge_principal and current_principal (M4 step 4b, commit 1).
#
# Characterization only: they pin what the code did before the extraction,
# with fake limiters and requests, so no app is needed.

import inspect
from types import SimpleNamespace

import pytest

from app.api import auth
from app.api.auth import Principal, charge_principal, current_principal
from app.api.errors import ApiError

ALICE = Principal("alice", {"viewer"})


class FakeLimiter:
    def __init__(self, retry=None, on_consume=None):
        self.retry = retry
        self.keys = []
        self.on_consume = on_consume

    def consume(self, key):
        self.keys.append(key)
        if self.on_consume is not None:
            self.on_consume(key)
        return self.retry


def make_request(principal_limiter, authenticator=None, with_state=True):
    limiters = SimpleNamespace(principal=principal_limiter, auth_failures=FakeLimiter())
    state = SimpleNamespace(limiters=limiters, authenticator=authenticator)
    request = SimpleNamespace(app=SimpleNamespace(state=state))
    if with_state:
        request.state = SimpleNamespace()
    return request


@pytest.fixture
def events(monkeypatch):
    recorded = []
    monkeypatch.setattr(
        auth, "emit_event", lambda request, name, **fields: recorded.append((name, fields))
    )
    return recorded


def test_charge_principal_takes_one_token_from_the_principals_own_bucket(events):
    limiter = FakeLimiter()
    request = make_request(limiter)
    assert charge_principal(request, ALICE) is None
    assert limiter.keys == ["alice"]
    assert request.app.state.limiters.auth_failures.keys == []
    assert events == []


def test_charge_principal_past_the_budget_is_an_audited_429(events):
    request = make_request(FakeLimiter(retry=7))
    with pytest.raises(ApiError) as error:
        charge_principal(request, ALICE)
    assert error.value.status_code == 429
    assert error.value.audited is True
    assert events == [
        ("rate_limited", {"bucket": "principal", "retry_after": 7, "status": 429})
    ]


def test_charge_principal_never_touches_the_request_state(events):
    request = make_request(FakeLimiter(), with_state=False)
    assert not hasattr(request, "state")
    assert charge_principal(request, ALICE) is None


def test_charge_principal_takes_the_request_and_the_principal():
    parameters = list(inspect.signature(charge_principal).parameters)
    assert parameters == ["request", "principal"]


def test_current_principal_sets_the_principal_id_before_it_charges(events):
    seen = []
    request = make_request(None)
    limiter = FakeLimiter(
        on_consume=lambda key: seen.append(getattr(request.state, "principal_id", None))
    )
    request.app.state.limiters.principal = limiter
    request.app.state.authenticator = SimpleNamespace(authenticate=lambda r: ALICE)
    assert current_principal(request) is ALICE
    assert seen == ["alice"]
    assert limiter.keys == ["alice"]


def test_current_principal_charges_through_charge_principal(monkeypatch):
    calls = []
    monkeypatch.setattr(
        auth, "charge_principal", lambda request, principal: calls.append((request, principal))
    )
    request = make_request(FakeLimiter(retry=99))  # would refuse if it were used directly
    request.app.state.authenticator = SimpleNamespace(authenticate=lambda r: ALICE)
    assert current_principal(request) is ALICE
    assert calls == [(request, ALICE)]


def test_a_429_from_the_principal_bucket_propagates_with_the_id_already_set(events):
    request = make_request(FakeLimiter(retry=3))
    request.app.state.authenticator = SimpleNamespace(authenticate=lambda r: ALICE)
    with pytest.raises(ApiError) as error:
        current_principal(request)
    assert error.value.status_code == 429
    assert request.state.principal_id == "alice"
    assert events == [
        ("rate_limited", {"bucket": "principal", "retry_after": 3, "status": 429})
    ]
