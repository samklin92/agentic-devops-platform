# Tests for charge_and_authorize and deciding_record (M4 step 4b, commit 2).
#
# Characterization only: they pin what deciding_record did before the
# extraction, with fake limiters and requests, so no app is needed.

import inspect
from types import SimpleNamespace

import pytest

from app.api import routes_decisions
from app.api.auth import Principal, current_principal
from app.api.errors import ApiError
from app.api.routes_decisions import charge_and_authorize, deciding_record, visible_incident

BOB = Principal("bob", {"approver"})
RECORD = SimpleNamespace(incident_id="inc-1")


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


def make_request(limiter, allow_self_approval=False):
    state = SimpleNamespace(
        limiters=SimpleNamespace(decision=limiter),
        settings=SimpleNamespace(allow_self_approval=allow_self_approval),
    )
    return SimpleNamespace(app=SimpleNamespace(state=state))


@pytest.fixture
def log(monkeypatch):
    """Records, in order, every bucket charge, event and authorization."""
    entries = []
    monkeypatch.setattr(
        routes_decisions,
        "authorize_decision",
        lambda principal, record, **kw: entries.append(("authorize", principal, record, kw)),
    )
    monkeypatch.setattr(
        routes_decisions,
        "emit_event",
        lambda request, name, **fields: entries.append(("event", name, fields)),
    )
    return entries


@pytest.mark.parametrize("allow_self_approval", [False, True])
def test_a_decision_within_budget_is_charged_then_authorized(log, allow_self_approval):
    limiter = FakeLimiter(on_consume=lambda key: log.append(("consume", key)))
    request = make_request(limiter, allow_self_approval)
    assert charge_and_authorize(request, BOB, RECORD) is None
    assert log == [
        ("consume", ("bob", "inc-1")),
        ("authorize", BOB, RECORD, {"allow_self_approval": allow_self_approval}),
    ]


def test_past_the_budget_it_is_an_audited_429_and_nothing_is_authorized(log):
    request = make_request(FakeLimiter(retry=4))
    with pytest.raises(ApiError) as error:
        charge_and_authorize(request, BOB, RECORD)
    assert error.value.status_code == 429
    assert error.value.audited is True
    assert log == [
        ("event", "rate_limited", {"bucket": "decision", "retry_after": 4, "status": 429})
    ]


def test_a_refused_authorization_still_cost_a_token_and_propagates_unchanged(
    log, monkeypatch
):
    refusal = ApiError(403, "forbidden", "You may not do that.", reason="role_required")

    def refuse(principal, record, **kw):
        raise refusal

    monkeypatch.setattr(routes_decisions, "authorize_decision", refuse)
    limiter = FakeLimiter()
    with pytest.raises(ApiError) as error:
        charge_and_authorize(make_request(limiter), BOB, RECORD)
    assert error.value is refusal
    assert limiter.keys == [("bob", "inc-1")]
    assert log == []


def test_a_decision_within_budget_emits_no_event(log):
    charge_and_authorize(make_request(FakeLimiter()), BOB, RECORD)
    assert not [entry for entry in log if entry[0] == "event"]


def test_charge_and_authorize_takes_the_request_the_principal_and_the_record():
    assert list(inspect.signature(charge_and_authorize).parameters) == [
        "request", "principal", "record",
    ]


def test_deciding_record_keeps_its_dependency_signature():
    parameters = inspect.signature(deciding_record).parameters
    assert list(parameters) == ["request", "record", "principal"]
    assert parameters["record"].default.dependency is visible_incident
    assert parameters["principal"].default.dependency is current_principal


def test_deciding_record_delegates_and_returns_the_same_record(monkeypatch):
    calls = []
    monkeypatch.setattr(
        routes_decisions,
        "charge_and_authorize",
        lambda request, principal, record: calls.append((request, principal, record)),
    )
    request = object()
    assert deciding_record(request, RECORD, BOB) is RECORD
    assert calls == [(request, BOB, RECORD)]


def test_deciding_record_lets_a_refusal_through_unchanged(monkeypatch):
    refusal = ApiError(403, "forbidden", "You may not do that.", reason="role_required")

    def refuse(request, principal, record):
        raise refusal

    monkeypatch.setattr(routes_decisions, "charge_and_authorize", refuse)
    with pytest.raises(ApiError) as error:
        deciding_record(object(), RECORD, BOB)
    assert error.value is refusal
