# Tests for DecisionOutcome, submit_decision and _respond (M4 step 4b, commit 3).
#
# Characterization only: they pin what `decide` did before the extraction, with
# a fake registry, runner and futures, so no app and no graph are needed.

import json
from concurrent.futures import Future
from contextlib import contextmanager
from types import SimpleNamespace

import pytest
from fastapi.responses import JSONResponse

from app.api import routes_decisions
from app.api.auth import Principal
from app.api.decisions import DecisionResult
from app.api.errors import ApiError
from app.api.routes_decisions import OUTCOME_KINDS, DecisionOutcome, submit_decision
from app.api.schemas import CreatedIncident

BOB = Principal("bob", {"approver"})
VIEW = object()


class RecordingFuture(Future):
    def __init__(self, result=None, error=None):
        super().__init__()
        self.timeouts = []
        if error is not None:
            self.set_exception(error)
        elif result is not None:
            self.set_result(result)

    def result(self, timeout=None):
        self.timeouts.append(timeout)
        return super().result(timeout)


class FakeRegistry:
    def __init__(self, log, claims, current=None):
        self.log = log
        self.claims = list(claims)
        self.current = current

    def transition(self, incident_id, froms, to, code=None):
        self.log.append(("transition", incident_id, froms, to))
        return self.claims.pop(0) if self.claims else True

    def get(self, incident_id):
        return self.current


class FakeTicket:
    def __init__(self, future, log, error=None):
        self.future = future
        self.log = log
        self.error = error
        self.submitted = []

    def submit(self, fn):
        self.log.append("submit")
        self.submitted.append(fn)
        if self.error is not None:
            raise self.error
        return self.future


class FakeRunner:
    def __init__(self, ticket, log):
        self.ticket = ticket
        self.log = log
        self.admitted = 0

    @contextmanager
    def admit(self):
        self.admitted += 1
        self.log.append("admit")
        yield self.ticket


@pytest.fixture
def log(monkeypatch):
    """Records, in order, every event, state read and view build."""
    entries = []
    monkeypatch.setattr(
        routes_decisions, "emit_event",
        lambda request, name, **fields: entries.append(("event", name, fields)),
    )

    def read_state(*args):
        entries.append(("read_state",) + args)
        return ("values", "pending")

    def build_view(current, values, pending):
        entries.append(("view", current, values, pending))
        return VIEW

    monkeypatch.setattr(routes_decisions, "read_state", read_state)
    monkeypatch.setattr(routes_decisions, "build_incident_view", build_view)
    return entries


def world(log, future, claims=(True,), current=None, submit_error=None, timeout=30):
    registry = FakeRegistry(log, claims, current)
    ticket = FakeTicket(future, log, submit_error)
    runner = FakeRunner(ticket, log)
    state = SimpleNamespace(
        registry=registry,
        runner=runner,
        settings=SimpleNamespace(decision_timeout_seconds=timeout, checkpoint_db_path="db"),
        investigators="inv",
    )
    request = SimpleNamespace(app=SimpleNamespace(state=state))
    record = SimpleNamespace(incident_id="inc-1", run_state="awaiting_approval")
    return SimpleNamespace(
        request=request, record=record, registry=registry, runner=runner, ticket=ticket
    )


def done(result):
    return RecordingFuture(result=result)


def run(w, body=None, **kw):
    body = {"approved": True} if body is None else body
    return submit_decision(w.request, w.record, BOB, body, **kw)


def events(log):
    return [entry for entry in log if entry[0] == "event"]


APPLIED = DecisionResult("applied", "completed")
REJECTED = DecisionResult(
    "rejected", "awaiting_approval", code="wrong_type", attempt=1, attempts_remaining=4
)
EXHAUSTED = DecisionResult(
    "exhausted", "escalated", code="too_many", attempt=5, attempts_remaining=0, outcome="escalated"
)
STALE = DecisionResult("stale", "completed")
FAILED = DecisionResult("failed", "awaiting_approval")


# ---- the outcome ----


def test_the_outcome_kinds_are_exactly_these_six():
    assert OUTCOME_KINDS == {"applied", "rejected", "exhausted", "stale", "failed", "timeout"}


def test_an_outcome_is_immutable_and_carries_only_what_its_kind_needs():
    outcome = DecisionOutcome("applied", result=APPLIED, view=VIEW)
    with pytest.raises(Exception):
        outcome.kind = "failed"
    DecisionOutcome("timeout", future=Future())
    for kind in ("rejected", "exhausted", "stale", "failed"):
        DecisionOutcome(kind, result=REJECTED)


@pytest.mark.parametrize(
    "kind, kwargs",
    [
        ("bogus", {}),
        ("applied", {"result": APPLIED}),
        ("applied", {"view": VIEW}),
        ("applied", {"result": APPLIED, "view": VIEW, "future": Future()}),
        ("timeout", {}),
        ("timeout", {"future": Future(), "result": APPLIED}),
        ("timeout", {"future": Future(), "view": VIEW}),
        ("rejected", {}),
        ("rejected", {"result": REJECTED, "view": VIEW}),
        ("stale", {"result": STALE, "future": Future()}),
        ("failed", {}),
    ],
)
def test_an_outcome_that_does_not_fit_its_kind_is_refused(kind, kwargs):
    with pytest.raises(ValueError):
        DecisionOutcome(kind, **kwargs)


# ---- the event comes before the response ----


def test_applied_emits_the_event_first_then_reads_state_then_builds_the_view(log):
    w = world(log, done(APPLIED))
    outcome = run(w)
    assert outcome.kind == "applied" and outcome.view is VIEW and outcome.result is APPLIED
    steps = [entry[0] for entry in log if entry[0] in ("event", "read_state", "view")]
    assert steps == ["event", "read_state", "view"]
    assert events(log) == [
        ("event", "decision_outcome", {
            "decision": "applied", "run_state": "completed", "outcome": None,
            "code": None, "attempt": None, "attempts_remaining": None,
        })
    ]


def test_the_view_is_built_from_the_current_record_when_the_registry_has_one(log):
    fresh = SimpleNamespace(incident_id="inc-1", run_state="completed")
    w = world(log, done(APPLIED), current=fresh)
    run(w)
    assert ("read_state", "db", "inv", "inc-1") in log
    assert ("view", fresh, "values", "pending") in log


def test_the_view_falls_back_to_the_record_when_the_registry_has_none(log):
    w = world(log, done(APPLIED), current=None)
    run(w)
    assert ("view", w.record, "values", "pending") in log


@pytest.mark.parametrize(
    "result, kind, event",
    [
        (REJECTED, "rejected", {
            "decision": "rejected", "run_state": "awaiting_approval", "outcome": None,
            "code": "wrong_type", "attempt": 1, "attempts_remaining": 4}),
        (EXHAUSTED, "exhausted", {
            "decision": "exhausted", "run_state": "escalated", "outcome": "escalated",
            "code": "too_many", "attempt": 5, "attempts_remaining": 0}),
        (STALE, "stale", {
            "decision": "stale", "run_state": "completed", "outcome": None,
            "code": None, "attempt": None, "attempts_remaining": None}),
        (FAILED, "failed", {
            "decision": "failed", "run_state": "awaiting_approval", "outcome": None,
            "code": None, "attempt": None, "attempts_remaining": None}),
    ],
)
def test_every_other_result_emits_its_event_and_builds_no_view(log, result, kind, event):
    w = world(log, done(result))
    outcome = run(w)
    assert outcome.kind == kind and outcome.result is result and outcome.view is None
    assert events(log) == [("event", "decision_outcome", event)]
    assert not [entry for entry in log if entry[0] in ("read_state", "view")]


def test_an_unknown_result_kind_is_a_failure_but_the_event_keeps_the_raw_kind(log):
    w = world(log, done(DecisionResult("weird", "x")))
    outcome = run(w)
    assert outcome.kind == "failed"
    assert events(log)[0][2]["decision"] == "weird"


def test_via_is_accepted_and_not_recorded(log):
    first = world(log, done(APPLIED))
    run(first, via="api")
    second = world(log, done(APPLIED))
    run(second, via="slack")
    recorded = events(log)
    assert len(recorded) == 2 and recorded[0] == recorded[1]
    assert "via" not in recorded[0][2]


# ---- the timeout ----


def test_a_slow_decision_is_a_timeout_outcome_with_the_future_and_the_old_event(log):
    future = RecordingFuture()  # never settles
    w = world(log, future, timeout=0.05)
    outcome = run(w)
    assert outcome.kind == "timeout" and outcome.future is future and outcome.result is None
    assert events(log) == [
        ("event", "decision_outcome", {"decision": "timeout", "run_state": "deciding"})
    ]
    assert not [entry for entry in log if entry[0] in ("read_state", "view")]


def test_the_wait_defaults_to_the_settings_timeout_and_can_be_overridden(log):
    default = RecordingFuture(result=APPLIED)
    run(world(log, default, timeout=17))
    assert default.timeouts == [17]
    override = RecordingFuture(result=APPLIED)
    run(world(log, override, timeout=17), wait_seconds=2.0)
    assert override.timeouts == [2.0]


def test_a_worker_failure_propagates_unchanged(log):
    boom = RuntimeError("worker failed")
    w = world(log, RecordingFuture(error=boom))
    with pytest.raises(RuntimeError) as error:
        run(w)
    assert error.value is boom
    assert events(log) == []


# ---- the body, the claim and the capacity ----


def test_unknown_keys_are_refused_before_capacity_or_the_claim(log):
    w = world(log, done(APPLIED))
    with pytest.raises(ApiError) as error:
        run(w, body={"approved": True, "decided_by": "mallory"})
    assert error.value.status_code == 422
    assert w.runner.admitted == 0
    assert "submit" not in log and not [e for e in log if e[0] == "transition"]


def test_the_decider_in_the_payload_is_the_principal(log):
    w = world(log, done(APPLIED))
    run(w, body={"approved": True, "reason": "ok"})
    fn = w.ticket.submitted[0]
    assert fn.func is routes_decisions.apply_decision
    assert fn.args == (
        "db", "inv", w.registry, "inc-1",
        {"approved": True, "reason": "ok", "decided_by": "bob"},
    )


def test_exactly_one_claim_is_taken_and_before_the_submit(log):
    w = world(log, done(APPLIED))
    run(w)
    order = [entry for entry in log if entry == "submit" or entry[0] == "transition"]
    assert order == [
        ("transition", "inc-1", ("awaiting_approval",), "deciding"),
        "submit",
    ]
    assert w.runner.admitted == 1


@pytest.mark.parametrize(
    "current_state, code",
    [("deciding", "decision_in_progress"), ("completed", "not_awaiting_approval")],
)
def test_a_lost_claim_is_a_409_and_nothing_is_submitted(log, current_state, code):
    current = SimpleNamespace(incident_id="inc-1", run_state=current_state)
    w = world(log, done(APPLIED), claims=(False,), current=current)
    with pytest.raises(ApiError) as error:
        run(w)
    assert error.value.status_code == 409 and error.value.code == code
    assert w.ticket.submitted == []
    assert events(log) == []


def test_a_lost_claim_on_a_vanished_incident_is_not_awaiting_approval(log):
    w = world(log, done(APPLIED), claims=(False,), current=None)
    with pytest.raises(ApiError) as error:
        run(w)
    assert error.value.status_code == 409 and error.value.code == "not_awaiting_approval"


def test_a_failed_submit_hands_the_incident_back_and_propagates(log):
    boom = RuntimeError("no worker")
    w = world(log, done(APPLIED), submit_error=boom)
    with pytest.raises(RuntimeError) as error:
        run(w)
    assert error.value is boom
    transitions = [entry for entry in log if entry[0] == "transition"]
    assert transitions == [
        ("transition", "inc-1", ("awaiting_approval",), "deciding"),
        ("transition", "inc-1", ("deciding",), "awaiting_approval"),
    ]


# ---- turning an outcome into the route's response ----


def audited(error):
    error.audited = True
    return error


def test_applied_is_the_view():
    record = SimpleNamespace(incident_id="inc-1")
    outcome = DecisionOutcome("applied", result=APPLIED, view=VIEW)
    assert routes_decisions._respond(record, outcome) is VIEW


def test_a_timeout_is_a_202_with_a_location():
    record = SimpleNamespace(incident_id="inc-1")
    response = routes_decisions._respond(record, DecisionOutcome("timeout", future=Future()))
    assert isinstance(response, JSONResponse) and response.status_code == 202
    assert response.headers["location"] == "/incidents/inc-1"
    assert json.loads(response.body) == CreatedIncident(
        incident_id="inc-1", run_state="deciding"
    ).model_dump()


@pytest.mark.parametrize(
    "result, kind, detail",
    [
        (REJECTED, "rejected", {
            "code": "wrong_type", "attempt": 1, "attempts_remaining": 4,
            "run_state": "awaiting_approval"}),
        (EXHAUSTED, "exhausted", {
            "code": "too_many", "attempt": 5, "attempts_remaining": 0,
            "run_state": "escalated", "outcome": "escalated"}),
    ],
)
def test_a_rejected_or_exhausted_decision_is_an_audited_422(result, kind, detail):
    record = SimpleNamespace(incident_id="inc-1")
    with pytest.raises(ApiError) as error:
        routes_decisions._respond(record, DecisionOutcome(kind, result=result))
    expected = audited(ApiError(
        422, "decision_rejected", "The decision was not valid.", details=[detail]))
    assert vars(error.value) == vars(expected)


def test_a_stale_decision_is_an_audited_409():
    record = SimpleNamespace(incident_id="inc-1")
    with pytest.raises(ApiError) as error:
        routes_decisions._respond(record, DecisionOutcome("stale", result=STALE))
    expected = audited(ApiError(
        409, "not_awaiting_approval", "The incident is not waiting for a decision."))
    assert vars(error.value) == vars(expected)


def test_a_failure_is_an_audited_generic_500():
    record = SimpleNamespace(incident_id="inc-1")
    with pytest.raises(ApiError) as error:
        routes_decisions._respond(record, DecisionOutcome("failed", result=FAILED))
    expected = audited(ApiError(
        500, "decision_failed", "The decision could not be completed. Check the incident."))
    assert vars(error.value) == vars(expected)


def test_every_graph_result_kind_has_an_outcome_kind(log):
    for result in (APPLIED, REJECTED, EXHAUSTED, STALE, FAILED):
        outcome = run(world(log, done(result)))
        assert outcome.kind == result.kind
        assert outcome.kind in OUTCOME_KINDS
