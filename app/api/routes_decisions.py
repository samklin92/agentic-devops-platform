"""The decision endpoint.

Order of checks: authentication (401), visibility (404), authorization
(403), body (422), capacity (503), claim (409), then the decision runs on a
worker. A JSON body that cannot be parsed at all is refused (422) by the
framework before any of these.
"""

from concurrent.futures import Future
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass
from functools import partial
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Path, Request, Response
from fastapi.responses import JSONResponse

from app.api.audit import emit_event
from app.api.auth import Principal, current_principal
from app.api.authz import authorize_decision, visible_record
from app.api.decisions import ALLOWED_KEYS, DecisionResult, apply_decision, build_payload
from app.api.errors import ApiError
from app.api.graph_session import read_state
from app.api.ratelimit import rate_limited
from app.api.registry import IncidentRecord
from app.api.schemas import CreatedIncident, IncidentView, build_incident_view

router = APIRouter()
IncidentId = Annotated[str, Path(max_length=128)]


def visible_incident(
    incident_id: IncidentId,
    request: Request,
    principal: Principal = Depends(current_principal),
) -> IncidentRecord:
    return visible_record(request.app.state.registry, principal, incident_id)


def charge_and_authorize(
    request: Request, principal: Principal, record: IncidentRecord
) -> None:
    """Charge the decision bucket, then authorize the decision.

    The caller has already authenticated and checked visibility. The bucket
    is charged after visibility, so unknown or invisible ids never create
    one, and before authorization, so a caller who may not decide cannot
    hammer the endpoint. Shared by `deciding_record` and the Slack handler.
    """
    retry = request.app.state.limiters.decision.consume((principal.id, record.incident_id))
    if retry is not None:
        emit_event(request, "rate_limited", bucket="decision",
                   retry_after=retry, status=429)
        raise rate_limited(retry, audited=True)
    authorize_decision(
        principal, record,
        allow_self_approval=request.app.state.settings.allow_self_approval,
    )


def deciding_record(
    request: Request,
    record: IncidentRecord = Depends(visible_incident),
    principal: Principal = Depends(current_principal),
) -> IncidentRecord:
    charge_and_authorize(request, principal, record)
    return record


def _check_keys(body: dict[str, Any]) -> None:
    if set(body) - ALLOWED_KEYS:
        raise ApiError(
            422, "invalid_request", "The request is not valid.",
            details=[{"loc": ["body", "*"], "type": "extra_forbidden"}],
        )


def _audited(error: ApiError) -> ApiError:
    error.audited = True
    return error


OUTCOME_KINDS = frozenset(
    {"applied", "rejected", "exhausted", "stale", "failed", "timeout"}
)


@dataclass(frozen=True)
class DecisionOutcome:
    """What a decision request came to, before it becomes a response.

    `applied` carries the finished incident view; `rejected`, `exhausted`,
    `stale` and `failed` carry the graph's result; `timeout` carries the
    still-running future, so a caller can finish the answer later.
    """

    kind: str
    result: DecisionResult | None = None
    view: Any = None
    future: Future | None = None

    def __post_init__(self) -> None:
        if self.kind not in OUTCOME_KINDS:
            raise ValueError("Unknown decision outcome.")
        if self.kind == "timeout":
            fits = self.future is not None and self.result is None and self.view is None
        elif self.kind == "applied":
            fits = self.result is not None and self.view is not None and self.future is None
        else:
            fits = self.result is not None and self.view is None and self.future is None
        if not fits:
            raise ValueError("The outcome does not fit its kind.")


def _emit_outcome(request: Request, result: DecisionResult) -> None:
    asked_again = result.kind in ("rejected", "exhausted")
    emit_event(
        request, "decision_outcome", decision=result.kind, run_state=result.run_state,
        outcome=result.outcome, code=result.code,
        attempt=result.attempt if asked_again else None,
        attempts_remaining=result.attempts_remaining if asked_again else None,
    )


def _applied_view(request: Request, record: IncidentRecord):
    state = request.app.state
    values, pending = read_state(
        state.settings.checkpoint_db_path, state.investigators, record.incident_id)
    current = state.registry.get(record.incident_id) or record
    return build_incident_view(current, values, pending)


def _settled(request: Request, record: IncidentRecord, result: DecisionResult) -> DecisionOutcome:
    # The event comes first, before any response is built.
    _emit_outcome(request, result)
    if result.kind == "applied":
        return DecisionOutcome("applied", result=result, view=_applied_view(request, record))
    kind = result.kind if result.kind in ("rejected", "exhausted", "stale") else "failed"
    return DecisionOutcome(kind, result=result)


def submit_decision(
    request: Request,
    record: IncidentRecord,
    principal: Principal,
    body: dict[str, Any],
    *,
    wait_seconds: float | None = None,
    via: str = "api",
) -> DecisionOutcome:
    """Claim the incident, apply the decision on a worker and wait for it.

    The caller has already authenticated, checked visibility and called
    `charge_and_authorize`. This takes the one decision claim, so it must be
    called once per decision. The key check (422), capacity (RunnerSaturated)
    and claim (409) errors propagate exactly as they always did, and so does
    any failure raised by the worker.

    `wait_seconds` replaces the configured decision timeout. `via` names the
    channel; it is accepted now and recorded in the audit event from 4c.
    """
    _check_keys(body)
    payload = build_payload(body, principal.id)
    state = request.app.state
    registry = state.registry
    incident_id = record.incident_id

    # Capacity first: a refused request must leave the incident waiting.
    with state.runner.admit() as ticket:
        if not registry.transition(incident_id, ("awaiting_approval",), "deciding"):
            current = registry.get(incident_id)
            if current is not None and current.run_state == "deciding":
                raise ApiError(409, "decision_in_progress", "A decision is already being applied.")
            raise ApiError(409, "not_awaiting_approval", "The incident is not waiting for a decision.")
        try:
            future = ticket.submit(partial(
                apply_decision, state.settings.checkpoint_db_path,
                state.investigators, registry, incident_id, payload))
        except BaseException:
            registry.transition(incident_id, ("deciding",), "awaiting_approval")
            raise

    timeout = state.settings.decision_timeout_seconds if wait_seconds is None else wait_seconds
    try:
        result = future.result(timeout=timeout)
    except FutureTimeout:
        emit_event(request, "decision_outcome", decision="timeout", run_state="deciding")
        return DecisionOutcome("timeout", future=future)
    return _settled(request, record, result)


def _respond(record: IncidentRecord, outcome: DecisionOutcome):
    """The route's response for an outcome."""
    if outcome.kind == "applied":
        return outcome.view
    if outcome.kind == "timeout":
        incident_id = record.incident_id
        return JSONResponse(
            status_code=202,
            content=CreatedIncident(incident_id=incident_id, run_state="deciding").model_dump(),
            headers={"Location": f"/incidents/{incident_id}"},
        )
    result = outcome.result
    if outcome.kind in ("rejected", "exhausted"):
        detail: dict[str, Any] = {
            "code": result.code,
            "attempt": result.attempt,
            "attempts_remaining": result.attempts_remaining,
            "run_state": result.run_state,
        }
        if result.outcome:
            detail["outcome"] = result.outcome
        raise _audited(ApiError(
            422, "decision_rejected", "The decision was not valid.", details=[detail]))
    if outcome.kind == "stale":
        raise _audited(ApiError(
            409, "not_awaiting_approval", "The incident is not waiting for a decision."))
    raise _audited(ApiError(
        500, "decision_failed", "The decision could not be completed. Check the incident."))


@router.post("/incidents/{incident_id}/decision", response_model=IncidentView)
def decide(
    body: dict[str, Any],
    request: Request,
    principal: Principal = Depends(current_principal),
    record: IncidentRecord = Depends(deciding_record),
):
    outcome = submit_decision(request, record, principal, body)
    return _respond(record, outcome)
