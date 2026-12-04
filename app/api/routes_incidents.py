"""Incident endpoints: open one, read it, list them, read its audit trail.

Handlers are plain `def`, so the framework runs them on its own threads,
never on the event loop, and nothing here runs the graph inline: a run is
handed to the bounded runner.
"""

import uuid
from functools import partial
from typing import Annotated

from fastapi import APIRouter, Depends, Path, Query, Request, Response

from app.api.audit import emit_event
from app.api.auth import Principal, current_principal, require_role
from app.api.authz import validate_approvers, visible_record
from app.api.errors import ApiError
from app.api.graph_session import read_state
from app.api.intake import accept_job
from app.api.jobs import run_incident
from app.api.schemas import (
    AuditTrail,
    CreatedIncident,
    CreateIncident,
    IncidentList,
    IncidentView,
    build_audit_view,
    build_incident_view,
    summarize,
)
from app.state.models import IncidentContext

router = APIRouter()
IncidentId = Annotated[str, Path(max_length=128)]


@router.post("/incidents", status_code=202, response_model=CreatedIncident)
def create_incident(
    body: CreateIncident,
    request: Request,
    response: Response,
    principal: Principal = Depends(require_role("operator")),
) -> CreatedIncident:
    state = request.app.state
    settings = state.settings
    if body.environment not in settings.environments:
        raise ApiError(422, "invalid_environment", "The environment is not allowed.")
    approvers = validate_approvers(
        body.approvers,
        creator=principal.id,
        known_approvers=state.authenticator.known_approvers(),
        allow_self_approval=settings.allow_self_approval,
    )
    incident_id = str(uuid.uuid4())
    incident = IncidentContext(
        incident_id=incident_id,
        description=body.description,
        severity=body.severity,
        environment=body.environment,
        namespace=body.namespace,
        pod_name=body.pod_name,
        deployment=body.deployment,
        service=body.service,
        source="api",
    )
    # Raises RunnerSaturated, which answers 503, before anything is stored.
    accept_job(
        state.runner,
        state.registry,
        incident_id=incident_id,
        created_by=principal.id,
        approvers=approvers,
        job=partial(
            run_incident,
            settings.checkpoint_db_path,
            state.investigators,
            state.registry,
            incident,
        ),
    )
    emit_event(request, "incident_created", incident_id=incident_id, run_state="queued")
    response.headers["Location"] = f"/incidents/{incident_id}"
    return CreatedIncident(incident_id=incident_id, run_state="queued")


@router.get("/incidents", response_model=IncidentList)
def list_incidents(
    request: Request,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    principal: Principal = Depends(current_principal),
) -> IncidentList:
    records = request.app.state.registry.list_involving(principal.id, limit)
    return IncidentList(incidents=[summarize(record) for record in records])


@router.get("/incidents/{incident_id}", response_model=IncidentView)
def get_incident(
    incident_id: IncidentId,
    request: Request,
    principal: Principal = Depends(current_principal),
) -> IncidentView:
    state = request.app.state
    record = visible_record(state.registry, principal, incident_id)
    values, pending = read_state(
        state.settings.checkpoint_db_path, state.investigators, incident_id
    )
    return build_incident_view(record, values, pending)


@router.get("/incidents/{incident_id}/audit", response_model=AuditTrail)
def get_audit(
    incident_id: IncidentId,
    request: Request,
    principal: Principal = Depends(current_principal),
) -> AuditTrail:
    state = request.app.state
    visible_record(state.registry, principal, incident_id)
    values, _ = read_state(
        state.settings.checkpoint_db_path, state.investigators, incident_id
    )
    return AuditTrail(incident_id=incident_id, entries=build_audit_view(values))
