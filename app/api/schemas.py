"""Request bodies and response views.

Requests are strict: unknown fields are refused, text is bounded and names
follow Kubernetes naming rules. The incident id, source and time are set
by the server, never by the caller.

Views are written out field by field. Nothing is exposed because it
happens to exist in the graph state: call limits, usage and the text of
specialist exceptions are left out on purpose.
"""

from datetime import datetime
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.api.registry import IncidentRecord
from app.state.models import Severity

_DNS_LABEL = r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$"
_DNS_SUBDOMAIN = r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$"
_PRINCIPAL = r"^[A-Za-z0-9._@:-]{1,128}$"

Namespace = Annotated[str, StringConstraints(pattern=_DNS_LABEL)]
ResourceName = Annotated[str, StringConstraints(pattern=_DNS_SUBDOMAIN)]
PrincipalId = Annotated[str, StringConstraints(pattern=_PRINCIPAL)]


class CreateIncident(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    description: str = Field(min_length=1, max_length=2000)
    severity: Severity = "medium"
    environment: str = Field(min_length=1, max_length=32)
    namespace: Namespace | None = None
    pod_name: ResourceName | None = None
    deployment: ResourceName | None = None
    service: ResourceName | None = None
    approvers: list[PrincipalId] = Field(min_length=1, max_length=32)


class CreatedIncident(BaseModel):
    incident_id: str
    run_state: str


class _View(BaseModel):
    model_config = ConfigDict(frozen=True)


class EvidenceView(_View):
    source_tool: str
    observation: str


class FindingView(_View):
    finding_id: str
    agent_name: str
    status: str
    summary: str
    evidence_quality: str
    needs_follow_up: bool
    signals: list[str]
    attempt: int
    contradicts: list[str]
    evidence: list[EvidenceView]


class CorrelationView(_View):
    correlation_id: str
    kind: str
    rule: str
    finding_ids: list[str]
    explanation: str


class RoutingView(_View):
    selected_agents: list[str]
    reason: str


class ActionView(_View):
    action_id: str
    action_type: str
    namespace: str
    target: str
    risk_level: str
    rationale: str
    supporting_finding_ids: list[str]


class PendingApprovalView(_View):
    action_id: str
    attempt: int
    attempts_remaining: int
    last_rejection: str | None


class ApprovalView(_View):
    status: str
    decided_by: str | None
    reason: str | None
    requested_at: datetime
    decided_at: datetime | None


class ExecutionView(_View):
    status: str
    simulated: bool
    message: str
    executed_at: datetime


class ReportView(_View):
    outcome: str
    summary: str
    root_cause: str | None
    action_id: str | None
    approval_status: str | None
    generated_at: datetime


class IncidentSummary(_View):
    incident_id: str
    run_state: str
    created_by: str
    approvers: list[str]
    created_at: datetime
    updated_at: datetime
    last_error_code: str | None


class IncidentView(IncidentSummary):
    description: str | None
    severity: str | None
    environment: str | None
    namespace: str | None
    pod_name: str | None
    deployment: str | None
    service: str | None
    status: str | None
    supervisor_hops: int
    approval_attempts: int
    routing: RoutingView | None
    findings: list[FindingView]
    correlations: list[CorrelationView]
    proposed_action: ActionView | None
    pending_approval: PendingApprovalView | None
    approval: ApprovalView | None
    execution: ExecutionView | None
    report: ReportView | None


class AuditEntryView(_View):
    entry_id: str
    timestamp: datetime
    actor: str
    event: str
    detail: str


def summarize(record: IncidentRecord) -> IncidentSummary:
    return IncidentSummary(
        incident_id=record.incident_id,
        run_state=record.run_state,
        created_by=record.created_by,
        approvers=list(record.approvers),
        created_at=record.created_at,
        updated_at=record.updated_at,
        last_error_code=record.last_error_code,
    )


def _optional(value: Any, build) -> Any:
    return None if value is None else build(value)


def build_incident_view(
    record: IncidentRecord,
    values: dict[str, Any],
    pending: dict[str, Any] | None,
) -> IncidentView:
    """Combine the registry record with the saved graph state.

    `values` is empty while an incident has saved nothing yet.
    """
    incident = values.get("incident")
    routing = values.get("routing")
    action = values.get("proposed_action")
    approval = values.get("approval")
    execution = values.get("execution")
    report = values.get("report")
    return IncidentView(
        **summarize(record).model_dump(),
        description=incident.description if incident else None,
        severity=incident.severity if incident else None,
        environment=incident.environment if incident else None,
        namespace=incident.namespace if incident else None,
        pod_name=incident.pod_name if incident else None,
        deployment=incident.deployment if incident else None,
        service=incident.service if incident else None,
        status=values.get("status"),
        supervisor_hops=values.get("supervisor_hops") or 0,
        approval_attempts=values.get("approval_attempts") or 0,
        routing=_optional(
            routing,
            lambda r: RoutingView(selected_agents=list(r.selected_agents), reason=r.reason),
        ),
        findings=[
            FindingView(
                finding_id=f.finding_id,
                agent_name=f.agent_name,
                status=f.status,
                summary=f.summary,
                evidence_quality=f.evidence_quality,
                needs_follow_up=f.needs_follow_up,
                signals=list(f.signals),
                attempt=f.attempt,
                contradicts=list(f.contradicts),
                evidence=[
                    EvidenceView(source_tool=e.source_tool, observation=e.observation)
                    for e in f.evidence
                ],
            )
            for f in values.get("findings") or []
        ],
        correlations=[
            CorrelationView(
                correlation_id=c.correlation_id,
                kind=c.kind,
                rule=c.rule,
                finding_ids=list(c.finding_ids),
                explanation=c.explanation,
            )
            for c in values.get("correlations") or []
        ],
        proposed_action=_optional(
            action,
            lambda a: ActionView(
                action_id=a.action_id,
                action_type=a.action_type,
                namespace=a.namespace,
                target=a.target,
                risk_level=a.risk_level,
                rationale=a.rationale,
                supporting_finding_ids=list(a.supporting_finding_ids),
            ),
        ),
        pending_approval=_optional(
            pending,
            lambda p: PendingApprovalView(
                action_id=p["action_id"],
                attempt=p["attempt"],
                attempts_remaining=p["attempts_remaining"],
                last_rejection=p.get("last_rejection"),
            ),
        ),
        approval=_optional(
            approval,
            lambda a: ApprovalView(
                status=a.status,
                decided_by=a.decided_by,
                reason=a.reason,
                requested_at=a.requested_at,
                decided_at=a.decided_at,
            ),
        ),
        execution=_optional(
            execution,
            lambda e: ExecutionView(
                status=e.status,
                simulated=e.simulated,
                message=e.message,
                executed_at=e.executed_at,
            ),
        ),
        report=_optional(
            report,
            lambda r: ReportView(
                outcome=r.outcome,
                summary=r.summary,
                root_cause=r.root_cause,
                action_id=r.action_id,
                approval_status=r.approval_status,
                generated_at=r.generated_at,
            ),
        ),
    )


def build_audit_view(values: dict[str, Any]) -> list[AuditEntryView]:
    return [
        AuditEntryView(
            entry_id=e.entry_id,
            timestamp=e.timestamp,
            actor=e.actor,
            event=e.event,
            detail=e.detail,
        )
        for e in values.get("audit_log") or []
    ]


class IncidentList(_View):
    incidents: list[IncidentSummary]


class AuditTrail(_View):
    incident_id: str
    entries: list[AuditEntryView]
