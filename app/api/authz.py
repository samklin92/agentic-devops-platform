"""Per-incident authorization.

Knowing an incident id grants nothing. A principal may see an incident
only if it created it or may decide it. Anyone else gets the same 404 as
for an incident that does not exist, so ids cannot be probed.
"""

from collections.abc import Iterable

from app.api.auth import Principal
from app.api.errors import ApiError
from app.api.registry import IncidentRecord, IncidentRegistry


def not_found() -> ApiError:
    return ApiError(404, "not_found", "Not Found", reason="not_visible_or_missing")


def is_involved(principal: Principal, record: IncidentRecord) -> bool:
    return principal.id == record.created_by or principal.id in record.approvers


def visible_record(
    registry: IncidentRegistry, principal: Principal, incident_id: str
) -> IncidentRecord:
    record = registry.get(incident_id)
    if record is None or not is_involved(principal, record):
        raise not_found()
    return record


def authorize_decision(
    principal: Principal, record: IncidentRecord, *, allow_self_approval: bool
) -> None:
    """Raise ApiError(403) unless the principal may decide this incident.

    Needs the approver role and a place in the incident's approvers. With
    four-eyes approval the creator may not decide, even if listed. Only
    involved principals get this far, so the reasons reveal nothing.
    """
    if "approver" not in principal.roles or principal.id not in record.approvers:
        raise ApiError(403, "forbidden", "You may not decide this incident.",
                       reason="not_approver")
    if principal.id == record.created_by and not allow_self_approval:
        raise ApiError(403, "forbidden", "The creator of an incident may not decide it.",
                       reason="creator_excluded")


def validate_approvers(
    approvers: Iterable[str],
    *,
    creator: str,
    known_approvers: frozenset[str],
    allow_self_approval: bool,
) -> tuple[str, ...]:
    """The approvers for a new incident, or ApiError(422).

    Every approver must hold the approver role. With four-eyes approval at
    least one must be someone other than the creator, or nobody could ever
    decide the incident. The error never says which id was refused.
    """
    unique = tuple(sorted(set(approvers)))
    if not unique or not set(unique) <= known_approvers:
        raise ApiError(422, "invalid_approvers", "The approvers are not eligible.")
    if not allow_self_approval and not (set(unique) - {creator}):
        raise ApiError(
            422,
            "no_eligible_approver",
            "At least one approver other than the creator is required.",
        )
    return unique
