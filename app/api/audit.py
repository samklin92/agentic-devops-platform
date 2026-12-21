"""The API audit log: who tried what, and what the API said.

One JSON line per event, to the logger `app.api.audit`. This records what
happens at the API boundary: failed logins, rate limits, rejected requests,
incidents opened and decisions answered. The checkpointed audit log stays
the authority for what happened to an incident.

What an event may contain is fixed by construction. Field names come from a
closed list, values are short scalars, and the route is the route
*template* (`/incidents/{incident_id}/decision`), never the raw URL. No
body, header, token, key material or exception text can get in.

A request that came through Slack, once its signature is verified, also
carries `via`, `slack_team` and `slack_user` on every event. They come only
from `set_slack_identity`; a request without one produces exactly the
events it always did.

A failing sink never fails a request: it is logged as an ERROR and the
request carries on. Decisions are made safe by the claim and the checkpoint,
not by this log.
"""

import json
import logging
from datetime import datetime, timezone
from typing import Any, Protocol

from fastapi import Request

from app.api.ratelimit import client_key
from app.api.slack.ids import TEAM_ID_PATTERN, USER_ID_PATTERN

logger = logging.getLogger("app.api")
audit_logger = logging.getLogger("app.api.audit")

UNROUTED = "<unrouted>"
MAX_TEXT = 128
FIELDS = frozenset({
    "status", "code", "reason", "bucket", "retry_after", "incident_id",
    "run_state", "outcome", "attempt", "attempts_remaining", "decision",
})
# Why a Slack interaction was turned away. Closed by construction.
SLACK_REJECTION_REASONS = frozenset({
    "bad_payload", "wrong_workspace", "wrong_app", "unlinked", "link_inactive",
    "links_unavailable", "replay", "stale_action", "busy",
})


class AuditSink(Protocol):
    def emit(self, event: dict[str, Any]) -> None: ...


class LoggingAuditSink:
    """Writes each event as one JSON line (ASCII only, so no line can be forged)."""

    def emit(self, event: dict[str, Any]) -> None:
        audit_logger.info(json.dumps(event, sort_keys=True, ensure_ascii=True))


def _value(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:MAX_TEXT]


def route_template(request: Request) -> str:
    route = request.scope.get("route")
    path = getattr(route, "path", None)
    return path if isinstance(path, str) else UNROUTED


def _checked_slack_identity(identity: Any) -> tuple[str, str]:
    if (
        type(identity) is not tuple
        or len(identity) != 2
        or type(identity[0]) is not str
        or type(identity[1]) is not str
        or TEAM_ID_PATTERN.fullmatch(identity[0]) is None
        or USER_ID_PATTERN.fullmatch(identity[1]) is None
    ):
        raise ValueError("Not a Slack identity.")
    return identity


def build_event(request: Request, name: str, **fields: Any) -> dict[str, Any]:
    unknown = set(fields) - FIELDS
    if unknown:
        raise ValueError(f"Not an audit field: {sorted(unknown)}")
    event: dict[str, Any] = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "event": name,
        "request_id": getattr(request.state, "request_id", None),
        "client": client_key(request),
        "principal": getattr(request.state, "principal_id", None),
        "method": request.method,
        "route": route_template(request),
    }
    identity = getattr(request.state, "slack_identity", None)
    if identity is not None:
        team, user = _checked_slack_identity(identity)
        event["via"] = "slack"
        event["slack_team"] = team
        event["slack_user"] = user
    incident_id = request.path_params.get("incident_id")
    if incident_id is None:  # the Slack route: taken from the button value
        incident_id = getattr(request.state, "incident_id", None)
    if incident_id is not None and "incident_id" not in fields:
        fields["incident_id"] = incident_id
    for key, value in fields.items():
        if value is not None:
            event[key] = _value(value)
    return event


def emit_event(request: Request, name: str, **fields: Any) -> None:
    """Record an event. Never raises, whatever the sink does."""
    try:
        event = build_event(request, name, **fields)
    except ValueError:
        raise  # a programming error, caught by the tests, not hidden at run time
    except Exception:
        logger.exception("Could not build the audit event %s", name)
        return
    try:
        request.app.state.audit_sink.emit(event)
    except Exception:
        logger.exception("Audit sink failed for event %s", name)


def set_slack_identity(request: Request, team_id: str, user_id: str) -> None:
    """Attribute this request's events to a Slack identity.

    Call it only after the request's signature has been verified, with ids
    taken from the verified payload. The ids are checked again here, and an
    identity cannot be replaced once set, so an unverified or a later value
    can never reach the audit log.
    """
    if getattr(request.state, "slack_identity", None) is not None:
        raise ValueError("The Slack identity is already set.")
    request.state.slack_identity = _checked_slack_identity((team_id, user_id))


def emit_slack_rejection(
    request: Request, reason: str, *, incident_id: str | None = None
) -> None:
    """Record that a Slack interaction was turned away, and why."""
    if reason not in SLACK_REJECTION_REASONS:
        raise ValueError("Not a Slack rejection reason.")
    emit_event(request, "slack_interaction_rejected", reason=reason, incident_id=incident_id)
