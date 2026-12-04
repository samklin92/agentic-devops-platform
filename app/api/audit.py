"""The API audit log: who tried what, and what the API said.

One JSON line per event, to the logger `app.api.audit`. This records what
happens at the API boundary: failed logins, rate limits, rejected requests,
incidents opened and decisions answered. The checkpointed audit log stays
the authority for what happened to an incident.

What an event may contain is fixed by construction. Field names come from a
closed list, values are short scalars, and the route is the route
*template* (`/incidents/{incident_id}/decision`), never the raw URL. No
body, header, token, key material or exception text can get in.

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

logger = logging.getLogger("app.api")
audit_logger = logging.getLogger("app.api.audit")

UNROUTED = "<unrouted>"
MAX_TEXT = 128
FIELDS = frozenset({
    "status", "code", "reason", "bucket", "retry_after", "incident_id",
    "run_state", "outcome", "attempt", "attempts_remaining", "decision",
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
    incident_id = request.path_params.get("incident_id")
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
