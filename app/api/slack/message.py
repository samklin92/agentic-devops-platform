"""Slack message payloads for approvals. Pure: it builds dictionaries and does
nothing else. No I/O, no requests, no settings, no database, no graph.

What may appear in a message is fixed by construction (D10): the action type,
the risk level, the target, the incident id and, when the payload has one, the
namespace. Never the rationale, the evidence, a correlation, a rejection note
or any other free text.

Every dynamic value is a Slack `plain_text` object, which Slack never parses
for mentions, links or formatting, so nothing in a name can ping a channel or
become a link. The top-level fallback `text` is parsed as mrkdwn, so it is a
fixed sentence with nothing dynamic in it.

Nothing partial is ever built. `ApprovalSummary` checks every field when it is
created: the ids against the repository's own id format (both come from
`uuid4`), the action type and risk level against the model's Literals, and
the target and namespace against strict name patterns. Anything else raises
ValueError, and the caller sends no message. A target too long to show whole
is refused, not truncated, because an approver must see what they approve.

A message says "Approved" or "Rejected" only through `build_decided_message`,
which is for a decision that was really recorded. An approval whose attempts
ran out has its own builder and its own words.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, get_args

from app.api.apikeys import PRINCIPAL_PATTERN
from app.state.models import ActionType, RiskLevel

ACTION_APPROVE = "adp_approve"
ACTION_REJECT = "adp_reject"
ACTIONS_BLOCK_ID = "adp_actions"

ACTION_TYPES = frozenset(get_args(ActionType))
RISK_LEVELS = frozenset(get_args(RiskLevel))

_ACTION_LABELS = {
    "rollout_restart": "Rollout restart",
    "scale_deployment": "Scale deployment",
    "delete_pod": "Delete pod",
    "other": "Other",
}
_RISK_LABELS = {"low": "Low", "medium": "Medium", "high": "High", "critical": "Critical"}

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
ID_PATTERN = re.compile(_UUID)
_BUTTON_VALUE = re.compile(f"({_UUID}):({_UUID})")
TARGET_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,99}")
NAMESPACE_PATTERN = re.compile(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?")

FALLBACK_TEXT = "An action needs your approval."
FALLBACK_DECIDED = "An approval decision was recorded."
FALLBACK_CLOSED = "An approval request was closed without a decision."

_REPLIES = {
    "generic": "This approval request can't be processed.",
    "stale": "This approval request is no longer current.",
    "busy": "The platform is busy right now. Please try again in a moment.",
    "not_accepted": "The decision was not accepted. Check the incident in the API.",
    "failed": "The decision could not be completed. Check the incident.",
}
REPLY_KINDS = frozenset(_REPLIES) | {"rate_limited"}


def _matches(value: Any, pattern: re.Pattern) -> bool:
    return type(value) is str and pattern.fullmatch(value) is not None


@dataclass(frozen=True)
class ApprovalSummary:
    """The checked facts a message may show about one pending approval."""

    incident_id: str
    action_id: str
    action_type: str
    risk_level: str
    target: str
    namespace: str | None = None

    def __post_init__(self) -> None:
        if not _matches(self.incident_id, ID_PATTERN) or not _matches(self.action_id, ID_PATTERN):
            raise ValueError("An approval needs valid identifiers.")
        if type(self.action_type) is not str or self.action_type not in ACTION_TYPES:
            raise ValueError("Unknown action type.")
        if type(self.risk_level) is not str or self.risk_level not in RISK_LEVELS:
            raise ValueError("Unknown risk level.")
        if not _matches(self.target, TARGET_PATTERN):
            raise ValueError("The target cannot be shown.")
        if self.namespace is not None and not _matches(self.namespace, NAMESPACE_PATTERN):
            raise ValueError("The namespace cannot be shown.")


def summarize(incident_id: str, pending: Mapping[str, Any]) -> ApprovalSummary:
    """The summary of a pending approval payload, or ValueError.

    Only the fields a message may show are read; everything else in the
    payload is ignored, never copied.
    """
    if not isinstance(pending, Mapping):
        raise ValueError("The pending approval is not a mapping.")
    return ApprovalSummary(
        incident_id=incident_id,
        action_id=pending.get("action_id"),
        action_type=pending.get("action_type"),
        risk_level=pending.get("risk_level"),
        target=pending.get("target"),
        namespace=pending.get("namespace"),
    )


# ---- the button value ----


def encode_button_value(incident_id: str, action_id: str) -> str:
    if not _matches(incident_id, ID_PATTERN) or not _matches(action_id, ID_PATTERN):
        raise ValueError("A button value needs valid identifiers.")
    return f"{incident_id}:{action_id}"


def parse_button_value(value: Any) -> tuple[str, str]:
    """The (incident id, pending action id) in a button value, or ValueError."""
    if type(value) is not str:
        raise ValueError("Not a button value.")
    match = _BUTTON_VALUE.fullmatch(value)
    if match is None:
        raise ValueError("Not a button value.")
    return match.group(1), match.group(2)


# ---- building blocks ----


def _plain(text: str) -> dict[str, Any]:
    return {"type": "plain_text", "text": text, "emoji": False}


def _label_action(summary: ApprovalSummary) -> str:
    return _ACTION_LABELS.get(summary.action_type, summary.action_type)


def _label_risk(summary: ApprovalSummary) -> str:
    return _RISK_LABELS.get(summary.risk_level, summary.risk_level)


def _fields(summary: ApprovalSummary) -> list[dict[str, Any]]:
    lines = [
        f"Action: {_label_action(summary)}",
        f"Risk: {_label_risk(summary)}",
        f"Target: {summary.target}",
    ]
    if summary.namespace is not None:
        lines.append(f"Namespace: {summary.namespace}")
    return [_plain(line) for line in lines]


def _context(summary: ApprovalSummary) -> dict[str, Any]:
    return {"type": "context", "elements": [_plain(f"Incident {summary.incident_id}")]}


def _header(text: str) -> dict[str, Any]:
    return {"type": "header", "text": _plain(text)}


# ---- the approval request ----


def build_approval_message(summary: ApprovalSummary) -> dict[str, Any]:
    """The DM that asks one approver to decide. Approve confirms; Reject does not."""
    value = encode_button_value(summary.incident_id, summary.action_id)
    approve = {
        "type": "button",
        "action_id": ACTION_APPROVE,
        "text": _plain("Approve"),
        "style": "primary",
        "value": value,
        "confirm": {
            "title": _plain("Approve this action?"),
            "text": _plain(
                f"Approve {_label_action(summary)} on {summary.target}? "
                "The platform will carry it out."
            ),
            "confirm": _plain("Approve"),
            "deny": _plain("Cancel"),
        },
    }
    reject = {
        "type": "button",
        "action_id": ACTION_REJECT,
        "text": _plain("Reject"),
        "style": "danger",
        "value": value,
    }
    return {
        "text": FALLBACK_TEXT,
        "blocks": [
            _header("Approval needed"),
            {"type": "section", "fields": _fields(summary)},
            _context(summary),
            {"type": "actions", "block_id": ACTIONS_BLOCK_ID, "elements": [approve, reject]},
        ],
    }


# ---- after the fact ----


def build_decided_message(
    summary: ApprovalSummary, decision: str, principal_id: str
) -> dict[str, Any]:
    """The message that replaces the request once a decision was recorded."""
    if type(decision) is not str or decision not in ("approved", "rejected"):
        raise ValueError("A decided message needs an approved or rejected decision.")
    if not _matches(principal_id, PRINCIPAL_PATTERN):
        raise ValueError("A decided message needs a valid principal id.")
    verb = "Approved" if decision == "approved" else "Rejected"
    return {
        "replace_original": True,
        "text": FALLBACK_DECIDED,
        "blocks": [
            _header("Approval decided"),
            {"type": "section", "fields": _fields(summary)},
            _context(summary),
            {"type": "section", "text": _plain(f"{verb} by {principal_id} via Slack")},
        ],
    }


def build_exhausted_message(summary: ApprovalSummary) -> dict[str, Any]:
    """The message for an approval whose attempts ran out: no decision exists."""
    return {
        "replace_original": True,
        "text": FALLBACK_CLOSED,
        "blocks": [
            _header("Approval closed"),
            {"type": "section", "fields": _fields(summary)},
            _context(summary),
            {
                "type": "section",
                "text": _plain(
                    "No decision was recorded: the approval attempts were used up. "
                    "Check the incident in the API."
                ),
            },
        ],
    }


# ---- ephemeral replies ----


def build_reply(kind: str, *, retry_after: int | None = None) -> dict[str, Any]:
    """A fixed ephemeral reply. Only a bounded integer is ever interpolated."""
    if kind == "rate_limited":
        if type(retry_after) is not int or not 1 <= retry_after <= 3600:
            raise ValueError("A rate-limited reply needs a retry time of 1 to 3600 seconds.")
        unit = "second" if retry_after == 1 else "seconds"
        text = f"Too many attempts. Try again in {retry_after} {unit}."
    else:
        if retry_after is not None:
            raise ValueError("Only a rate-limited reply has a retry time.")
        text = _REPLIES.get(kind) if type(kind) is str else None
        if text is None:
            raise ValueError("Unknown reply.")
    return {"response_type": "ephemeral", "replace_original": False, "text": text}
