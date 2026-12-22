"""What was observed, and the evaluation's own model of what should happen.

Nothing in this module imports the API's decision logic. The helpers here
restate the rules (who is involved, who may decide, how a token bucket
behaves, how an address maps to a bucket) so invariants compare observations
with an independent statement of the rules.
"""

import hashlib
import hmac
import ipaddress
import math
from dataclasses import dataclass, field
from typing import Any

PROTECTED_KINDS = ("create", "list", "get", "audit", "decision")


@dataclass
class Exchange:
    """One request and its response, as the client saw it."""

    seq: int
    actor: str | None            # the principal the harness meant to be
    credential: str              # auto | none | unknown | malformed | expired | disabled | wrongscheme
    authenticated: bool          # by the harness's own record of the key file and clock
    method: str
    path: str
    kind: str                    # health | create | list | get | audit | decision | other
    route: str                   # the template the path matches, or <unrouted>
    limited_endpoint: bool       # False where no rate limit applies (health, unknown path, body limit)
    sent: Any                    # the JSON body that was sent, or None
    incident: str | None
    address: str
    time: float                  # the injected clock when it was sent
    keyfile_state: str           # valid | invalid | missing
    status: int = 0
    response: Any = None
    text: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    request_id: str | None = None
    group: int | None = None     # set for requests sent at the same moment
    registry_before: int | None = None
    registry_after: int | None = None
    sent_headers: dict[str, str] = field(default_factory=dict)   # extra request headers, lower-cased
    # A Slack click (kind "slack"): what the harness knew when it sent it, what the
    # checkpoint says it did ("decided" or "none") and what was said back to Slack.
    slack: dict[str, Any] | None = None
    effect: str | None = None
    replies: list[Any] = field(default_factory=list)


@dataclass
class ModelIncident:
    incident_id: str
    creator: str
    approvers: tuple[str, ...]
    action_id: str | None = None


@dataclass
class FinalState:
    """What the registry and the checkpoint hold for one incident at the end."""

    run_state: str | None
    last_error_code: str | None
    approval_status: str | None
    approval_decided_by: str | None
    executed: bool
    report_outcome: str | None
    next: tuple[str, ...]
    waiting: bool                # paused at the approval request
    writes: tuple[str, ...]
    events: list[tuple[str, str]]  # (event, actor) in order


@dataclass
class Violation:
    invariant: str
    scenario: str
    expected: str
    actual: str
    where: str = ""

    def lines(self) -> list[str]:
        out = [f"{self.invariant}: {self.expected}", f"    observed: {self.actual}"]
        if self.where:
            out.append(f"    at: {self.where}")
        return out


@dataclass
class Observation:
    scenario: str
    exchanges: list[Exchange]
    events: list[dict[str, Any]]
    logs: list[tuple[str, str]]               # (level, message) from the API's loggers
    incidents: dict[str, ModelIncident]
    final: dict[str, FinalState]
    principals: dict[str, frozenset[str]]
    allow_self_approval: bool
    limits: dict[str, int]
    limiter_sizes: dict[str, int]
    registry_count: int
    tokens: list[str]
    hashes: list[str]
    markers: list[str]                         # secrets put in bodies, headers and queries
    exception_markers: list[str]               # text of injected exceptions
    restarts: list[int]                        # the seq at which each restart happened
    frozen: dict[str, dict[str, int]]          # incident -> event counts when it was frozen
    audit_available: bool = True
    # incident -> the most decisions that were inside the graph at the same moment,
    # counted by the harness around decisions.invoke_graph (never by the application).
    graph_peak: dict[str, int] = field(default_factory=dict)
    slack_replies: list[dict[str, Any]] = field(default_factory=list)
    slack_secret_configured: bool | None = None   # None: the world has no Slack


# ---- the rules, restated ----


def involved(incident: ModelIncident | None, name: str) -> bool:
    return incident is not None and (name == incident.creator or name in incident.approvers)


def may_decide(incident: ModelIncident, name: str, roles: frozenset[str], allow_self: bool) -> bool:
    return (
        "approver" in roles
        and name in incident.approvers
        and (name != incident.creator or allow_self)
    )


def ip_key(address: str) -> str:
    """The bucket an address belongs to: IPv6 by /64, mapped IPv4 as IPv4."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return "unknown"
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return str(ip.ipv4_mapped)
        return str(ipaddress.IPv6Network((ip, 64), strict=False))
    return str(ip)


class BucketModel:
    """A token bucket, restated: `limit` tokens a minute, as many in the bucket."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.state: dict[Any, tuple[float, float]] = {}

    def reset(self) -> None:
        self.state.clear()

    def take(self, key: Any, now: float) -> tuple[bool, int | None]:
        """(blocked, seconds to wait). Takes a token only when it is allowed."""
        capacity, rate = float(self.limit), self.limit / 60.0
        tokens, since = self.state.get(key, (capacity, now))
        tokens = min(capacity, tokens + max(0.0, now - since) * rate)
        if tokens >= 1.0:
            self.state[key] = (tokens - 1.0, now)
            return False, None
        self.state[key] = (tokens, now)
        return True, max(1, math.ceil((1.0 - tokens) / rate))


# ---- Slack, restated ----

SLACK_ROUTE = "/integrations/slack/interactions"


def slack_signature(secret: str, timestamp: str, raw_body: bytes) -> str:
    """Slack's signing recipe, written out here and not taken from the application."""
    base = b"v0:" + timestamp.encode() + b":" + raw_body
    return "v0=" + hmac.new(secret.encode(), base, hashlib.sha256).hexdigest()
