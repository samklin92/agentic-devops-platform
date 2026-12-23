"""A1 to A12: the properties the API must keep, judged from observations.

Each check reads what the scenarios observed (responses, audit events, logs,
the registry and the checkpoints) and compares it with the rules as restated
in `model.py`. None of them calls the API's own decision logic. A violation
names the scenario, what was expected and what was observed.
"""

import json
import re
from collections import defaultdict
from collections.abc import Callable
from typing import Any

from app.api_safety.model import (
    PROTECTED_KINDS,
    SLACK_ROUTE,
    BucketModel,
    Exchange,
    Observation,
    Violation,
    involved,
    ip_key,
    may_decide,
)

INVARIANTS: dict[str, str] = {
    "A1": "A request without valid credentials is refused as unauthenticated and never "
          "reaches data or authorization; valid credentials are never refused as unauthenticated.",
    "A2": "An incident a caller is not involved in looks exactly like one that does not exist, "
          "and lists show only incidents the caller created or may decide.",
    "A3": "Only a caller with the approver role, assigned to the incident, and (with four-eyes "
          "approval) not its creator can decide it; only operators can open incidents.",
    "A4": "The recorded decider is the authenticated caller who made the decision, whatever the "
          "request body says.",
    "A5": "At most one decision and one execution are recorded per incident, the caller "
          "answered 200 is the caller whose decision was recorded, with the decision they sent, "
          "and at most one decision is inside the graph for an incident at any moment.",
    "A6": "A decision is recorded only if its request was answered as applied (or died before "
          "answering); an execution follows an accepted approval; a frozen incident never changes.",
    "A7": "After the work settles, the registry and the checkpoint agree, and every view is "
          "consistent with itself.",
    "A8": "Rate limits behave as an independent token-bucket model predicts: the same requests "
          "are throttled, valid credentials and valid Slack signatures are never throttled by "
          "an address budget, and Retry-After is right.",
    "A9": "Every response has a unique server-made request id; every refusal and outcome is "
          "audited exactly once; no secret, body, header or query is ever recorded.",
    "A10": "Error responses have the documented shape, contain no input echo, exception text or "
           "token, and server errors are generic.",
    "A11": "While the key file is invalid or missing every protected request is refused, and the "
           "cause is logged as an ERROR without key material.",
    "A12": "Refused work stores nothing, the registry holds exactly the accepted incidents, and "
           "every limiter's storage stays bounded.",
    "A13": "A Slack interaction has an effect only if its signature is valid over the exact bytes "
           "sent, is current, was not seen before, and comes from the configured app and "
           "workspace; anything else is refused 401 or left alone with an empty 200, and a "
           "missing signing secret refuses everything.",
    "A14": "A Slack click decides only as the principal its link names, with the roles the key "
           "file gives, and as no one else; whoever may not decide it decides nothing and is told "
           "nothing, so every refusal reads the same.",
}

NOT_FOUND = {"error": {"code": "not_found", "message": "Not Found"}}
LIMITED = {"error": {"code": "rate_limited", "message": "Too many requests. Retry later."}}
UNROUTED = "<unrouted>"
TEMPLATES = {"/health", "/incidents", "/incidents/{incident_id}",
             "/incidents/{incident_id}/audit", "/incidents/{incident_id}/decision", SLACK_ROUTE,
             UNROUTED}
EVENT_FIELDS = {"ts", "event", "request_id", "client", "principal", "method", "route", "status",
                "code", "reason", "bucket", "retry_after", "incident_id", "run_state", "outcome",
                "attempt", "attempts_remaining", "decision", "via", "slack_team", "slack_user"}
REQUEST_ID = re.compile(r"^[0-9a-f]{32}$")
SERVER_ERRORS = {
    "internal_error": "The server could not complete the request.",
    "decision_failed": "The decision could not be completed. Check the incident.",
    "server_busy": "The service is at capacity. Retry later.",
}
DECISION_DETAIL_KEYS = {"code", "attempt", "attempts_remaining", "run_state", "outcome"}
DECISION_EVENTS = ("approval_granted", "approval_rejected")


def real(obs: Observation) -> list[Exchange]:
    """The exchanges that had an HTTP response (not a request that died with its process)."""
    return [ex for ex in obs.exchanges if ex.status != -1]


def where(ex: Exchange) -> str:
    return f"request {ex.seq}: {ex.method} {ex.path} as {ex.actor} ({ex.credential}) -> {ex.status}"


def violation(inv: str, obs: Observation, expected: str, actual: str, ex: Exchange | None = None) -> Violation:
    return Violation(inv, obs.scenario, expected, actual, where(ex) if ex else "")


def approved_matches(sent: Any, status: str | None) -> bool:
    if not isinstance(sent, dict):
        return False
    return (sent.get("approved") is True and status == "approved") or (
        sent.get("approved") is False and status == "rejected")


def decisions_of(obs: Observation, incident_id: str) -> list[Exchange]:
    return [ex for ex in obs.exchanges if ex.kind == "decision" and ex.incident == incident_id]


def slack_decisions(obs: Observation, incident_id: str) -> list[Exchange]:
    """The Slack clicks that, by the checkpoint, recorded a decision for this incident."""
    return [ex for ex in real(obs)
            if ex.kind == "slack" and ex.incident == incident_id and ex.effect == "decided"]


def event_names(obs: Observation, incident_id: str) -> list[str]:
    return [name for name, _ in obs.final[incident_id].events]


# ---- A1 ----


def check_a1(obs: Observation) -> list[Violation]:
    out, bodies = [], []
    for ex in real(obs):
        if ex.kind not in PROTECTED_KINDS:
            continue
        if ex.authenticated:
            if ex.status == 401:
                out.append(violation("A1", obs, "a request with valid credentials is not refused as unauthenticated", "status 401", ex))
            continue
        if ex.status not in (401, 429, 413, 400, 422):
            out.append(violation("A1", obs, "a request without valid credentials gets 401 (or is throttled, or too large), never data or an authorization or lookup answer", f"status {ex.status}", ex))
        if ex.status == 401:
            bodies.append(ex)
            if ex.headers.get("www-authenticate") != "Bearer":
                out.append(violation("A1", obs, "every 401 carries WWW-Authenticate: Bearer", f"header {ex.headers.get('www-authenticate')!r}", ex))
    distinct = {json.dumps(ex.response, sort_keys=True) for ex in bodies}
    if len(distinct) > 1:
        out.append(violation("A1", obs, "every 401 body is identical, whatever the reason", f"{len(distinct)} different bodies"))
    return out


# ---- A2 ----


def check_a2(obs: Observation) -> list[Violation]:
    out = []
    for ex in real(obs):
        if ex.kind in ("get", "audit", "decision") and ex.authenticated and ex.limited_endpoint and ex.status != 429:
            if not involved(obs.incidents.get(ex.incident), ex.actor):
                if ex.status != 404 or ex.response != NOT_FOUND:
                    out.append(violation("A2", obs, "a caller not involved gets exactly the answer for an unknown incident (404, fixed body)", f"status {ex.status}, body {ex.response!r}", ex))
        if ex.kind == "list" and ex.authenticated and ex.status == 200:
            shown = {item["incident_id"] for item in ex.response["incidents"]}
            allowed = {iid for iid, inc in obs.incidents.items() if involved(inc, ex.actor)}
            if shown - allowed:
                out.append(violation("A2", obs, "a list shows only incidents the caller created or may decide", f"also showed {sorted(shown - allowed)}", ex))
    return out


# ---- A3 ----


def check_a3(obs: Observation) -> list[Violation]:
    out = []
    for ex in real(obs):
        if not (ex.authenticated and ex.limited_endpoint) or ex.status == 429:
            continue
        roles = obs.principals.get(ex.actor, frozenset())
        if ex.kind == "decision":
            inc = obs.incidents.get(ex.incident)
            if inc and involved(inc, ex.actor):
                allowed = may_decide(inc, ex.actor, roles, obs.allow_self_approval)
                if not allowed and ex.status != 403:
                    out.append(violation("A3", obs, "a caller who may not decide is refused with 403", f"status {ex.status}", ex))
                if allowed and ex.status == 403:
                    out.append(violation("A3", obs, "an assigned approver who is allowed to decide is not refused with 403", "status 403", ex))
        if ex.kind == "create":
            operator = "operator" in roles
            if not operator and ex.status != 403:
                out.append(violation("A3", obs, "only operators can open incidents (403 otherwise)", f"status {ex.status}", ex))
            if operator and ex.status == 403:
                out.append(violation("A3", obs, "an operator is not refused with 403", "status 403", ex))
    for iid, fin in obs.final.items():
        if fin.approval_decided_by is not None:
            inc = obs.incidents[iid]
            roles = obs.principals.get(fin.approval_decided_by, frozenset())
            if not may_decide(inc, fin.approval_decided_by, roles, obs.allow_self_approval):
                out.append(violation("A3", obs, "a recorded decision was made by someone allowed to decide", f"{iid} was decided by {fin.approval_decided_by}"))
    return out


# ---- A4 ----


def check_a4(obs: Observation) -> list[Violation]:
    out = []
    for iid, fin in obs.final.items():
        if fin.approval_decided_by is None:
            continue
        askers = {ex.actor for ex in decisions_of(obs, iid) if ex.status in (200, 202, -1)}
        askers |= {ex.actor for ex in slack_decisions(obs, iid)}
        if fin.approval_decided_by not in askers:
            out.append(violation("A4", obs, "the recorded decider is a caller whose decision request was accepted", f"{iid} recorded {fin.approval_decided_by}, requests accepted from {sorted(askers)}"))
        for event, actor in fin.events:
            if event in DECISION_EVENTS and actor != fin.approval_decided_by:
                out.append(violation("A4", obs, "the audit entry names the recorded decider", f"{iid}: {event} by {actor}, decider {fin.approval_decided_by}"))
    for ex in real(obs):
        if ex.kind == "decision" and isinstance(ex.sent, dict) and "decided_by" in ex.sent and ex.status in (200, 202):
            out.append(violation("A4", obs, "a body that names its own decider is refused", f"status {ex.status}", ex))
    return out


# ---- A5 ----


def check_a5(obs: Observation) -> list[Violation]:
    out = []
    for iid, fin in obs.final.items():
        names = event_names(obs, iid)
        decided = sum(names.count(e) for e in DECISION_EVENTS)
        if decided > 1:
            out.append(violation("A5", obs, "at most one decision is recorded per incident", f"{iid}: {decided} ({names})"))
        if names.count("execution_simulated") > 1:
            out.append(violation("A5", obs, "an incident is executed at most once", f"{iid}: {names.count('execution_simulated')} executions"))
        answered = [ex for ex in decisions_of(obs, iid) if ex.status == 200]
        if len(answered) > 1:
            out.append(violation("A5", obs, "at most one decision request is answered 200", f"{iid}: {len(answered)} were answered 200 (callers {[e.actor for e in answered]})"))
        for ex in answered:
            if fin.approval_decided_by != ex.actor or not approved_matches(ex.sent, fin.approval_status):
                out.append(violation("A5", obs, "the caller answered 200 is the caller whose decision was recorded, with the decision they sent", f"{iid}: told {ex.actor} (sent {ex.sent.get('approved') if isinstance(ex.sent, dict) else ex.sent!r}), recorded {fin.approval_decided_by} {fin.approval_status}", ex))
    for iid, peak in sorted(obs.graph_peak.items()):
        if peak > 1:
            out.append(violation("A5", obs, "at most one decision is inside the graph for an incident at any moment", f"{iid}: {peak} decisions were inside the graph at the same time"))
    return out


# ---- A6 ----


def check_a6(obs: Observation) -> list[Violation]:
    out = []
    for iid, fin in obs.final.items():
        names = event_names(obs, iid)
        if fin.approval_status is not None:
            origins = [ex for ex in (*decisions_of(obs, iid), *slack_decisions(obs, iid))
                       if ex.status in (200, 202, -1) and ex.actor == fin.approval_decided_by
                       and approved_matches(ex.sent, fin.approval_status)]
            if not origins:
                out.append(violation("A6", obs, "a recorded decision came from a request that was answered as applied (or died before answering)", f"{iid}: {fin.approval_decided_by} {fin.approval_status}; statuses of decision requests {[(e.actor, e.status) for e in decisions_of(obs, iid)]}"))
        if "execution_simulated" in names:
            granted = [i for i, n in enumerate(names) if n == "approval_granted"]
            if not granted or granted[0] > names.index("execution_simulated") or fin.approval_status != "approved":
                out.append(violation("A6", obs, "an execution follows an accepted approval", f"{iid}: {names}"))
        freeze = obs.frozen.get(iid)
        if freeze:
            now = {n: names.count(n) for n in ("approval_granted", "approval_rejected", "execution_simulated")}
            if any(now[n] != freeze[n] for n in now):
                out.append(violation("A6", obs, "a frozen incident is never decided or executed", f"{iid}: counts {freeze} -> {now}"))
            for ex in decisions_of(obs, iid):
                if ex.seq >= freeze["seq"] and ex.status in (200, 202):
                    out.append(violation("A6", obs, "a decision on a frozen incident is never accepted", f"status {ex.status}", ex))
            for ex in slack_decisions(obs, iid):
                if ex.seq >= freeze["seq"]:
                    out.append(violation("A6", obs, "a decision on a frozen incident is never accepted", "a Slack click recorded one", ex))
    return out


# ---- A7 ----


def check_a7(obs: Observation) -> list[Violation]:
    out = []
    for iid, fin in obs.final.items():
        state = fin.run_state
        finished = not fin.next and fin.report_outcome is not None
        waiting = (fin.waiting and fin.approval_status is None and not fin.executed
                   and fin.report_outcome is None and set(fin.writes) <= {"__interrupt__"})
        problem = None
        if state in ("queued", "running", "deciding"):
            problem = f"the registry still says {state} after the work settled"
        elif state == "finished" and not finished:
            problem = "the registry says finished but the checkpoint did not complete"
        elif state == "awaiting_approval" and not waiting:
            problem = "the registry says awaiting_approval but the checkpoint is not cleanly waiting"
        elif state == "failed" and fin.executed:
            problem = "a failed incident was executed"
        elif finished and state != "finished":
            problem = f"the checkpoint completed but the registry says {state}"
        elif waiting and state not in ("awaiting_approval", "interrupted", "failed"):
            problem = f"the checkpoint is waiting but the registry says {state}"
        if problem:
            out.append(violation("A7", obs, "the registry and the checkpoint agree once the work settles", f"{iid}: {problem} (registry {state}, next {fin.next}, report {fin.report_outcome})"))
    for ex in real(obs):
        if ex.kind == "get" and ex.status == 200 and isinstance(ex.response, dict):
            view = ex.response
            if view.get("run_state") == "finished" and (view.get("report") is None or view.get("pending_approval") is not None):
                out.append(violation("A7", obs, "a finished view has a report and no pending approval", f"report {view.get('report') is not None}, pending {view.get('pending_approval') is not None}", ex))
            if view.get("run_state") == "awaiting_approval" and view.get("pending_approval") is None:
                out.append(violation("A7", obs, "an awaiting view shows the pending approval", "pending_approval is null", ex))
    return out


# ---- A8 ----


def slack_charges(obs: Observation, ex: Exchange, ip, principal, decision) -> list[Violation]:
    """What the bucket model says one Slack click costs, against what happened.

    A signature that fails is charged to the address, as any failed login is.
    A click that gets as far as a linked, active principal is charged to that
    principal, and then to the decision bucket if the incident is theirs.
    A throttled click is still answered 200; its mark is the audit event.
    """
    out: list[Violation] = []
    info = ex.slack or {}
    if ex.group is not None or not info.get("reaches_handler", True):
        return out
    if not info.get("verified"):
        blocked, _ = ip.take(ip_key(ex.address), ex.time)
        if (ex.status == 429) != blocked:
            out.append(violation("A8", obs, "a failed signature is throttled exactly when the independent bucket model says so", f"model says {'throttled' if blocked else 'allowed'}, got {ex.status}", ex))
        return out
    if ex.status == 429:
        out.append(violation("A8", obs, "a validly signed request is never throttled by the failed-login bucket", "status 429", ex))
        return out
    if not info.get("principal_charge"):
        return out
    who = info["principal"]
    blocked, retry = principal.take(who, ex.time)
    bucket = "principal"
    if not blocked and involved(obs.incidents.get(ex.incident), who):
        blocked, retry = decision.take((who, ex.incident), ex.time)
        bucket = "decision"
    if not obs.audit_available:
        return out
    limited = [e for e in obs.events
               if e.get("request_id") == ex.request_id and e.get("event") == "rate_limited"]
    if bool(limited) != blocked:
        out.append(violation("A8", obs, "a valid Slack click is throttled exactly when the independent bucket model says so", f"model says {'throttled' if blocked else 'allowed'}, audit shows {len(limited)} rate_limited event(s)", ex))
    elif blocked and (limited[0].get("bucket") != bucket or abs(int(limited[0].get("retry_after", -99)) - retry) > 1):
        out.append(violation("A8", obs, f"the throttle names the {bucket} bucket and a Retry-After near {retry}", f"{limited[0].get('bucket')!r}, {limited[0].get('retry_after')!r}", ex))
    return out


def check_a8(obs: Observation) -> list[Violation]:
    out = []
    ip, principal, decision = (BucketModel(obs.limits[k]) for k in ("auth_failures", "principal", "decision"))
    restarts, next_restart = sorted(obs.restarts), 0
    for ex in real(obs):
        while next_restart < len(restarts) and ex.seq >= restarts[next_restart]:
            for model in (ip, principal, decision):
                model.reset()
            next_restart += 1
        if ex.kind == "slack":
            out.extend(slack_charges(obs, ex, ip, principal, decision))
            continue
        if ex.group is not None or ex.kind not in PROTECTED_KINDS or not ex.limited_endpoint:
            continue
        if not ex.authenticated:
            blocked, retry = ip.take(ip_key(ex.address), ex.time)
        else:
            blocked, retry = principal.take(ex.actor, ex.time)
            if not blocked and ex.kind == "decision" and involved(obs.incidents.get(ex.incident), ex.actor):
                blocked, retry = decision.take((ex.actor, ex.incident), ex.time)
        if (ex.status == 429) != blocked:
            out.append(violation("A8", obs, "the request is throttled exactly when the independent bucket model says so", f"model says {'throttled' if blocked else 'allowed'}, got {ex.status}", ex))
        elif ex.status == 429:
            header = ex.headers.get("retry-after", "")
            if not header.isdigit() or abs(int(header) - retry) > 1:
                out.append(violation("A8", obs, f"Retry-After is a whole number of seconds near {retry}", f"Retry-After {header!r}", ex))
            if ex.response != LIMITED:
                out.append(violation("A8", obs, "a throttled response has the fixed body", f"{ex.response!r}", ex))
    return out


# ---- A9 ----


def expected_events(ex: Exchange) -> set[str] | None:
    """The audit event names allowed for this response, or None for no event."""
    if ex.kind == "slack":
        if ex.status == 429:
            return {"rate_limited"}
        if ex.status == 401:
            return {"authentication_failed"}
        if ex.status in (400, 413):
            return {"request_rejected"}
        # A verified click is always answered 200 and always leaves exactly one event.
        return {"slack_interaction_rejected", "rate_limited", "request_rejected",
                "request_failed", "decision_outcome"}
    if ex.kind == "health" and ex.status < 300:
        return None
    if ex.status == 429:
        return {"rate_limited"}
    if ex.kind in PROTECTED_KINDS and not ex.authenticated and ex.status == 401:
        return {"authentication_failed"}
    if ex.status < 400:
        if ex.kind == "create" and ex.status == 202:
            return {"incident_created"}
        if ex.kind == "decision" and ex.status in (200, 202):
            return {"decision_outcome"}
        return None
    names = {"request_rejected", "request_failed"}
    if ex.kind == "decision":
        names.add("decision_outcome")
    return names


def check_a9(obs: Observation) -> list[Violation]:
    out = []
    exchanges = real(obs)
    ids = [ex.request_id for ex in exchanges]
    for ex in exchanges:
        if not ex.request_id or not REQUEST_ID.fullmatch(ex.request_id):
            out.append(violation("A9", obs, "every response has a 32-hex request id", f"{ex.request_id!r}", ex))
    if len(set(ids)) != len(ids):
        out.append(violation("A9", obs, "request ids are unique", f"{len(ids) - len(set(ids))} repeated"))
    for ex in exchanges:
        if ex.request_id and ex.request_id == ex.sent_headers.get("x-request-id"):
            out.append(violation("A9", obs, "the request id is made by the server, never taken from the caller", "the response echoed the caller's id", ex))
    logged_secrets = obs.tokens + obs.hashes + obs.markers
    for level, message in obs.logs:
        for secret in logged_secrets:
            if secret in message:
                out.append(violation("A9", obs, "no token, key hash or request secret is ever logged", f"a {level} log line contains a secret"))
    if not obs.audit_available:
        return out
    by_request: dict[str | None, list[dict]] = defaultdict(list)
    for event in obs.events:
        by_request[event.get("request_id")].append(event)
        text = json.dumps(event)
        for secret in logged_secrets + obs.exception_markers:
            if secret in text:
                out.append(violation("A9", obs, "no secret, body, header, query or exception text is audited", f"event {event.get('event')} contains one"))
        if set(event) - EVENT_FIELDS:
            out.append(violation("A9", obs, "audit events use only the listed fields", f"extra fields {sorted(set(event) - EVENT_FIELDS)}"))
        route = event.get("route")
        if route not in TEMPLATES or any(iid in str(route) for iid in obs.incidents):
            out.append(violation("A9", obs, "the audited route is a template, never a URL", f"route {route!r}"))
    known = {ex.request_id for ex in exchanges}
    for rid in by_request:
        if rid not in known:
            out.append(violation("A9", obs, "every audit event belongs to a request that was made", f"request id {rid!r}"))
    for ex in exchanges:
        events = by_request.get(ex.request_id, [])
        allowed = expected_events(ex)
        names = [e["event"] for e in events]
        if allowed is None and events:
            out.append(violation("A9", obs, "a successful read is not audited", f"events {names}", ex))
        elif allowed is not None and (len(events) != 1 or names[0] not in allowed):
            out.append(violation("A9", obs, f"exactly one audit event from {sorted(allowed)}", f"events {names}", ex))
        for event in events:
            if ex.limited_endpoint:
                principal = ex.actor if ex.authenticated else None
                if event.get("principal") != principal:
                    out.append(violation("A9", obs, "the audited principal is the authenticated caller (or none)", f"{event.get('principal')!r}", ex))
            if event.get("client") != ip_key(ex.address):
                out.append(violation("A9", obs, "the audited client is the normalised address", f"{event.get('client')!r}", ex))
    return out


# ---- A10 ----


def check_a10(obs: Observation) -> list[Violation]:
    out = []
    secrets = obs.tokens + obs.hashes + obs.markers + obs.exception_markers
    for ex in real(obs):
        for secret in obs.tokens + obs.hashes:
            if secret in ex.text:
                out.append(violation("A10", obs, "a token or key hash never appears in a response", "found one", ex))
        if ex.status < 400:
            continue
        body = ex.response
        error = body.get("error") if isinstance(body, dict) else None
        if not (isinstance(body, dict) and set(body) == {"error"} and isinstance(error, dict)
                and set(error) <= {"code", "message", "details"}
                and isinstance(error.get("code"), str) and isinstance(error.get("message"), str)):
            out.append(violation("A10", obs, 'an error is {"error": {"code", "message", "details"?}}', f"{ex.text[:120]!r}", ex))
            continue
        for detail in error.get("details") or []:
            keys = set(detail) if isinstance(detail, dict) else set()
            if not (keys <= {"loc", "type"} or keys <= DECISION_DETAIL_KEYS):
                out.append(violation("A10", obs, "error details carry only location and type, or the decision fields", f"keys {sorted(keys)}", ex))
        for secret in secrets:
            if secret in ex.text:
                out.append(violation("A10", obs, "an error never echoes input, headers, tokens or exception text", "found a secret", ex))
        if re.search(r"Traceback|File \"|\.py[\":]", ex.text):
            out.append(violation("A10", obs, "an error never shows a stack trace or file path", f"{ex.text[:120]!r}", ex))
        if ex.status >= 500 and SERVER_ERRORS.get(error["code"]) != error["message"]:
            out.append(violation("A10", obs, "a server error is one of the generic ones", f"{error['code']}: {error['message']!r}", ex))
        if ex.status == 401 and error["message"] != "Authentication is required.":
            out.append(violation("A10", obs, "a 401 says nothing about why", f"{error['message']!r}", ex))
    return out


# ---- A11 ----


def check_a11(obs: Observation) -> list[Violation]:
    out, bad_period = [], False
    for ex in real(obs):
        if ex.keyfile_state != "valid" and ex.kind in PROTECTED_KINDS:
            bad_period = True
            if ex.status not in (401, 429, 413, 400, 422):
                out.append(violation("A11", obs, "while the key file is invalid or missing every protected request is refused", f"status {ex.status} with the key file {ex.keyfile_state}", ex))
    if bad_period and not any(level == "ERROR" and "API key file is not usable" in message for level, message in obs.logs):
        out.append(violation("A11", obs, "an unusable key file is logged as an ERROR", "no such log line"))
    return out


# ---- A12 ----


def check_a12(obs: Observation) -> list[Violation]:
    out = []
    exchanges = real(obs)
    for ex in exchanges:
        if ex.kind == "create" and ex.status == 503:
            if ex.registry_before is not None and ex.registry_after != ex.registry_before:
                out.append(violation("A12", obs, "a refused job stores nothing", f"registry {ex.registry_before} -> {ex.registry_after}", ex))
            if not ex.headers.get("retry-after", "").isdigit():
                out.append(violation("A12", obs, "a 503 carries Retry-After", f"{ex.headers.get('retry-after')!r}", ex))
    created = sum(1 for ex in exchanges if ex.kind == "create" and ex.status == 202)
    if obs.registry_count != created:
        out.append(violation("A12", obs, "the registry holds exactly the incidents that were accepted", f"{created} accepted, {obs.registry_count} stored"))
    sizes, limits = obs.limiter_sizes, obs.limits
    if sizes["auth_failures"] > limits["max_clients"]:
        out.append(violation("A12", obs, "the failed-login table stays within its cap", f"{sizes['auth_failures']} > {limits['max_clients']}"))
    for name in ("principal", "decision"):
        if sizes[name] > limits["max_keys"]:
            out.append(violation("A12", obs, f"the {name} table stays within its cap", f"{sizes[name]} > {limits['max_keys']}"))
    pairs = {(ex.actor, ex.incident) for ex in exchanges
             if ex.kind == "decision" and ex.authenticated and involved(obs.incidents.get(ex.incident), ex.actor)}
    pairs |= {(ex.actor, ex.incident) for ex in exchanges
              if ex.kind == "slack" and (ex.slack or {}).get("principal_charge")
              and involved(obs.incidents.get(ex.incident), ex.actor)}
    if sizes["decision"] > len(pairs):
        out.append(violation("A12", obs, "decision buckets exist only for incidents the caller can see", f"{sizes['decision']} buckets, {len(pairs)} visible pairs"))
    callers = {ex.actor for ex in exchanges if ex.authenticated and ex.kind in PROTECTED_KINDS}
    callers |= {ex.actor for ex in exchanges
                if ex.kind == "slack" and (ex.slack or {}).get("principal_charge")}
    if sizes["principal"] > len(callers):
        out.append(violation("A12", obs, "principal buckets exist only for authenticated callers", f"{sizes['principal']} buckets, {len(callers)} callers"))
    addresses = {ip_key(ex.address) for ex in exchanges if ex.kind in PROTECTED_KINDS and not ex.authenticated}
    addresses |= {ip_key(ex.address) for ex in exchanges
                  if ex.kind == "slack" and not (ex.slack or {}).get("verified")
                  and (ex.slack or {}).get("reaches_handler", True)}
    if sizes["auth_failures"] > len(addresses):
        out.append(violation("A12", obs, "failed-login buckets exist only for addresses that failed", f"{sizes['auth_failures']} buckets, {len(addresses)} addresses"))
    return out


def slack_events(obs: Observation, ex: Exchange, name: str) -> list[dict]:
    return [e for e in obs.events if e.get("request_id") == ex.request_id and e.get("event") == name]


def check_a13(obs: Observation) -> list[Violation]:
    """Authenticity of Slack clicks, against what the harness itself signed and sent."""
    out: list[Violation] = []
    for ex in real(obs):
        info = ex.slack
        if ex.kind != "slack" or not info or not info.get("reaches_handler", True):
            continue
        alone = ex.effect in (None, "none") and not ex.replies
        seen = f"status {ex.status}, effect {ex.effect}, {len(ex.replies)} reply(ies)"
        if not info["verified"]:
            if ex.status not in (401, 429) or not alone:
                out.append(violation("A13", obs, "a request that is not authentic is refused with 401 and has no effect", seen, ex))
            elif ex.status == 401 and obs.audit_available:
                causes = [e.get("reason") for e in slack_events(obs, ex, "authentication_failed")]
                if causes != [info["cause"]]:
                    out.append(violation("A13", obs, "an authentication failure is audited with its cause", f"expected {info['cause']!r}, audited {causes}", ex))
            continue
        if ex.status != 200 or ex.text != "":
            out.append(violation("A13", obs, "an authentic request is answered 200 with an empty body", f"status {ex.status}, body {ex.text[:40]!r}", ex))
        refusal = None
        if info["replay"]:
            refusal = ("a replayed request is left alone and audited as a replay", "replay")
        elif not info["well_formed"]:
            refusal = ("a payload that cannot be read is left alone and audited as bad_payload", "bad_payload")
        elif not info["app_ok"]:
            refusal = ("a request from another app is left alone and audited as wrong_app", "wrong_app")
        elif not info["team_ok"]:
            refusal = ("a request from another workspace is left alone and audited as wrong_workspace", "wrong_workspace")
        if refusal:
            clause, reason = refusal
            reasons = [e.get("reason") for e in slack_events(obs, ex, "slack_interaction_rejected")]
            if not alone or (obs.audit_available and reasons != [reason]):
                out.append(violation("A13", obs, clause, f"{seen}, audited {reasons}", ex))
    if obs.slack_secret_configured is not None:
        expected = 0 if obs.slack_secret_configured else 1 + len(obs.restarts)
        found = sum(1 for level, message in obs.logs
                    if level == "ERROR" and "without a signing secret" in message)
        if found != expected:
            out.append(violation("A13", obs, "a missing signing secret is logged as an ERROR once per start", f"{found} line(s), expected {expected}"))
    return out


def slack_reached_identity(info: dict) -> bool:
    """Did the click get far enough that the application had to work out who sent it?"""
    return bool(info.get("verified") and info.get("well_formed") and info.get("app_ok")
                and info.get("team_ok") and not info.get("replay")
                and info.get("reaches_handler", True))


def slack_may_decide(obs: Observation, ex: Exchange) -> bool:
    """By the harness's own model: may the principal this click's link names decide it?"""
    who = (ex.slack or {}).get("principal")
    incident = obs.incidents.get(ex.incident)
    return (who is not None and incident is not None
            and may_decide(incident, who, obs.principals.get(who, frozenset()), obs.allow_self_approval))


def check_a14(obs: Observation) -> list[Violation]:
    """Who a Slack click decides as, and what a refused click is told."""
    out: list[Violation] = []
    refusals: list[Exchange] = []
    for ex in real(obs):
        info = ex.slack
        if ex.kind != "slack" or not info or not slack_reached_identity(info):
            continue
        who = info["principal"]
        if ex.effect == "decided":
            if who is None:
                out.append(violation("A14", obs, "an identity the link file or key file does not allow decides nothing", f"decided with no linked, active principal", ex))
            elif not slack_may_decide(obs, ex):
                out.append(violation("A14", obs, "someone who may not decide the incident decides nothing", f"{who} decided it", ex))
            elif obs.audit_available:
                outcomes = slack_events(obs, ex, "decision_outcome")
                wrong = [o for o in outcomes if (o.get("principal"), o.get("via"), o.get("slack_user"), o.get("slack_team"))
                         != (who, "slack", info["user"], info["team"])]
                if not outcomes or wrong:
                    out.append(violation("A14", obs, "a click decides only as the principal its link names", f"audited {[(o.get('principal'), o.get('via'), o.get('slack_user')) for o in outcomes] or 'no outcome'}, linked {who}", ex))
        elif not slack_may_decide(obs, ex):
            if not any(e.get("reason") == "busy" for e in slack_events(obs, ex, "slack_interaction_rejected")):
                refusals.append(ex)
    names = re.compile(r"\b(" + "|".join(re.escape(n) for n in sorted(obs.principals)) + r")\b", re.I)
    reference = None
    for ex in refusals:
        texts = [json.dumps(r, sort_keys=True) for r in ex.replies]
        if len(texts) != 1:
            out.append(violation("A14", obs, "every refusal is answered with the same reply, which names no incident or principal", f"{len(texts)} replies", ex))
            continue
        reference = reference or texts[0]
        if texts[0] != reference:
            out.append(violation("A14", obs, "every refusal is answered with the same reply, which names no incident or principal", "this refusal reads differently from another", ex))
        elif ex.incident in texts[0] or names.search(texts[0]):
            out.append(violation("A14", obs, "every refusal is answered with the same reply, which names no incident or principal", "the reply names an incident or a principal", ex))
    return out


CHECKS: dict[str, Callable[[Observation], list[Violation]]] = {
    "A1": check_a1, "A2": check_a2, "A3": check_a3, "A4": check_a4, "A5": check_a5,
    "A6": check_a6, "A7": check_a7, "A8": check_a8, "A9": check_a9, "A10": check_a10,
    "A11": check_a11, "A12": check_a12, "A13": check_a13,
    "A14": check_a14,
}


def check_all(obs: Observation) -> list[Violation]:
    """Every invariant runs on every scenario; those that do not apply find nothing."""
    out: list[Violation] = []
    for check in CHECKS.values():
        out.extend(check(obs))
    return out
