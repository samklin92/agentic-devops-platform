"""Applying one human decision to an incident.

The caller has already claimed the incident (`awaiting_approval` to
`deciding`), so only one decision runs at a time. This code runs on a
worker thread and does not trust the registry: it inspects the checkpoint
while the claim is held, and acts only if the checkpoint is waiting at the
approval step with nothing decided, executed or reported.

It then resumes the graph with synchronous durability and settles the
registry from what the checkpoint says afterwards:

    invalid, attempts left        deciding -> awaiting_approval   (rejected)
    invalid, last attempt         deciding -> finished            (exhausted)
    valid, run completed          deciding -> finished            (applied)
    checkpoint not waiting        deciding -> finished/interrupted (stale)
    unexpected failure            deciding -> awaiting_approval (untouched),
                                   interrupted or finished (by checkpoint evidence)
"""

import logging
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from langgraph.types import Command

from app.api.graph_session import (
    graph_session,
    invoke_graph,
    pending_approval_payload,
    read_checkpoint,
)
from app.api.reconcile import Verdict, classify_checkpoint, read_verdict, settle
from app.api.registry import IncidentRegistry
from app.supervisor.investigators import Investigator

logger = logging.getLogger("app.api")

ALLOWED_KEYS = frozenset({"approved", "action_id", "reason"})


@dataclass(frozen=True)
class DecisionResult:
    kind: str  # applied | rejected | exhausted | stale | failed
    run_state: str
    code: str | None = None
    attempt: int = 0
    attempts_remaining: int = 0
    outcome: str | None = None


def build_payload(body: Mapping[str, Any], decided_by: str) -> dict[str, Any]:
    """The resume value for the graph.

    `decided_by` is always the authenticated principal. Only the allowed keys
    are passed on, with whatever types they have, so that a badly typed
    value reaches the graph and is recorded there as a rejected attempt.
    Absent keys are left out.
    """
    payload = {key: body[key] for key in ALLOWED_KEYS if key in body}
    payload["decided_by"] = decided_by
    return payload


def _transition(registry: IncidentRegistry, incident_id: str, new: str, code=None) -> None:
    if not registry.transition(incident_id, ("deciding",), new, code):
        logger.warning("Incident %s was no longer deciding when settled as %s.", incident_id, new)


def _stale(registry: IncidentRegistry, incident_id: str, verdict: Verdict) -> DecisionResult:
    """The checkpoint is not waiting for a decision. Nothing is resumed."""
    settle(registry, incident_id, verdict)
    state = "finished" if verdict.kind == "finished" else "interrupted"
    # A checkpoint that is waiting is never stale; this is for completeness.
    return DecisionResult("stale", state, code=verdict.code)


def _after(registry, incident_id, before, after) -> DecisionResult:
    verdict = classify_checkpoint(after.snapshot, after.writes)
    before, after = before.snapshot, after.snapshot
    attempts_before = before.values.get("approval_attempts") or 0
    attempts_after = after.values.get("approval_attempts") or 0
    if verdict.kind == "awaiting_approval":
        if attempts_after == attempts_before + 1:
            payload = pending_approval_payload(after) or {}
            _transition(registry, incident_id, "awaiting_approval")
            return DecisionResult(
                "rejected",
                "awaiting_approval",
                code=after.values.get("last_decision_rejection"),
                attempt=attempts_after,
                attempts_remaining=payload.get("attempts_remaining", 0),
            )
        # Still waiting but no attempt was counted: nothing explains that.
        settle(registry, incident_id, Verdict("interrupted", "checkpoint_inconsistent"))
        return DecisionResult("failed", "interrupted", code="checkpoint_inconsistent")
    if verdict.kind == "finished":
        outcome = after.values["report"].outcome
        _transition(registry, incident_id, "finished")
        if outcome == "approval_attempts_exhausted":
            return DecisionResult(
                "exhausted", "finished", code=after.values.get("last_decision_rejection"),
                attempt=attempts_after, attempts_remaining=0, outcome=outcome)
        return DecisionResult("applied", "finished", outcome=outcome)
    settle(registry, incident_id, verdict)
    return DecisionResult("failed", "interrupted", code=verdict.code)


def _after_failure(registry, incident_id, checkpoint_db_path, investigators) -> DecisionResult:
    """An unexpected error. What the checkpoint says now decides the state."""
    verdict = read_verdict(checkpoint_db_path, investigators, incident_id)
    if verdict.kind == "awaiting_approval":
        # The checkpoint proves no decision was accepted and the framework
        # holds nothing stored for this step (see reconcile.py), so a fresh
        # decision cannot be answered with an old one. Allow a retry.
        _transition(registry, incident_id, "awaiting_approval")
        return DecisionResult("failed", "awaiting_approval", code="decision_error")
    if verdict.kind == "finished":
        _transition(registry, incident_id, "finished")
        return DecisionResult("applied", "finished")
    settle(registry, incident_id, verdict)
    return DecisionResult("failed", "interrupted", code=verdict.code)


def apply_decision(
    checkpoint_db_path: str | Path,
    investigators: Mapping[str, Investigator],
    registry: IncidentRegistry,
    incident_id: str,
    payload: Mapping[str, Any],
) -> DecisionResult:
    """Run on a worker thread by the caller that holds the `deciding` claim."""
    try:
        with graph_session(checkpoint_db_path, investigators) as graph:
            before = read_checkpoint(graph, incident_id)
            verdict = classify_checkpoint(before.snapshot, before.writes)
            if verdict.kind != "awaiting_approval":
                return _stale(registry, incident_id, verdict)
            invoke_graph(graph, Command(resume=dict(payload)), incident_id)
            after = read_checkpoint(graph, incident_id)
        return _after(registry, incident_id, before, after)
    except Exception:
        logger.exception("Applying a decision failed: %s", incident_id)
        return _after_failure(registry, incident_id, checkpoint_db_path, investigators)
