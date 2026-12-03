"""Reading a checkpoint to decide where a run really is.

Two places need this: the decision job, which must inspect the checkpoint
while it holds the `deciding` claim, and startup, which must settle any
incident a restart caught in the middle of a decision.

The verdicts, and why each is safe:

- `awaiting_approval`: paused at the approval step, with nothing decided,
  executed or reported, **and nothing stored for that step except the
  approval request itself**. A failed attempt can leave the framework
  holding the decision it was given (`__resume__`) or an error, invisible in
  the state but answered to the next decision for the same step: a second
  approver's rejection would be answered with the first approver's stored
  approval. Such a checkpoint is not waiting; it is `interrupted`
  (`resume_pending`) for a human.
- `finished`: the graph completed and reported.
- `interrupted`: anything else. That includes an approval that was accepted
  while its execution is pending or may have started, a checkpoint that is
  missing, unreadable, or inconsistent. A human must look. Nothing is ever
  inferred from the absence of evidence, and nothing is ever continued
  automatically: a stale approval must not run unattended after a restart.
"""

import logging
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.api.graph_session import (
    INTERRUPT_CHANNEL,
    awaiting_approval,
    graph_session,
    read_checkpoint,
)
from app.api.registry import IncidentRegistry
from app.supervisor.investigators import Investigator

logger = logging.getLogger("app.api")


@dataclass(frozen=True)
class Verdict:
    kind: str  # awaiting_approval | finished | interrupted
    code: str | None = None  # why, when interrupted


def classify_checkpoint(snapshot: Any, writes: Collection[str]) -> Verdict:
    """`writes` are the channels of the writes held for the pending step.

    It has no default on purpose: a caller that forgets it would read a
    checkpoint holding a stored decision as clean.
    """
    values = snapshot.values
    if not values:
        return Verdict("interrupted", "checkpoint_missing")
    clean = (
        values.get("proposed_action") is not None
        and values.get("approval") is None
        and values.get("execution") is None
        and values.get("report") is None
    )
    if awaiting_approval(snapshot):
        if not clean:
            return Verdict("interrupted", "checkpoint_inconsistent")
        if set(writes) - {INTERRUPT_CHANNEL}:
            return Verdict("interrupted", "resume_pending")
        return Verdict("awaiting_approval")
    if not snapshot.next:
        if values.get("report") is None:
            return Verdict("interrupted", "checkpoint_inconsistent")
        return Verdict("finished")
    # Paused somewhere else: a decision was accepted and what follows it is
    # pending or in progress. Whether the action ran is not known.
    return Verdict("interrupted", "decision_in_flight")


def read_verdict(
    checkpoint_db_path: str | Path,
    investigators: Mapping[str, Investigator],
    incident_id: str,
) -> Verdict:
    try:
        with graph_session(checkpoint_db_path, investigators) as graph:
            saved = read_checkpoint(graph, incident_id)
    except Exception:
        logger.exception("Could not read the checkpoint of %s", incident_id)
        return Verdict("interrupted", "checkpoint_unreadable")
    return classify_checkpoint(saved.snapshot, saved.writes)


def settle(registry: IncidentRegistry, incident_id: str, verdict: Verdict) -> bool:
    """Move a `deciding` incident to where its checkpoint says it is."""
    code = verdict.code if verdict.kind == "interrupted" else None
    return registry.transition(incident_id, ("deciding",), verdict.kind, code)


def reconcile_deciding(
    registry: IncidentRegistry,
    checkpoint_db_path: str | Path,
    investigators: Mapping[str, Investigator],
) -> dict[str, int]:
    """Settle every incident a restart caught while it was being decided.

    Must run on a thread without an event loop, before requests are served.
    """
    counts = {"awaiting_approval": 0, "finished": 0, "interrupted": 0}
    for record in registry.list_in_state("deciding"):
        verdict = read_verdict(checkpoint_db_path, investigators, record.incident_id)
        if not settle(registry, record.incident_id, verdict):
            continue
        counts[verdict.kind] += 1
        if verdict.kind == "awaiting_approval":
            logger.warning(
                "A decision on %s was in flight at restart and was not applied; "
                "it must be submitted again.", record.incident_id)
        elif verdict.kind == "interrupted":
            logger.error(
                "Incident %s was being decided at restart and needs human review (%s).",
                record.incident_id, verdict.code)
    return counts
