"""The job that runs one incident on a worker thread."""

import logging
from collections.abc import Mapping
from pathlib import Path

from app.api.graph_session import (
    awaiting_approval,
    graph_session,
    invoke_graph,
    thread_config,
)
from app.api.registry import IncidentRegistry
from app.state.graph_state import new_platform_state
from app.state.models import IncidentContext
from app.supervisor.investigators import Investigator

logger = logging.getLogger("app.api")


def run_incident(
    checkpoint_db_path: str | Path,
    investigators: Mapping[str, Investigator],
    registry: IncidentRegistry,
    incident: IncidentContext,
) -> None:
    """Run the graph until it finishes or waits for a decision.

    The registry follows the run: queued, then running, then either
    awaiting_approval or finished. A crash is recorded as failed with the
    fixed code `run_error`; the exception itself goes to the log only. If
    the incident is no longer queued (a restart ended it) nothing runs.
    """
    incident_id = incident.incident_id
    if not registry.transition(incident_id, ("queued",), "running"):
        return
    try:
        with graph_session(checkpoint_db_path, investigators) as graph:
            invoke_graph(graph, new_platform_state(incident), incident_id)
            snapshot = graph.get_state(thread_config(incident_id))
        end = "awaiting_approval" if awaiting_approval(snapshot) else "finished"
        registry.transition(incident_id, ("running",), end)
    except Exception:
        logger.exception("Incident run failed: %s", incident_id)
        registry.transition(incident_id, ("running",), "failed", "run_error")
