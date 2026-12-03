"""Run the Supervisor graph for one job.

Each job opens its own SQLite connection and builds its own graph, as the
tests do for every resume. Nothing connection-bound is shared between
threads. The graph is synchronous and its investigators call asyncio.run,
which fails on a thread that has a running event loop, so a job refuses to
start on one: the graph belongs on a runner thread, never in a handler.
"""

import asyncio
import sqlite3
from collections.abc import Iterator, Mapping
from typing import NamedTuple
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from langgraph.checkpoint.sqlite import SqliteSaver

from app.state.serde import platform_serializer
from app.supervisor.graph import build_supervisor_graph
from app.supervisor.investigators import Investigator


def ensure_not_on_event_loop() -> None:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return
    raise RuntimeError(
        "The Supervisor graph must not run on an event-loop thread. "
        "Submit the job to the BoundedRunner."
    )


def thread_config(incident_id: str) -> dict[str, Any]:
    return {"configurable": {"thread_id": incident_id}}


# LangGraph saves the next checkpoint in the background by default, so a
# crash during a step can leave a checkpoint that still says the approval is
# pending after the action has started. "sync" saves each step before the
# next one begins, so the checkpoint always says where the run really was.
DURABILITY = "sync"


def invoke_graph(graph: Any, graph_input: Any, incident_id: str) -> Any:
    """The only way the API runs the graph. Always with synchronous durability."""
    return graph.invoke(graph_input, thread_config(incident_id), durability=DURABILITY)


def initialize_checkpoint_db(path: str | Path) -> None:
    """Create the checkpoint tables once, at startup. Safe to repeat."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(path), check_same_thread=False, timeout=30)
    try:
        SqliteSaver(connection, serde=platform_serializer()).setup()
    finally:
        connection.close()


@contextmanager
def graph_session(
    checkpoint_db_path: str | Path,
    investigators: Mapping[str, Investigator],
) -> Iterator[Any]:
    """Yield a freshly built graph on a connection that only this job uses."""
    ensure_not_on_event_loop()
    connection = sqlite3.connect(
        str(checkpoint_db_path), check_same_thread=False, timeout=30
    )
    try:
        saver = SqliteSaver(connection, serde=platform_serializer())
        yield build_supervisor_graph(investigators, saver)
    finally:
        connection.close()


# The one write a clean waiting checkpoint holds: the approval request itself.
INTERRUPT_CHANNEL = "__interrupt__"


class SavedCheckpoint(NamedTuple):
    """A snapshot and the channels of the writes LangGraph holds for its step.

    The writes matter because the snapshot alone can look untouched while the
    framework holds a decision it stored (`__resume__`) or an error it
    recorded (`__error__`) from an attempt that failed. The next decision for
    the same step would then be answered with that stored one.
    """

    snapshot: Any
    writes: tuple[str, ...]


def read_checkpoint(graph: Any, incident_id: str) -> SavedCheckpoint:
    config = thread_config(incident_id)
    snapshot = graph.get_state(config)
    saved = graph.checkpointer.get_tuple(config)
    writes = () if saved is None else tuple(c for _, c, _ in (saved.pending_writes or ()))
    return SavedCheckpoint(snapshot, writes)


def awaiting_approval(snapshot: Any) -> bool:
    """True if the run is paused at the approval step with a request pending."""
    return tuple(snapshot.next) == ("approval",) and any(
        task.interrupts for task in snapshot.tasks
    )


def pending_approval_payload(snapshot: Any) -> dict[str, Any] | None:
    """What the approval step is asking for now, or None."""
    if not awaiting_approval(snapshot):
        return None
    for task in snapshot.tasks:
        for interrupt in task.interrupts:
            value = interrupt.value
            if isinstance(value, dict):
                return value
    return None


def read_state(
    checkpoint_db_path: str | Path,
    investigators: Mapping[str, Investigator],
    incident_id: str,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """The saved state of an incident and its pending approval request, if any.

    An incident that has not saved anything yet gives an empty state.
    """
    with graph_session(checkpoint_db_path, investigators) as graph:
        snapshot = graph.get_state(thread_config(incident_id))
    return dict(snapshot.values), pending_approval_payload(snapshot)
