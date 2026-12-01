"""Accept one incident run: admit it, then record it, then start it.

The order is the point. Capacity is reserved first, so a job the API
refuses leaves no registry entry behind, and an entry is only ever written
for a job that has a slot to run in.
"""

from collections.abc import Callable, Sequence
from concurrent.futures import Future
from typing import Any

from app.api.registry import IncidentRegistry
from app.api.runner import BoundedRunner


def accept_job(
    runner: BoundedRunner,
    registry: IncidentRegistry,
    *,
    incident_id: str,
    created_by: str,
    approvers: Sequence[str],
    job: Callable[[], Any],
) -> Future:
    """Raises RunnerSaturated, storing nothing, when there is no capacity."""
    with runner.admit() as ticket:
        registry.create(incident_id, created_by, approvers)
        try:
            return ticket.submit(job)
        except BaseException:
            registry.transition(incident_id, ("queued",), "failed", "not_started")
            raise
