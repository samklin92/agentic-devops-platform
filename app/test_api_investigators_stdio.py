"""The shared default investigators against the real simulated MCP servers.

D11 builds the investigators once and shares them across worker threads.
These tests prove that is safe with real stdio subprocesses: findings
produced concurrently from shared instances equal the findings produced
one at a time, for every target. They start the servers as subprocesses,
so run pytest from the repository root.
"""

import threading

import pytest

from app.api.graph_session import graph_session, initialize_checkpoint_db, thread_config
from app.api.investigators import default_investigators
from app.api.runner import BoundedRunner
from app.state.graph_state import new_platform_state
from app.state.models import IncidentContext

# Every test here starts subprocesses or servers: see docs/testing.md.
pytestmark = pytest.mark.slow

TARGETS = [
    ("production", "inventory-api"),  # CrashLoopBackOff
    ("production", "payment-api"),    # healthy
    ("staging", "inventory-api"),     # healthy
]


def incident(namespace, name, tag):
    return IncidentContext(
        incident_id=f"stdio-{tag}",
        description=f"Investigate {name} in {namespace}: pod {name} may be crashing",
        severity="high",
        environment=namespace,
        namespace=namespace,
        pod_name=name,
        deployment=name,
    )


def normalised(finding):
    """Everything about a finding that depends on what was investigated."""
    return (
        finding.agent_name,
        finding.status,
        finding.summary,
        tuple(finding.signals),
        finding.evidence_quality,
        tuple((e.source_tool, e.observation) for e in finding.evidence),
        finding.error_message,
    )


@pytest.fixture(scope="module")
def shared():
    return default_investigators()


@pytest.fixture(scope="module")
def baseline(shared):
    return {
        (namespace, name, specialist): normalised(fn(incident(namespace, name, "base")))
        for namespace, name in TARGETS
        for specialist, fn in shared.items()
    }


def test_every_baseline_investigation_completes(baseline):
    assert len(baseline) == 9
    assert {value[1] for value in baseline.values()} == {"completed"}


def test_shared_investigators_give_the_same_findings_from_many_threads(shared, baseline):
    mismatches, errors = [], []
    lock = threading.Lock()

    def worker(number):
        namespace, name = TARGETS[number % len(TARGETS)]
        for specialist, fn in shared.items():
            try:
                got = normalised(fn(incident(namespace, name, f"w{number}")))
            except Exception as exc:  # recorded, asserted below
                with lock:
                    errors.append(f"{specialist}: {type(exc).__name__}")
                continue
            if got != baseline[(namespace, name, specialist)]:
                with lock:
                    mismatches.append((namespace, name, specialist))

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]

    assert errors == []
    assert mismatches == []


def test_concurrent_graph_jobs_with_the_shared_investigators_match_one_at_a_time(
    shared, tmp_path
):
    db_path = str(tmp_path / "checkpoints.sqlite")
    initialize_checkpoint_db(db_path)

    def run(namespace, name, tag):
        with graph_session(db_path, shared) as graph:
            graph.invoke(
                new_platform_state(incident(namespace, name, tag)),
                thread_config(f"stdio-{tag}"),
            )
            values = graph.get_state(thread_config(f"stdio-{tag}")).values
        action = values.get("proposed_action")
        return (
            action.action_type if action else None,
            sorted(normalised(f) for f in values["findings"]),
        )

    one_at_a_time = {
        (namespace, name): run(namespace, name, f"seq-{n}")
        for n, (namespace, name) in enumerate(TARGETS)
    }

    runner = BoundedRunner(3, 0)
    try:
        futures = {
            (namespace, name): runner.admit().submit(run, namespace, name, f"par-{n}")
            for n, (namespace, name) in enumerate(TARGETS)
        }
        concurrent = {key: future.result(timeout=120) for key, future in futures.items()}
    finally:
        runner.shutdown()

    assert concurrent == one_at_a_time
    # The crash-looping pod is the one that gets a proposal.
    assert one_at_a_time[("production", "inventory-api")][0] is not None
