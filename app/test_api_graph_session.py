import asyncio
import sqlite3
import threading
from types import MappingProxyType, SimpleNamespace

import pytest
from langgraph.types import Command

from app.api.graph_session import (
    ensure_not_on_event_loop,
    graph_session,
    initialize_checkpoint_db,
    thread_config,
)
from app.api.runner import BoundedRunner
from app.state.graph_state import new_platform_state
from app.state.models import Finding
from app.test_supervisor_graph import FakeInvestigator, crash_loop_finding, make_incident
from app.usage import record_llm_usage


@pytest.fixture
def db_path(tmp_path):
    path = str(tmp_path / "checkpoints.sqlite")
    initialize_checkpoint_db(path)
    return path


@pytest.fixture
def runner():
    runner = BoundedRunner(4, 32)
    yield runner
    runner.shutdown()


def run_incident(db_path, investigators, incident_id):
    with graph_session(db_path, investigators) as graph:
        graph.invoke(new_platform_state(make_incident(incident_id=incident_id)),
                     thread_config(incident_id))
        return graph.get_state(thread_config(incident_id))


# ---- the loop-thread guard ----


def test_a_job_refuses_to_run_on_an_event_loop_thread(db_path):
    async def on_the_loop():
        with graph_session(db_path, {"kubernetes": FakeInvestigator(crash_loop_finding())}):
            pass  # pragma: no cover - the guard raises first

    with pytest.raises(RuntimeError, match="event-loop thread"):
        asyncio.run(on_the_loop())


def test_the_guard_passes_on_an_ordinary_thread():
    ensure_not_on_event_loop()


def test_the_same_job_works_when_it_goes_through_the_runner(db_path, runner):
    investigators = {"kubernetes": FakeInvestigator(crash_loop_finding())}

    async def from_a_handler():
        # What a handler does: hand the job to the runner, never run it inline.
        future = runner.admit().submit(run_incident, db_path, investigators, "inc-a")
        return await asyncio.wrap_future(future)

    snapshot = asyncio.run(from_a_handler())
    assert snapshot.next == ("approval",)
    assert [f.status for f in snapshot.values["findings"]] == ["completed"]


# ---- one connection per job ----


def test_the_connection_is_closed_when_the_job_ends(db_path):
    with graph_session(db_path, {"kubernetes": FakeInvestigator(crash_loop_finding())}) as graph:
        connection = graph.checkpointer.conn
        connection.execute("SELECT 1")
    with pytest.raises(sqlite3.ProgrammingError):
        connection.execute("SELECT 1")


def test_each_job_gets_its_own_connection_and_graph(db_path):
    seen = []
    investigators = {"kubernetes": FakeInvestigator(crash_loop_finding())}
    for _ in range(2):
        with graph_session(db_path, investigators) as graph:
            seen.append((id(graph), id(graph.checkpointer.conn)))
    assert seen[0][0] != seen[1][0] or seen[0][1] != seen[1][1]
    assert seen[0][1] != seen[1][1]


def test_a_failure_inside_a_job_still_closes_the_connection(db_path):
    holder = []
    with pytest.raises(KeyError):
        with graph_session(db_path, {"kubernetes": FakeInvestigator(crash_loop_finding())}) as g:
            holder.append(g.checkpointer.conn)
            raise KeyError("boom")
    with pytest.raises(sqlite3.ProgrammingError):
        holder[0].execute("SELECT 1")


def test_initialising_the_checkpoint_db_is_safe_to_repeat(tmp_path):
    path = tmp_path / "deep" / "dir" / "c.sqlite"
    initialize_checkpoint_db(path)
    initialize_checkpoint_db(path)
    with sqlite3.connect(path) as connection:
        tables = {r[0] for r in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert {"checkpoints", "writes"} <= tables


def test_the_thread_config_names_the_incident():
    assert thread_config("inc-9") == {"configurable": {"thread_id": "inc-9"}}


# ---- many jobs at once ----


@pytest.mark.slow
def test_many_incidents_run_in_parallel_on_one_database_without_crosstalk(db_path, runner):
    class Echo:
        """One investigator shared by every job; its finding names its incident."""

        def __init__(self):
            self.lock = threading.Lock()
            self.calls = 0

        def __call__(self, incident):
            with self.lock:
                self.calls += 1
            base = crash_loop_finding()
            return Finding(
                agent_name="kubernetes",
                summary=f"investigated {incident.incident_id}",
                evidence=base.evidence,
                evidence_quality="corroborated",
                signals=["crash_loop"],
            )

    shared = MappingProxyType({"kubernetes": Echo()})
    ids = [f"inc-{n:02d}" for n in range(16)]
    futures = {i: runner.admit().submit(run_incident, db_path, shared, i) for i in ids}
    snapshots = {i: f.result(timeout=60) for i, f in futures.items()}

    assert shared["kubernetes"].calls == 16
    for incident_id, snapshot in snapshots.items():
        assert snapshot.next == ("approval",)
        assert snapshot.values["incident"].incident_id == incident_id
        assert [f.summary for f in snapshot.values["findings"]] == [
            f"investigated {incident_id}"
        ]
        assert {e.incident_id for e in snapshot.values["audit_log"]} == {incident_id}


def test_usage_records_stay_with_their_own_incident_across_threads(db_path, runner):
    def investigator(incident):
        record_llm_usage(
            SimpleNamespace(usage=SimpleNamespace(input_tokens=11, output_tokens=7)),
            model=f"model-for-{incident.incident_id}",
        )
        return crash_loop_finding()

    ids = [f"inc-{n:02d}" for n in range(12)]
    futures = {
        i: runner.admit().submit(run_incident, db_path, {"kubernetes": investigator}, i)
        for i in ids
    }
    for incident_id, future in futures.items():
        usage = future.result(timeout=60).values["usage"]
        assert [(u.incident_id, u.model) for u in usage] == [
            (incident_id, f"model-for-{incident_id}")
        ]


def test_a_decision_can_be_made_on_a_different_thread_than_the_run(db_path, runner):
    investigators = {"kubernetes": FakeInvestigator(crash_loop_finding())}
    started_on = runner.admit().submit(
        run_incident, db_path, investigators, "inc-x").result(timeout=60)
    action_id = started_on.values["proposed_action"].action_id
    names = []

    def decide():
        names.append(threading.current_thread().name)
        with graph_session(db_path, investigators) as graph:
            graph.invoke(
                Command(resume={"approved": True, "decided_by": "bob", "action_id": action_id}),
                thread_config("inc-x"),
            )
            return graph.get_state(thread_config("inc-x"))

    final = runner.admit().submit(decide).result(timeout=60)
    assert final.next == ()
    assert final.values["report"].outcome == "action_executed_simulated"
    assert [e.event for e in final.values["audit_log"]].count("execution_simulated") == 1
    assert names[0] != threading.current_thread().name
