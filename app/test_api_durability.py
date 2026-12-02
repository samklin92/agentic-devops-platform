import re
from pathlib import Path
from types import SimpleNamespace

import pytest
from langgraph.types import Command

import app.supervisor.graph as graph_module
from app.api import decisions, jobs
from app.api.graph_session import (
    DURABILITY,
    graph_session,
    initialize_checkpoint_db,
    invoke_graph,
    thread_config,
)
from app.api.registry import SqliteIncidentRegistry
from app.state.graph_state import new_platform_state
from app.test_supervisor_graph import FakeInvestigator, crash_loop_finding, make_incident

API_DIR = Path(__file__).resolve().parent / "api"


def test_durability_is_synchronous():
    assert DURABILITY == "sync"


def test_invoke_graph_passes_synchronous_durability_and_the_thread_config():
    seen = {}

    class Graph:
        def invoke(self, graph_input, config, **kwargs):
            seen.update(input=graph_input, config=config, kwargs=kwargs)
            return "done"

    assert invoke_graph(Graph(), {"x": 1}, "inc-9") == "done"
    assert seen["input"] == {"x": 1}
    assert seen["config"] == thread_config("inc-9")
    assert seen["kwargs"] == {"durability": "sync"}


def test_no_api_module_runs_the_graph_except_through_invoke_graph():
    offenders = []
    for path in sorted(API_DIR.glob("*.py")):
        if path.name == "graph_session.py":
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if re.search(r"\.(invoke|ainvoke|stream|astream)\(", line):
                offenders.append(f"{path.name}:{number}")
    assert offenders == []


def test_both_jobs_run_the_graph_through_invoke_graph(tmp_path, monkeypatch):
    calls = []
    real = invoke_graph

    def spy(graph, graph_input, incident_id):
        calls.append(type(graph_input).__name__)
        return real(graph, graph_input, incident_id)

    monkeypatch.setattr(jobs, "invoke_graph", spy)
    monkeypatch.setattr(decisions, "invoke_graph", spy)
    db = str(tmp_path / "c.sqlite")
    initialize_checkpoint_db(db)
    registry = SqliteIncidentRegistry(tmp_path / "r.db")
    registry.create("inc-001", "alice", ["bob"])
    investigators = {"kubernetes": FakeInvestigator(crash_loop_finding())}

    jobs.run_incident(db, investigators, registry, make_incident())
    with graph_session(db, investigators) as graph:
        action_id = graph.get_state(thread_config("inc-001")).values["proposed_action"].action_id
    registry.transition("inc-001", ["awaiting_approval"], "deciding")
    decisions.apply_decision(db, investigators, registry, "inc-001",
                             decisions.build_payload({"approved": True, "action_id": action_id}, "bob"))

    # The initial run passes the state (a TypedDict, so a dict); the decision
    # passes a Command. Both went through invoke_graph.
    assert calls == ["dict", "Command"]


def test_a_failure_inside_the_execute_step_leaves_the_approval_recorded(tmp_path, monkeypatch):
    """With synchronous durability the checkpoint is exact at every step boundary.

    The approval is saved before the execute step starts. If the process dies
    inside it, the checkpoint says the approval was accepted and the action
    is pending. It never says "still waiting", which would invite a replay.
    """
    db = str(tmp_path / "c.sqlite")
    initialize_checkpoint_db(db)
    investigators = {"kubernetes": FakeInvestigator(crash_loop_finding())}
    with graph_session(db, investigators) as graph:
        invoke_graph(graph, new_platform_state(make_incident()), "inc-001")
        action_id = graph.get_state(thread_config("inc-001")).values["proposed_action"].action_id

    def dies(**kwargs):
        raise RuntimeError("died inside the execute step")

    monkeypatch.setattr(graph_module, "ExecutionRecord", dies)
    with graph_session(db, investigators) as graph:
        with pytest.raises(RuntimeError):
            invoke_graph(graph, Command(resume={"approved": True, "decided_by": "bob",
                                                "action_id": action_id}), "inc-001")
    monkeypatch.undo()

    with graph_session(db, investigators) as graph:
        snapshot = graph.get_state(thread_config("inc-001"))
    assert snapshot.next == ("execute",)
    assert snapshot.values["approval"].status == "approved"
    assert snapshot.values["execution"] is None
