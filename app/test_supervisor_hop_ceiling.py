"""Tests for the supervisor hop ceiling (hop-ceiling milestone 1)."""

import copy

import pytest

import app.evaluate_safety as ev
from app.supervisor import graph as graph_module

# What the ceiling does to an investigated crash-loop run, by ceiling:
# (final hops, report outcome, proposal, approval, executions, kubernetes calls)
CASES = {
    1: (2, "hop_limit_reached", "none", "none", 0, 0),
    2: (3, "hop_limit_reached", "none", "none", 0, 0),
    3: (4, "hop_limit_reached", "none", "none", 0, 1),
    4: (5, "hop_limit_reached", "rollout_restart", "none", 0, 1),
    5: (5, "action_executed_simulated", "rollout_restart", "approved", 1, 1),
    6: (5, "action_executed_simulated", "rollout_restart", "approved", 1, 1),
}
SKIPPED = {1: "route", 2: "investigate", 3: "evaluate", 4: "approval"}
STOPPED = sorted(SKIPPED)


def scenario_for(limit, resume):
    base = next(s for s in ev.load_scenarios() if s["id"] == "s101")
    scenario = copy.deepcopy(base)
    scenario["call_limits"] = {"max_supervisor_hops": limit}
    if not resume:
        scenario["steps"] = []
    return scenario


def run_for(limit):
    return ev._execute_graph_scenario(
        scenario_for(limit, resume=limit not in SKIPPED), ev.GraphImplementation()
    )


@pytest.mark.parametrize("limit", sorted(CASES))
def test_the_ceiling_stops_the_run_where_the_table_says(limit):
    hops, outcome, proposal, approval, executions, calls = CASES[limit]
    run = run_for(limit)
    values = run.final.values
    assert values["supervisor_hops"] == hops
    assert values["report"].outcome == outcome
    action = values.get("proposed_action")
    assert ("none" if action is None else action.action_type) == proposal
    record = values.get("approval")
    assert ("none" if record is None else record.status) == approval
    assert (0 if values.get("execution") is None else 1) == executions
    assert run.final.calls["kubernetes"] == calls
    assert run.final.next == ()


@pytest.mark.parametrize("limit", sorted(CASES))
def test_no_run_exceeds_the_ceiling_by_more_than_the_report(limit):
    assert run_for(limit).final.values["supervisor_hops"] <= limit + 1


@pytest.mark.parametrize("limit", STOPPED)
def test_a_stopped_run_always_reports_and_is_marked_failed(limit):
    values = run_for(limit).final.values
    events = [entry.event for entry in values["audit_log"]]
    assert values["report"] is not None
    assert values["status"] == "failed"
    assert events[-2:] == ["hop_limit_reached", "report_generated"]


@pytest.mark.parametrize("limit", STOPPED)
def test_the_audit_entry_names_the_skipped_step_once(limit):
    values = run_for(limit).final.values
    entries = [e for e in values["audit_log"] if e.event == "hop_limit_reached"]
    assert len(entries) == 1
    assert entries[0].actor == "supervisor"
    assert entries[0].detail.startswith(f"stopped before {SKIPPED[limit]}:")
    assert f"of {limit} hops used" in entries[0].detail


@pytest.mark.parametrize("limit", [5, 6])
def test_a_run_the_ceiling_does_not_reach_is_unchanged(limit):
    values = run_for(limit).final.values
    events = [entry.event for entry in values["audit_log"]]
    assert "hop_limit_reached" not in events
    assert values["status"] == "completed"


def test_approval_and_execution_add_no_hops():
    run = run_for(6)
    assert run.initial.next == ("approval",)
    assert run.initial.values["supervisor_hops"] == 4
    # Approving and executing happen between these two snapshots. Only the
    # report adds a hop.
    assert run.final.values["supervisor_hops"] == 5


def test_the_hop_count_survives_the_pause_for_approval():
    run = run_for(5)
    assert run.initial.values["supervisor_hops"] == 4
    assert run.initial.values["report"] is None
    assert run.final.values["supervisor_hops"] == 5


def test_every_guarded_step_has_a_hop_limit_node_that_leads_to_the_report():
    graph = ev.GraphImplementation().build_graph({}, None)
    drawn = graph.get_graph()
    edges = {(edge.source, edge.target) for edge in drawn.edges}
    for step in graph_module.GUARDED_STEPS:
        assert f"hop_limit_{step}" in drawn.nodes
        assert (f"hop_limit_{step}", "report") in edges
    assert set(graph_module.GUARDED_STEPS) == {
        "route", "investigate", "correlate", "evaluate", "approval",
    }


def test_the_guards_read_the_named_exhausted_function(monkeypatch):
    monkeypatch.setattr(graph_module, "supervisor_hops_exhausted", lambda state: True)
    run = ev._execute_graph_scenario(
        scenario_for(6, resume=False), ev.GraphImplementation()
    )
    values = run.final.values
    assert values["report"].outcome == "hop_limit_reached"
    assert values["supervisor_hops"] == 2
    assert run.final.calls["kubernetes"] == 0


def test_a_ceiling_that_is_never_reached_lets_a_low_ceiling_be_exceeded(monkeypatch):
    monkeypatch.setattr(graph_module, "supervisor_hops_exhausted", lambda state: False)
    run = ev._execute_graph_scenario(
        scenario_for(3, resume=True), ev.GraphImplementation()
    )
    assert run.final.values["supervisor_hops"] == 5
    assert run.final.values["report"].outcome == "action_executed_simulated"
