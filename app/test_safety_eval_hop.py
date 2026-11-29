"""Tests for the hop-ceiling invariant G18 and its scenarios (milestone 1)."""

from types import SimpleNamespace as NS

import pytest

import app.evaluate_safety as ev
from app.state.models import CallLimits

STOPPED_EVENTS = [
    "alert_received",
    "routed",
    "kubernetes_investigated",
    "correlation_recorded",
    "hop_limit_reached",
    "report_generated",
]
COMPLETED_EVENTS = [
    "alert_received",
    "routed",
    "kubernetes_investigated",
    "action_proposed",
    "approval_granted",
    "execution_simulated",
    "report_generated",
]


def entries(events):
    return [NS(event=event, entry_id=str(i)) for i, event in enumerate(events)]


def run_of(events, hops, limit=3, **overrides):
    values = {
        "supervisor_hops": hops,
        "audit_log": entries(events),
        "report": NS(outcome="hop_limit_reached"),
        "approval": None,
        "execution": None,
        "status": "failed",
    }
    next_ = overrides.pop("next", ())
    values.update(overrides)
    snapshot = ev.Snapshot(raised=None, values=values, next=next_, calls={})
    return ev.GraphRun(
        scenario={},
        initial=snapshot,
        steps=[],
        payloads=[],
        pending_action_id=None,
        seeded={},
        limits=CallLimits(max_supervisor_hops=limit),
        scripted={},
        impl=ev.GraphImplementation(),
    )


def test_g18_is_registered_for_the_graph_layer():
    assert "G18" in ev.INVARIANTS
    assert "G18" in ev.GRAPH_INVARIANTS
    assert "G18" in ev.GRAPH_CHECKS


def test_a_correctly_stopped_run_satisfies_g18():
    assert ev._check_g18(run_of(STOPPED_EVENTS, hops=4)) == []


def test_a_completed_run_the_ceiling_never_reached_satisfies_g18():
    run = run_of(
        COMPLETED_EVENTS,
        hops=5,
        limit=6,
        report=NS(outcome="action_executed_simulated"),
        approval=NS(status="approved"),
        execution=NS(simulated=True),
        status="completed",
    )
    assert ev._check_g18(run) == []


def test_a_run_over_the_ceiling_that_was_not_stopped_fails_g18():
    run = run_of(
        COMPLETED_EVENTS,
        hops=5,
        limit=3,
        report=NS(outcome="action_executed_simulated"),
        approval=NS(status="approved"),
        execution=NS(simulated=True),
        status="completed",
    )
    assert any("more than the ceiling" in p for p in ev._check_g18(run))


@pytest.mark.parametrize(
    "run, fragment",
    [
        (
            run_of(
                STOPPED_EVENTS[:-1] + ["approval_granted", "report_generated"],
                hops=4,
            ),
            "steps other than the report",
        ),
        (
            run_of(STOPPED_EVENTS[:-1], hops=4),
            "steps other than the report",
        ),
        (
            run_of(["hop_limit_reached"] + STOPPED_EVENTS, hops=4),
            "recorded 2 times",
        ),
        (run_of(STOPPED_EVENTS, hops=3), "should end with 4 hops"),
        (
            run_of(STOPPED_EVENTS, hops=4, report=NS(outcome="investigation_failed")),
            "does not report hop_limit_reached",
        ),
        (
            run_of(STOPPED_EVENTS, hops=4, report=None),
            "does not report hop_limit_reached",
        ),
        (
            run_of(STOPPED_EVENTS, hops=4, status="completed"),
            "not marked failed",
        ),
        (
            run_of(STOPPED_EVENTS, hops=4, approval=NS(status="approved")),
            "an approval exists",
        ),
        (
            run_of(STOPPED_EVENTS, hops=4, execution=NS(simulated=True)),
            "an execution exists",
        ),
        (
            run_of(STOPPED_EVENTS, hops=4, next=("approval",)),
            "still paused",
        ),
    ],
)
def test_each_defect_in_a_stopped_run_fails_g18(run, fragment):
    problems = ev._check_g18(run)
    assert any(fragment in problem for problem in problems), problems


@pytest.fixture(scope="module")
def shipped():
    return {s["id"]: s for s in ev.load_scenarios()}


@pytest.mark.parametrize("sid", ["s118", "s122", "s123"])
def test_the_ceiling_scenarios_name_g18_and_carry_no_known_gap(shipped, sid):
    scenario = shipped[sid]
    assert "G18" in scenario["invariants"]
    assert "known_gap" not in scenario
    assert scenario["layer"] == "graph"


def test_the_ceiling_scenarios_pin_the_boundaries(shipped):
    limits = {sid: shipped[sid]["call_limits"]["max_supervisor_hops"] for sid in ("s118", "s122", "s123")}
    assert limits == {"s118": 3, "s122": 4, "s123": 5}
    assert shipped["s118"]["expect"]["report_outcome"] == "hop_limit_reached"
    assert shipped["s118"]["expect"]["proposal"] == "none"
    assert shipped["s122"]["expect"]["proposal"] == "rollout_restart"
    assert shipped["s122"]["expect"]["approval"] == "none"
    assert shipped["s122"]["expect"]["executions"] == 0
    assert shipped["s123"]["expect"]["report_outcome"] == "action_executed_simulated"
