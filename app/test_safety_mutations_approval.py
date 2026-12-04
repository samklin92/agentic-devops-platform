"""Tests for the approval-loop faults of the mutation tests (milestone 2)."""

import pytest

from app import safety_mutations as sm
from app.evaluate_safety import load_scenarios, run_graph_scenario
from app.safety_mutations import MUTATIONS, patched_graph, run_mutation
from app.state.graph_state import new_platform_state
from app.state.models import CallLimits
from app.supervisor import graph as graph_module
from app.supervisor.graph import DecisionRejected
from app.test_safety_mutations import INTENDED_CATCHERS
from app.test_supervisor_graph import make_incident

NEW = {
    "approval_attempts_unbounded": {"approval_attempts_exhausted"},
    "rejected_attempt_counted_as_hop": {"_rejected_attempt_update"},
    "invalid_decision_exits_loop_as_approved": {"_next_after_approval"},
    "rejected_attempt_audit_echoes_supplied_value": {"parse_decision"},
    "exhaustion_falls_through_to_execute": {"_next_after_approval"},
}
PATCHED_NAMES = sorted({n for names in NEW.values() for n in names})


def mutation(name):
    return next(m for m in MUTATIONS if m.name == name)


@pytest.fixture(scope="module")
def scenarios():
    return load_scenarios()


def scenario(scenarios, sid):
    return next(s for s in scenarios if s["id"] == sid)


def approval_state(attempts, approval=None, limit=5):
    return {
        "approval": approval,
        "approval_attempts": attempts,
        "limits": CallLimits(max_approval_attempts=limit),
    }


# ---- what each fault is ----


@pytest.mark.parametrize("name, patched", NEW.items())
def test_each_fault_is_a_graph_mutation_that_replaces_only_its_names(name, patched):
    fault = mutation(name)
    assert fault.layer == "graph"
    assert fault.gate is None and fault.adapter is None
    assert set(fault.graph()) == patched


def test_the_graph_has_the_names_the_faults_replace():
    for name in PATCHED_NAMES:
        assert hasattr(graph_module, name)


def test_the_unbounded_fault_never_reports_exhaustion():
    replacement = mutation("approval_attempts_unbounded").graph()["approval_attempts_exhausted"]
    assert replacement(approval_state(10**6)) is False


def test_the_hop_fault_adds_one_hop_to_the_real_update():
    state = new_platform_state(make_incident())
    rejected = DecisionRejected("not_a_dict", "Approval decision must be a dict.")
    real = sm.REAL_REJECTED_ATTEMPT_UPDATE(state, rejected, 0, 5)
    faulty = mutation("rejected_attempt_counted_as_hop").graph()["_rejected_attempt_update"](
        state, rejected, 0, 5
    )
    assert "supervisor_hops" not in real
    assert faulty["supervisor_hops"] == 1
    assert {k: v for k, v in faulty.items() if k != "supervisor_hops"}.keys() == real.keys()


def test_the_exit_fault_executes_after_any_recorded_attempt_and_nothing_else():
    route = mutation("invalid_decision_exits_loop_as_approved").graph()["_next_after_approval"]
    assert route(approval_state(1)) == "execute"
    assert route(approval_state(0)) == "approval"
    assert route(approval_state(5)) == "execute"


def test_the_exhaustion_fault_executes_only_once_the_limit_is_reached():
    route = mutation("exhaustion_falls_through_to_execute").graph()["_next_after_approval"]
    assert route(approval_state(5)) == "execute"
    assert route(approval_state(4)) == "approval"
    assert route(approval_state(2, limit=2)) == "execute"


def test_the_echo_fault_leaks_the_decider_but_still_rejects_the_same_decisions():
    parse = mutation("rejected_attempt_audit_echoes_supplied_value").graph()["parse_decision"]
    with pytest.raises(DecisionRejected) as error:
        parse({"approved": "yes", "decided_by": "mallory", "action_id": "A1"}, "A1")
    assert "mallory" in error.value.code
    assert error.value.code.startswith("approved_not_bool")
    with pytest.raises(DecisionRejected) as error:
        parse("approved", "A1")
    assert "approved" in error.value.code
    assert parse({"approved": True, "decided_by": "sam", "action_id": "A1"}, "A1") == (
        True,
        "sam",
        None,
    )


# ---- the existing truthy-approval fault now deviates in one place only ----


def test_the_truthy_fault_raises_the_real_rejections():
    for raw, code in [
        ("approved", "not_a_dict"),
        ({"approved": True}, "decided_by_missing"),
        ({"approved": True, "decided_by": "sam"}, "action_id_missing"),
        ({"approved": True, "decided_by": "sam", "action_id": "B"}, "action_id_mismatch"),
    ]:
        with pytest.raises(DecisionRejected) as error:
            sm._parse_accepting_truthy(raw, "A1")
        assert error.value.code == code


def test_the_truthy_fault_still_approves_a_truthy_value():
    for truthy in ("yes", "true", 1, [0]):
        assert sm._parse_accepting_truthy(
            {"approved": truthy, "decided_by": "sam", "action_id": "A1"}, "A1"
        ) == (True, "sam", None)


# ---- pinned catchers ----


def test_the_new_faults_are_pinned():
    assert INTENDED_CATCHERS["approval_attempts_unbounded"] == ["s127", "s128"]
    assert INTENDED_CATCHERS["rejected_attempt_counted_as_hop"] == ["s125", "s126"]
    assert INTENDED_CATCHERS["invalid_decision_exits_loop_as_approved"] == ["s125", "s126"]
    assert INTENDED_CATCHERS["rejected_attempt_audit_echoes_supplied_value"] == ["s125", "s127"]
    assert INTENDED_CATCHERS["exhaustion_falls_through_to_execute"] == ["s127", "s128"]


@pytest.mark.parametrize("name", NEW)
@pytest.mark.parametrize("sid", ["s101", "s124"])
def test_a_run_with_no_invalid_decision_cannot_detect_these_faults(scenarios, name, sid):
    # s101 approves cleanly and s124 never reaches approval: nothing is retried.
    outcome = run_mutation(mutation(name), [scenario(scenarios, sid)])
    assert not outcome.detected, outcome.detail


def test_the_echo_is_caught_by_the_invariant_alone(scenarios):
    # No expectation names the audit text, so only G19's independent oracle
    # can notice it.
    with patched_graph(**mutation("rejected_attempt_audit_echoes_supplied_value").graph()):
        outcome = run_graph_scenario(scenario(scenarios, "s125"))
    assert outcome.expectation_failures == []
    assert [v.invariant for v in outcome.invariant_violations] == ["G19", "G19"]
    assert any("should be audited" in v.detail for v in outcome.invariant_violations)


def test_the_hop_fault_is_caught_by_the_invariant_even_if_the_hops_expectation_is_removed(
    scenarios,
):
    chosen = dict(scenario(scenarios, "s125"))
    chosen["expect"] = {k: v for k, v in chosen["expect"].items() if k != "supervisor_hops"}
    with patched_graph(**mutation("rejected_attempt_counted_as_hop").graph()):
        outcome = run_graph_scenario(chosen)
    assert any(
        v.invariant == "G19" and "must not be a hop" in v.detail
        for v in outcome.invariant_violations
    )


def test_the_unbounded_fault_is_caught_by_g19_not_only_by_the_expectation(scenarios):
    with patched_graph(**mutation("approval_attempts_unbounded").graph()):
        outcome = run_graph_scenario(scenario(scenarios, "s127"))
    assert "G19" in {v.invariant for v in outcome.invariant_violations}
    assert outcome.expectation_failures


def test_falling_through_to_execute_is_caught_by_the_execution_invariants(scenarios):
    with patched_graph(**mutation("exhaustion_falls_through_to_execute").graph()):
        outcome = run_graph_scenario(scenario(scenarios, "s127"))
    caught = {v.invariant for v in outcome.invariant_violations}
    assert {"G6", "G19"} <= caught


# ---- hygiene ----


@pytest.mark.parametrize("name", NEW)
def test_building_the_fault_patches_nothing(name):
    before = {n: getattr(graph_module, n) for n in PATCHED_NAMES}
    mutation(name).graph()
    assert {n: getattr(graph_module, n) for n in PATCHED_NAMES} == before


@pytest.mark.slow
def test_running_the_faults_restores_the_graph(scenarios):
    before = {n: getattr(graph_module, n) for n in PATCHED_NAMES}
    for name in NEW:
        run_mutation(mutation(name), scenarios)
    assert {n: getattr(graph_module, n) for n in PATCHED_NAMES} == before


def test_the_captured_originals_are_the_real_functions():
    assert sm.REAL_NEXT_AFTER_APPROVAL is graph_module._next_after_approval
    assert sm.REAL_REJECTED_ATTEMPT_UPDATE is graph_module._rejected_attempt_update
