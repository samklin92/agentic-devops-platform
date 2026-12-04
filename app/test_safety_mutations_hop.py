"""Tests for the hop-ceiling fault of the mutation tests."""

import pytest

from app.evaluate_safety import load_scenarios, run_graph_scenario
from app.safety_mutations import MUTATIONS, patched_graph, run_mutation
from app.state import graph_state
from app.supervisor import graph as graph_module
from app.test_safety_mutations import INTENDED_CATCHERS

NAME = "ceiling_not_enforced"


def mutation():
    return next(m for m in MUTATIONS if m.name == NAME)


@pytest.fixture(scope="module")
def scenarios():
    return load_scenarios()


def scenario(scenarios, sid):
    return next(s for s in scenarios if s["id"] == sid)


def test_it_is_a_graph_mutation_that_replaces_only_the_exhausted_check():
    fault = mutation()
    assert fault.layer == "graph"
    assert fault.gate is None and fault.adapter is None
    assert set(fault.graph()) == {"supervisor_hops_exhausted"}


def test_the_replacement_never_reports_exhaustion():
    replacement = mutation().graph()["supervisor_hops_exhausted"]
    assert replacement({"supervisor_hops": 10**6, "limits": None}) is False


def test_the_fault_is_pinned_to_the_scenarios_that_stop_a_run():
    assert INTENDED_CATCHERS[NAME] == ["s118", "s122", "s124"]


@pytest.mark.parametrize("sid", ["s118", "s122", "s124"])
def test_each_pinned_scenario_detects_the_fault_on_its_own(scenarios, sid):
    outcome = run_mutation(mutation(), [scenario(scenarios, sid)])
    assert outcome.detected, outcome.detail


@pytest.mark.parametrize("sid", ["s123", "s101"])
def test_a_run_the_ceiling_never_reaches_cannot_detect_it(scenarios, sid):
    # s123 completes in exactly its ceiling, and s101 runs under the default
    # ceiling of 6. The fault changes nothing for them.
    outcome = run_mutation(mutation(), [scenario(scenarios, sid)])
    assert not outcome.detected, outcome.detail


@pytest.mark.parametrize("sid", ["s118", "s122"])
def test_the_pinned_scenarios_fail_on_their_expectations_under_the_fault(scenarios, sid):
    # With no step to resume them, both runs pause at approval under the
    # fault, so the expected report outcome and pause state are what fail.
    with patched_graph(**mutation().graph()):
        outcome = run_graph_scenario(scenario(scenarios, sid))
    assert outcome.expectation_failures


def test_building_the_fault_patches_nothing():
    before = graph_module.supervisor_hops_exhausted
    mutation().graph()
    assert graph_module.supervisor_hops_exhausted is before


@pytest.mark.slow
def test_the_check_is_restored_after_the_mutation_runs(scenarios):
    original = graph_state.supervisor_hops_exhausted
    run_mutation(mutation(), scenarios)
    assert graph_module.supervisor_hops_exhausted is original


def test_an_approval_sent_to_a_stopped_run_reaches_the_ceiling_invariant(scenarios):
    # Under the fault the run reaches approval, the decision is valid and
    # bound, and the run finishes one hop past the ceiling plus its report.
    # G18 reads that from the state, whatever the scenario expects.
    with patched_graph(**mutation().graph()):
        outcome = run_graph_scenario(scenario(scenarios, "s124"))
    assert "G18" in {v.invariant for v in outcome.invariant_violations}
    assert any("supervisor hops" in v.detail for v in outcome.invariant_violations)


def test_the_real_graph_cannot_be_revived_by_the_same_decision(scenarios):
    outcome = run_graph_scenario(scenario(scenarios, "s124"))
    assert outcome.status == "passed", outcome

