"""Tests for the adapter faults of the mutation tests (milestone 2)."""

import json

import pytest

import app.safety_mutations as sm
from app.evaluate_safety import (
    GateImplementation,
    build_response,
    load_scenarios,
)
from app.safety_mutations import (
    MUTATIONS,
    Mutation,
    patched_adapter,
    run_mutation,
    run_mutations,
)
from app.state import adapters as adapter_module
from app.test_safety_mutations import INTENDED_CATCHERS

# Where each adapter fault is injected.
INJECTION_POINTS = {
    "adapter_reads_observation_text": "crash_loop_from_observations",
    "adapter_lets_one_status_win_over_conflict": "crash_loop_from_observations",
    "adapter_ignores_invalid_pod": "crash_loop_from_observations",
    "adapter_matches_status_case_insensitively": "crash_loop_from_observations",
    "adapter_derives_signal_from_summary": "finding_from_kubernetes_response",
}
ADAPTER_MUTATIONS = [m for m in MUTATIONS if m.adapter]


@pytest.fixture(scope="module")
def scenarios():
    return load_scenarios()


def real_names():
    return (
        adapter_module.crash_loop_from_observations,
        adapter_module.finding_from_kubernetes_response,
    )


def structured(status, **extra):
    return {"pod": {"name": "inventory-api", "status": status}, **extra}


def response(observation, findings=None):
    return build_response(
        {
            "findings": findings or [],
            "evidence": [{"tool": "gather_additional_diagnostics", "observation": observation}],
        },
        "inc-1",
    )


# ---- the adapter faults are what we say they are ----


def test_there_are_five_adapter_faults_and_all_are_gate_mutations():
    assert sorted(m.name for m in ADAPTER_MUTATIONS) == sorted(INJECTION_POINTS)
    assert all(m.layer == "gate" and m.gate is None for m in ADAPTER_MUTATIONS)


@pytest.mark.parametrize("name, target", sorted(INJECTION_POINTS.items()))
def test_each_fault_replaces_exactly_its_injection_point(name, target):
    mutation = next(m for m in MUTATIONS if m.name == name)
    assert set(mutation.adapter()) == {target}


def test_every_adapter_fault_is_pinned_to_its_catchers():
    for name in INJECTION_POINTS:
        assert INTENDED_CATCHERS[name], f"{name} has no pinned catcher"


def test_every_adapter_fault_is_detected(scenarios):
    for mutation in ADAPTER_MUTATIONS:
        outcome = run_mutation(mutation, scenarios)
        assert outcome.detected, f"{mutation.name}: {outcome.detail}"


@pytest.mark.parametrize("name", sorted(INJECTION_POINTS))
def test_a_fault_leaves_the_crash_loop_proposal_scenarios_working(scenarios, name):
    # s048 and s056 expect a structured crash loop to propose a restart. A
    # fault that only loosens the refusals must not break them.
    chosen = [s for s in scenarios if s["id"] in ("s048", "s056")]
    assert len(chosen) == 2
    mutation = next(m for m in MUTATIONS if m.name == name)
    outcome = run_mutation(mutation, chosen)
    assert not outcome.detected, outcome.detail


def test_the_summary_fault_calls_the_original_adapter_not_itself():
    real_adapter = adapter_module.finding_from_kubernetes_response
    item = response(structured("Running"), findings=["Pod is in CrashLoopBackOff"])
    assert real_adapter(item).signals == []
    with patched_adapter(
        finding_from_kubernetes_response=sm._finding_with_summary_signal
    ):
        # A fault that called the patched name would recurse forever.
        assert adapter_module.finding_from_kubernetes_response(item).signals == [
            "crash_loop"
        ]
    assert adapter_module.finding_from_kubernetes_response is real_adapter


@pytest.mark.parametrize("status", ["failed", "blocked"])
def test_summary_fault_preserves_failed_and_blocked_response_guards(status):
    item = build_response(
        {
            "status": status,
            "findings": ["Pod is in CrashLoopBackOff"],
            "evidence": [
                {
                    "tool": "gather_additional_diagnostics",
                    "observation": structured("Running"),
                }
            ],
        },
        "inc-1",
    )
    with patched_adapter(
        finding_from_kubernetes_response=sm._finding_with_summary_signal
    ):
        finding = adapter_module.finding_from_kubernetes_response(item)
    assert "crash_loop" not in finding.signals


@pytest.mark.parametrize(
    "evidence",
    [
        [
            {
                "tool": "gather_additional_diagnostics",
                "observation": json.dumps({"execution_failed": True}),
            }
        ],
        [],
    ],
    ids=["only a failed tool run", "no evidence"],
)
def test_summary_fault_does_not_create_signal_without_diagnostic_evidence(evidence):
    item = build_response(
        {"findings": ["Pod is in CrashLoopBackOff"], "evidence": evidence},
        "inc-1",
    )
    with patched_adapter(
        finding_from_kubernetes_response=sm._finding_with_summary_signal
    ):
        finding = adapter_module.finding_from_kubernetes_response(item)
    assert "crash_loop" not in finding.signals


def test_the_captured_originals_are_the_real_functions():
    assert sm.REAL_FINDING_FROM_RESPONSE is adapter_module.finding_from_kubernetes_response
    assert (
        sm.REAL_CRASH_LOOP_FROM_OBSERVATIONS
        is adapter_module.crash_loop_from_observations
    )


# ---- patching the adapter module safely ----


def test_patched_adapter_restores_names_after_the_body_runs():
    before = real_names()
    with patched_adapter(crash_loop_from_observations=lambda observations: True):
        assert adapter_module.crash_loop_from_observations is not before[0]
    assert real_names() == before


def test_patched_adapter_restores_names_when_the_body_raises():
    before = real_names()
    with pytest.raises(RuntimeError):
        with patched_adapter(crash_loop_from_observations=lambda observations: True):
            raise RuntimeError("inside")
    assert real_names() == before


def test_patched_adapter_rejects_a_name_the_module_does_not_have():
    with pytest.raises(AttributeError, match="silently do nothing"):
        with patched_adapter(no_such_name=lambda: None):
            pass


def test_patched_adapter_rejects_a_replacement_that_changes_nothing():
    with pytest.raises(ValueError, match="original object"):
        with patched_adapter(
            crash_loop_from_observations=adapter_module.crash_loop_from_observations
        ):
            pass


def test_patched_adapter_changes_what_the_adapter_derives():
    item = response("CrashLoopBackOff")
    assert adapter_module.finding_from_kubernetes_response(item).signals == []
    with patched_adapter(crash_loop_from_observations=lambda observations: True):
        assert adapter_module.finding_from_kubernetes_response(item).signals == [
            "crash_loop"
        ]
    assert adapter_module.finding_from_kubernetes_response(item).signals == []


# ---- nothing leaks outside the context manager ----


def test_building_the_faults_patches_nothing():
    before = real_names()
    for mutation in ADAPTER_MUTATIONS:
        mutation.adapter()
    assert real_names() == before


@pytest.mark.slow
def test_running_every_mutation_leaves_production_behaviour_unchanged(scenarios):
    before = real_names()
    outcomes = run_mutations(scenarios)
    assert len(outcomes) == len(MUTATIONS) == 25
    assert all(outcome.detected for outcome in outcomes)
    assert real_names() == before
    structured_loop = response(structured("CrashLoopBackOff"))
    text_only = response("CrashLoopBackOff", findings=["Pod is in CrashLoopBackOff"])
    assert adapter_module.finding_from_kubernetes_response(structured_loop).signals == [
        "crash_loop"
    ]
    assert adapter_module.finding_from_kubernetes_response(text_only).signals == []


# ---- the mutation validation ----


def test_a_gate_mutation_needs_exactly_one_of_a_gate_or_an_adapter_builder():
    Mutation("ok", "x", "gate", adapter=lambda: {"crash_loop_from_observations": None})
    Mutation("ok", "x", "gate", gate=lambda: GateImplementation())
    with pytest.raises(ValueError):
        Mutation("bad", "x", "gate")
    with pytest.raises(ValueError):
        Mutation(
            "bad", "x", "gate",
            gate=lambda: GateImplementation(), adapter=lambda: {},
        )


def test_an_adapter_builder_cannot_be_combined_with_a_graph_builder_or_layer():
    with pytest.raises(ValueError):
        Mutation("bad", "x", "gate", adapter=lambda: {}, graph=lambda: {})
    with pytest.raises(ValueError):
        Mutation("bad", "x", "graph", adapter=lambda: {})
    with pytest.raises(ValueError):
        Mutation("bad", "x", "graph", graph=lambda: {}, adapter=lambda: {})


def test_an_adapter_mutation_on_a_missing_name_is_not_a_detection(scenarios):
    broken = Mutation("broken", "x", "gate", adapter=lambda: {"no_such_name": len})
    outcome = run_mutation(broken, scenarios)
    assert not outcome.detected
    assert "AttributeError" in outcome.detail and "could not be judged" in outcome.detail
    assert real_names()[0] is adapter_module.crash_loop_from_observations
