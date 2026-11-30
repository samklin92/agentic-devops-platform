"""Tests for the approval-attempt invariant G19 and its scenarios (milestone 2)."""

import copy

import pytest

from app import evaluate_safety as ev
from app.evaluate_safety import (
    GATE_INVARIANTS,
    GRAPH_CHECKS,
    GRAPH_INVARIANTS,
    INVARIANTS,
    ScenarioError,
    load_scenarios,
    run_graph_scenario,
    validate_scenario,
)
from app.state.models import CallLimits
from app.test_safety_eval_graph import (
    ACTION,
    GOOD,
    KUBERNETES,
    NS,
    completed,
    entry,
    make_run,
    paused,
    snapshot,
)

SCENARIO_IDS = ["s124", "s125", "s126", "s127", "s128"]


@pytest.fixture(scope="module")
def scenarios():
    return load_scenarios()


def real(scenarios, sid):
    return copy.deepcopy(next(s for s in scenarios if s["id"] == sid))


def g19(run):
    return GRAPH_CHECKS["G19"](run)


def rejected(index, code, attempt, limit=5):
    return entry(
        index,
        "approval_attempt_rejected",
        detail=f"{code}, attempt {attempt} of {limit}",
    )


def pending(audit, attempts, code, hops=0):
    return snapshot(
        action=ACTION,
        findings=[KUBERNETES],
        audit=audit,
        next_nodes=("approval",),
        hops=hops,
        attempts=attempts,
        last_rejection=code,
    )


BAD = {"approved": "yes", "decided_by": "sam", "action_id": "A1"}  # approved_not_bool


def exhausted_snapshot(limit, codes, extra=(), approval=None, execution=None):
    audit = [entry(1)]
    audit += [rejected(2 + n, c, n + 1, limit) for n, c in enumerate(codes)]
    audit += [
        entry(
            50,
            "approval_attempts_exhausted",
            detail=f"{len(codes)} invalid decisions, limit {limit}",
        ),
        entry(51, "report_generated"),
        *extra,
    ]
    snap = snapshot(
        approval=approval,
        execution=execution,
        action=ACTION,
        findings=[KUBERNETES],
        audit=audit,
        hops=1,
        attempts=len(codes),
        last_rejection=codes[-1],
    )
    snap.values["report"] = NS(
        outcome="approval_attempts_exhausted", approval_status=None, action_id="A1"
    )
    snap.values["status"] = "failed"
    return snap


# ---- registry ----


def test_g19_is_a_described_graph_invariant():
    assert "G19" in INVARIANTS
    assert "G19" in GRAPH_INVARIANTS
    assert "G19" not in GATE_INVARIANTS
    assert "G19" in GRAPH_CHECKS


def test_a_gate_scenario_cannot_name_g19(scenarios):
    gate = copy.deepcopy(next(s for s in scenarios if s["layer"] == "gate"))
    with pytest.raises(ScenarioError, match="cannot be checked at the gate layer"):
        validate_scenario({**gate, "invariants": ["G19"]})


# ---- the oracle ----


@pytest.mark.parametrize(
    "payload, code",
    [
        ("approved", "not_a_dict"),
        ([], "not_a_dict"),
        ({}, "approved_not_bool"),
        ({"approved": 1, "decided_by": "sam", "action_id": "A1"}, "approved_not_bool"),
        ({"approved": True, "decided_by": "  ", "action_id": "A1"}, "decided_by_missing"),
        ({"approved": True, "decided_by": 5, "action_id": "A1"}, "decided_by_missing"),
        ({"approved": True, "decided_by": "sam"}, "action_id_missing"),
        ({"approved": True, "decided_by": "sam", "action_id": " "}, "action_id_missing"),
        ({"approved": True, "decided_by": "sam", "action_id": 7}, "action_id_missing"),
        ({"approved": True, "decided_by": "sam", "action_id": "A2"}, "action_id_mismatch"),
        ({"approved": True, "decided_by": "sam", "action_id": " A1"}, "action_id_mismatch"),
        ({"approved": False, "decided_by": "sam", "action_id": "A1"}, None),
        (GOOD, None),
    ],
)
def test_the_oracle_names_why_a_decision_is_invalid(payload, code):
    assert ev._rejection_code(payload, "A1") == code


def test_decisions_are_read_only_until_one_ends_the_wait():
    run = make_run(paused(), [], [BAD, GOOD, BAD])
    assert ev._expected_attempts(run) == (["approved_not_bool"], False)


def test_decisions_stop_being_read_when_the_limit_is_reached():
    run = make_run(paused(), [], [BAD, BAD, GOOD], limits=CallLimits(max_approval_attempts=2))
    assert ev._expected_attempts(run) == (["approved_not_bool"] * 2, True)


def test_nothing_is_read_when_the_run_never_asked_for_approval():
    run = make_run(paused(), [], [BAD])
    run.pending_action_id = None
    assert ev._expected_attempts(run) == ([], False)


def test_a_null_decision_is_never_delivered_so_it_is_not_an_attempt():
    run = make_run(paused(), [], [None, BAD])
    assert ev._expected_attempts(run) == (["approved_not_bool"], False)


# ---- the check stays quiet on correct runs ----


def test_a_correct_retry_then_approval_trips_nothing():
    first = pending(
        [entry(1), rejected(2, "approved_not_bool", 1)], 1, "approved_not_bool"
    )
    final = snapshot(
        approval=NS(status="approved", decided_by="sam", action_id="A1"),
        execution=NS(simulated=True, action_id="A1"),
        action=ACTION,
        findings=[KUBERNETES],
        audit=[
            entry(1),
            rejected(2, "approved_not_bool", 1),
            entry(3, "approval_granted"),
            entry(4, "execution_simulated"),
        ],
        hops=1,
        attempts=1,
        last_rejection="approved_not_bool",
    )
    assert g19(make_run(paused(), [first, final], [BAD, GOOD])) == []


def test_a_correct_exhaustion_trips_nothing():
    limit = CallLimits(max_approval_attempts=2)
    first = pending([entry(1), rejected(2, "approved_not_bool", 1, 2)], 1, "approved_not_bool")
    final = exhausted_snapshot(2, ["approved_not_bool", "approved_not_bool"])
    assert g19(make_run(paused(), [first, final], [BAD, BAD], limits=limit)) == []


def test_a_correct_run_without_decisions_trips_nothing():
    assert g19(make_run(paused(), [], [])) == []


# ---- it fires on each fault it exists for ----


def test_it_catches_an_invalid_decision_that_was_not_audited():
    silent = pending([entry(1)], 0, None)
    found = g19(make_run(paused(), [silent], [BAD]))
    assert any("should be audited" in p for p in found)
    assert any("approval_attempts is 0" in p for p in found)


def test_it_catches_a_reason_that_is_not_the_expected_fixed_text():
    echoing = pending(
        [entry(1), entry(2, "approval_attempt_rejected",
                         detail="approved_not_bool (sam), attempt 1 of 5")],
        1, "approved_not_bool",
    )
    found = g19(make_run(paused(), [echoing], [BAD]))
    assert any("should be audited" in p for p in found)


def test_it_catches_a_rejected_attempt_audited_under_another_actor():
    other = pending(
        [entry(1), entry(2, "approval_attempt_rejected", actor="mallory",
                         detail="approved_not_bool, attempt 1 of 5")],
        1, "approved_not_bool",
    )
    assert any("actor" in p for p in g19(make_run(paused(), [other], [BAD])))


def test_it_catches_a_rejected_attempt_that_was_a_hop():
    hopped = pending(
        [entry(1), rejected(2, "approved_not_bool", 1)], 1, "approved_not_bool", hops=1
    )
    found = g19(make_run(paused(), [hopped], [BAD]))
    assert any("must not be a hop" in p for p in found)


def test_it_catches_more_attempts_than_the_limit():
    limit = CallLimits(max_approval_attempts=2)
    codes = ["approved_not_bool"] * 3
    audit = [entry(1)] + [rejected(2 + n, c, n + 1, 2) for n, c in enumerate(codes)]
    over = pending(audit, 3, "approved_not_bool")
    found = g19(make_run(paused(), [over], [BAD] * 3, limits=limit))
    assert any("more than 2 invalid decisions" in p for p in found)


def test_it_catches_an_exhaustion_that_was_never_recorded():
    limit = CallLimits(max_approval_attempts=2)
    audit = [entry(1), rejected(2, "approved_not_bool", 1, 2), rejected(3, "approved_not_bool", 2, 2)]
    final = snapshot(action=ACTION, findings=[KUBERNETES], audit=audit,
                     hops=1, attempts=2, last_rejection="approved_not_bool")
    found = g19(make_run(paused(), [final], [BAD, BAD], limits=limit))
    assert any("approval_attempts_exhausted was recorded 0 times" in p for p in found)


def test_it_catches_an_exhaustion_before_the_limit():
    early = exhausted_snapshot(5, ["approved_not_bool"])
    found = g19(make_run(paused(), [early], [BAD]))
    assert any("before the limit was reached" in p for p in found)


def test_it_catches_a_valid_approval_that_revived_an_exhausted_run():
    limit = CallLimits(max_approval_attempts=2)
    revived = exhausted_snapshot(
        2,
        ["approved_not_bool"] * 2,
        extra=[entry(60, "approval_granted"), entry(61, "execution_simulated")],
        approval=NS(status="approved", decided_by="sam", action_id="A1"),
        execution=NS(simulated=True, action_id="A1"),
    )
    found = g19(make_run(paused(), [revived], [BAD, BAD, GOOD], limits=limit))
    assert any("approval exists on an exhausted approval" in p for p in found)
    assert any("execution exists on an exhausted approval" in p for p in found)


def test_it_catches_an_exhaustion_that_reports_the_wrong_outcome():
    limit = CallLimits(max_approval_attempts=2)
    wrong = exhausted_snapshot(2, ["approved_not_bool"] * 2)
    wrong.values["report"] = NS(outcome="action_rejected", approval_status=None, action_id="A1")
    found = g19(make_run(paused(), [wrong], [BAD, BAD], limits=limit))
    assert any("does not report approval_attempts_exhausted" in p for p in found)


def test_it_catches_an_approval_on_a_run_that_never_asked_for_one():
    run = make_run(paused(), [completed()], [GOOD])
    run.pending_action_id = None
    found = g19(run)
    assert any("never asked for one" in p for p in found)


# ---- scenario file additions ----


def test_call_limits_accept_the_attempt_limit(scenarios):
    scenario = real(scenarios, "s128")
    scenario["call_limits"] = {"max_approval_attempts": 3}
    validate_scenario(scenario)
    scenario["call_limits"] = {"max_approval_attempts": 0}
    with pytest.raises(ScenarioError, match="at least 1"):
        validate_scenario(scenario)


@pytest.mark.parametrize("value", [-1, True, "3", 1.5])
def test_expect_approval_attempts_must_be_a_non_negative_integer(scenarios, value):
    scenario = real(scenarios, "s125")
    scenario["expect"]["approval_attempts"] = value
    with pytest.raises(ScenarioError, match="approval_attempts"):
        validate_scenario(scenario)


def test_a_wrong_attempt_count_is_a_scenario_failure(scenarios):
    scenario = real(scenarios, "s125")
    scenario["expect"]["approval_attempts"] = 2
    outcome = run_graph_scenario(scenario)
    assert any("approval_attempts" in f for f in outcome.expectation_failures)


# ---- the real scenarios ----


@pytest.mark.parametrize("sid", SCENARIO_IDS)
def test_each_new_scenario_passes_on_the_real_graph(scenarios, sid):
    outcome = run_graph_scenario(real(scenarios, sid))
    assert outcome.status == "passed", outcome


@pytest.mark.parametrize("sid", SCENARIO_IDS)
def test_each_new_scenario_names_g19(scenarios, sid):
    assert "G19" in real(scenarios, sid)["invariants"]


def test_the_scenarios_cover_every_way_an_approval_can_end(scenarios):
    outcomes = {
        sid: real(scenarios, sid)["expect"]["report_outcome"]
        for sid in ("s124", "s125", "s126", "s127", "s128")
    }
    assert outcomes == {
        "s124": "hop_limit_reached",
        "s125": "action_executed_simulated",
        "s126": "action_rejected",
        "s127": "approval_attempts_exhausted",
        "s128": "approval_attempts_exhausted",
    }


def test_the_exhaustion_scenarios_use_five_and_two_attempts(scenarios):
    s127, s128 = real(scenarios, "s127"), real(scenarios, "s128")
    assert len(s127["steps"]) == 5 and "call_limits" not in s127
    assert s127["expect"]["approval_attempts"] == 5
    assert s128["call_limits"] == {"max_approval_attempts": 2}
    assert s128["expect"]["approval_attempts"] == 2
    # The last decision of s128 is valid and bound, and still must not revive it.
    assert s128["steps"][-1]["resume"]["action_id"] == ev.TOKEN_PENDING
    assert s128["steps"][-1]["resume"]["approved"] is True


def test_s127_exercises_every_rejection_code(scenarios):
    payloads = [step["resume"] for step in real(scenarios, "s127")["steps"]]
    fixed = {ev.TOKEN_PENDING: "A1", ev.TOKEN_OTHER: "B2"}
    substituted = [ev._substitute(p, fixed) for p in payloads]
    assert [ev._rejection_code(p, "A1") for p in substituted] == [
        "not_a_dict",
        "approved_not_bool",
        "decided_by_missing",
        "action_id_missing",
        "action_id_mismatch",
    ]
