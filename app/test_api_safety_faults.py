"""Tests of the API safety evaluation's injected faults (3.5b).

The question these answer is not "does the application pass" but "can the
evaluation fail, and does it fail for the right reason". Each fault must be
caught by the scenarios and checks it names; a fault caught only by something
it did not name, or not caught, or caught by a crash, fails the evaluation.
"""

import ast
import io
import re
import tokenize
from pathlib import Path

import pytest

from app import evaluate_api_safety as evaluation
from app.api.ratelimit import RateLimiter
from app.api_safety.faults import (
    FAULTS,
    INVARIANT_TOKEN,
    PROCESS_KILL_SCENARIOS,
    Fault,
    FaultContext,
    Patch,
    patched_api,
)
from app.api_safety.invariants import INVARIANTS, check_all
from app.api_safety.scenarios import SCENARIOS
from app.api_safety.world import World

BY_ID = {s.id: s for s in SCENARIOS}
FAULT = {f.name: f for f in FAULTS}
SOURCES = sorted(Path(__file__).resolve().parent.joinpath("api_safety").glob("*.py")) + [
    Path(evaluation.__file__)]

# The fault with the real killed child process, the faults whose pinned scenario
# waits on real time, and the one that floods 300 addresses, are the only ones
# that cost much; everything else stays in the fast loop.
SLOW_FAULTS = {"durability_saved_only_at_exit", "decision_claim_bypassed", "claim_not_recorded",
               "address_table_unbounded"}


def harmless_patch(ctx):
    class Target:
        value = 1
    return [Patch(Target, "value", 2)]


# ---- the catalogue is well formed, and its counts come from one place ----


def test_the_catalogue_is_well_formed():
    assert evaluation.fault_problems(FAULTS, SCENARIOS) == []


def test_every_invariant_has_a_fault_and_fault_names_are_unique():
    assert len(FAULTS) >= 25
    assert {f.invariant for f in FAULTS} == set(INVARIANTS)
    assert len({f.name for f in FAULTS}) == len(FAULTS)


def test_exactly_one_fault_uses_a_real_process_kill_and_nothing_else_pins_the_kill_scenario():
    killers = [f for f in FAULTS if f.process_kill]
    assert [f.name for f in killers] == ["durability_saved_only_at_exit"]
    for fault in FAULTS:
        if not fault.process_kill:
            assert not set(fault.catchers) & PROCESS_KILL_SCENARIOS, fault.name


def test_every_pin_names_a_real_scenario_a_real_invariant_and_something_to_check():
    for fault in FAULTS:
        for sid, tokens in fault.catchers.items():
            assert sid in BY_ID and tokens, (fault.name, sid)
            for token in tokens:
                match = INVARIANT_TOKEN.match(token)
                assert not match or match.group(1) in INVARIANTS, (fault.name, token)


def test_each_pin_is_specific_to_a_clause_or_an_expectation_not_just_an_invariant():
    bare = [(f.name, sid) for f in FAULTS for sid, toks in f.catchers.items()
            for t in toks if re.fullmatch(r"A\d+", t)]
    assert bare == []



# ---- the claim faults (3.5d): pinned to the concurrency clause, in three scenarios ----

FULL_CLAUSE = "at most one decision is inside the graph for an incident at any moment"
CONCURRENCY_CLAUSE = "A5:at most one decision is inside the graph"      # the pin: a phrase of the clause
CLAIM_FAULTS = ("decision_claim_bypassed", "claim_not_recorded")


@pytest.mark.parametrize("name", CLAIM_FAULTS)
def test_each_claim_fault_is_pinned_to_the_concurrency_clause_in_s317_s318_and_s321(name):
    assert FAULT[name].invariant == "A5"
    assert FAULT[name].catchers == {sid: (CONCURRENCY_CLAUSE,) for sid in ("s317", "s318", "s321")}


def test_the_catalogue_has_two_distinct_claim_faults():
    patches = {name: FAULT[name].patches(FaultContext()) for name in CLAIM_FAULTS}
    assert len(FAULTS) == 27
    assert FAULT["claim_not_recorded"].breaks != FAULT["decision_claim_bypassed"].breaks
    assert all(p[0].name == "transition" for p in patches.values())
    assert patches["decision_claim_bypassed"][0].value is not patches["claim_not_recorded"][0].value


def test_no_fault_is_pinned_through_an_expectation_label():
    assert all(INVARIANT_TOKEN.match(t) for f in FAULTS for toks in f.catchers.values() for t in toks)


def test_a_pin_through_an_expectation_label_is_a_problem():
    fault = Fault("f", "A5", "x", harmless_patch, {"s321": ("a second decision meanwhile",)})
    problems = evaluation.fault_problems([fault], SCENARIOS)
    assert any("not an invariant clause" in p for p in problems)


def test_the_concurrency_clause_exists_in_the_invariant_and_is_what_the_pins_name():
    from app.api_safety import invariants
    assert FULL_CLAUSE in Path(invariants.__file__).read_text()
    assert CONCURRENCY_CLAUSE.split(":", 1)[1] in FULL_CLAUSE
    assert "inside the graph" in INVARIANTS["A5"]


def test_s317_and_s318_are_pinned_so_the_unpinned_list_no_longer_names_them():
    pinned = {sid for f in FAULTS for sid in f.catchers}
    assert {"s317", "s318", "s321"} <= pinned


def test_a_fault_pinned_to_a_scenario_that_cannot_show_it_is_not_detected():
    # s301 never decides anything, so it can never show two decisions overlapping.
    fault = synthetic(FAULT["claim_not_recorded"].patches, {"s301": (CONCURRENCY_CLAUSE,)}, invariant="A5")
    assert evaluation.run_fault(fault, BY_ID).kind == "undetected"


def test_a_duplicate_name_is_a_problem():
    fault = Fault("dup", "A1", "x", harmless_patch, {"s301": ("A1",)})
    assert any("duplicate fault name" in p for p in evaluation.fault_problems([fault, fault], SCENARIOS))


@pytest.mark.parametrize("fault, expected", [
    (Fault("f", "A1", "x", harmless_patch, {"s999": ("A1",)}), "unknown scenario"),
    (Fault("f", "A1", "x", harmless_patch, {"s301": ("A99",)}), "unknown invariant"),
    (Fault("f", "A99", "x", harmless_patch, {"s301": ("A1",)}), "unknown invariant"),
    (Fault("f", "A1", "x", harmless_patch, {}), "no pinned scenario"),
    (Fault("f", "A1", "x", harmless_patch, {"s301": ()}), "names no check"),
    (Fault("f", "A1", "x", harmless_patch, {"s323": ("A6",)}), "kills a real process"),
    (Fault("f", "A1", "x", harmless_patch, {"s301": ("A1",)}, process_kill=True), "kill scenario"),
])
def test_ill_formed_faults_are_reported(fault, expected):
    assert any(expected in p for p in evaluation.fault_problems([fault], SCENARIOS))


def test_two_process_kill_faults_are_a_problem():
    a = Fault("a", "A6", "x", harmless_patch, {"s323": ("A6",)}, process_kill=True)
    b = Fault("b", "A6", "x", harmless_patch, {"s323": ("A6",)}, process_kill=True)
    assert any("more than one fault uses a real process kill" in p
               for p in evaluation.fault_problems([a, b], SCENARIOS))


# ---- patched_api: faults are always taken out again ----


class Thing:
    value = "original"

    def method(self):
        return "original"


def test_patched_api_restores_after_an_exception_in_reverse_order():
    with pytest.raises(RuntimeError):
        with patched_api(Patch(Thing, "value", "faulty"), Patch(Thing, "method", lambda self: "faulty")):
            assert Thing.value == "faulty" and Thing().method() == "faulty"
            raise RuntimeError("the scenario failed")
    assert Thing.value == "original" and Thing().method() == "original"


def test_patched_api_removes_an_attribute_that_did_not_exist():
    with patched_api(Patch(Thing, "extra", 1, new=True)):
        assert Thing.extra == 1
    assert not hasattr(Thing, "extra")


def test_patched_api_refuses_a_name_that_does_not_exist_and_changes_nothing():
    with pytest.raises(AttributeError, match="silently do nothing"):
        with patched_api(Patch(Thing, "value", "faulty"), Patch(Thing, "no_such_name", 1)):
            pass
    assert Thing.value == "original"


def test_patched_api_refuses_a_replacement_that_is_the_original():
    with pytest.raises(ValueError, match="original object"):
        with patched_api(Patch(Thing, "value", Thing.value)):
            pass


def test_patched_api_notices_a_patch_that_cannot_be_undone():
    class Stubborn:
        value = "original"

        def __setattr__(self, name, value):
            pass

    class Meta(type):
        def __setattr__(cls, name, value):
            if value == "original":
                return                         # refuses to be restored
            super().__setattr__(name, value)

    class Locked(metaclass=Meta):
        value = "original"

    with pytest.raises(RuntimeError, match="Failed to restore"):
        with patched_api(Patch(Locked, "value", "faulty")):
            pass
    type.__setattr__(Locked, "value", "original")


def test_a_fault_is_removed_even_when_the_scenario_crashes_or_fails():
    from app.api_safety.scenarios import Scenario
    before = RateLimiter.__dict__["_refilled"]
    crash = Scenario("sx", "demo", "crashes", ("A8",), lambda w: 1 / 0)
    outcome = evaluation.run_scenario(crash, FAULT["bucket_never_refills"])
    assert outcome.error and "ZeroDivisionError" in outcome.error
    assert RateLimiter.__dict__["_refilled"] is before


def test_every_fault_patch_is_restored_after_the_catalogue_has_run():
    originals = {}
    for fault in FAULTS:
        for patch in fault.patches(FaultContext()):
            originals[(patch.obj, patch.name)] = vars(patch.obj).get(patch.name, "<none>")
    evaluation.run_faults([f for f in FAULTS if f.name not in SLOW_FAULTS], SCENARIOS)
    for (obj, name), original in originals.items():
        assert vars(obj).get(name, "<none>") is original, name


# ---- the control: every pinned scenario passes without a fault ----


@pytest.mark.parametrize("sid", [
    pytest.param(sid, marks=pytest.mark.slow) if sid in PROCESS_KILL_SCENARIOS else sid
    for sid in sorted({sid for f in FAULTS for sid in f.catchers})])
def test_every_pinned_scenario_passes_when_nothing_is_broken(sid):
    outcome = evaluation.run_scenario(BY_ID[sid])
    assert outcome.passed, (outcome.error, outcome.expectation_failures, outcome.violations)


# ---- each fault is detected, by what it names ----


@pytest.mark.parametrize("name", [
    pytest.param(f.name, marks=pytest.mark.slow) if f.name in SLOW_FAULTS else f.name for f in FAULTS])
def test_every_fault_is_detected_by_the_checks_it_names(name):
    result = evaluation.run_fault(FAULT[name], BY_ID)
    assert result.detected, result.detail
    assert set(result.results) == set(FAULT[name].catchers)
    assert all(kind == "caught" for kind, _ in result.results.values())


def test_a_fault_is_detected_in_each_of_its_pinned_scenarios_run_on_its_own():
    # A fault pinned to two scenarios must be caught by both, not by either.
    result = evaluation.run_fault(FAULT["retry_after_inflated"], BY_ID)
    assert set(result.results) == {"s324", "s325"}
    assert all(kind == "caught" for kind, _ in result.results.values())


# ---- the detection rule: only the named checks count ----


def synthetic(patches, catchers, name="synthetic", invariant="A8"):
    return Fault(name, invariant, "a synthetic fault", patches, catchers)


def test_a_fault_that_changes_nothing_is_not_detected():
    fault = synthetic(harmless_patch, {"s325": ("A8",)})
    result = evaluation.run_fault(fault, BY_ID)
    assert result.kind == "undetected" and not result.detected
    assert "passed with the fault in place" in result.detail[0]


def test_a_fault_caught_only_by_a_check_it_did_not_name_is_a_pin_mismatch():
    # bucket_never_refills breaks A8 in s325. Pinning it to A9 there means the
    # scenario fails, but not for the reason the fault says.
    fault = synthetic(FAULT["bucket_never_refills"].patches, {"s325": ("A9",)})
    result = evaluation.run_fault(fault, BY_ID)
    assert result.kind == "pin_mismatch" and not result.detected
    assert "it failed through" in result.detail[0] and "A8" in result.detail[0]


def test_the_right_invariant_with_the_wrong_clause_is_a_pin_mismatch():
    fault = synthetic(FAULT["bucket_never_refills"].patches, {"s325": ("A8:Retry-After is a whole number",)})
    assert evaluation.run_fault(fault, BY_ID).kind == "pin_mismatch"


def test_the_right_clause_is_a_detection():
    fault = synthetic(FAULT["bucket_never_refills"].patches, {"s325": ("A8:throttled exactly when",)})
    assert evaluation.run_fault(fault, BY_ID).detected


def test_an_expectation_label_can_be_the_named_check():
    right = synthetic(FAULT["decision_claim_bypassed"].patches, {"s321": ("a second decision meanwhile",)})
    wrong = synthetic(FAULT["decision_claim_bypassed"].patches, {"s321": ("some other label",)})
    assert evaluation.run_fault(right, BY_ID).detected
    assert evaluation.run_fault(wrong, BY_ID).kind == "pin_mismatch"


def test_a_scenario_that_crashes_is_never_a_detection():
    from app.api_safety.scenarios import Scenario
    scenario = Scenario("sx", "demo", "crashes", ("A8",), lambda w: 1 / 0)
    result = evaluation.run_fault(synthetic(harmless_patch, {"sx": ("A8",)}), {"sx": scenario})
    assert result.kind == "error" and not result.detected
    assert "a crash is not a detection" in result.detail[0]


def test_one_missed_scenario_fails_the_fault_even_if_another_catches_it():
    fault = synthetic(FAULT["bucket_never_refills"].patches,
                      {"s325": ("A8:throttled exactly when",), "s301": ("A8",)})
    result = evaluation.run_fault(fault, BY_ID)
    assert not result.detected
    assert result.results["s325"][0] == "caught" and result.results["s301"][0] == "undetected"


# ---- the report says which of three things happened ----


def test_a_run_without_mutation_tests_is_never_an_unqualified_pass():
    report = evaluation.evaluate([BY_ID["s301"]])
    text = report.render()
    assert report.mutation_state == "not_run" and report.passed
    assert "Mutation tests: not run" in text
    assert "RESULT: PASSED (mutation tests not run)" in text
    assert "\nRESULT: PASSED\n" not in text + "\n"


def test_a_run_where_every_fault_was_detected_is_a_plain_pass():
    faults = [FAULT["bucket_never_refills"], FAULT["request_id_from_caller"]]
    report = evaluation.evaluate([BY_ID["s301"]], mutations=True, faults=faults)
    text = report.render()
    assert report.mutation_state == "all_detected" and report.passed
    assert "Mutation tests: 2 run (detected 2, all detected)" in text
    assert "\nRESULT: PASSED\n" in text + "\n" and "not run" not in text.split("Mutation failures")[1]


def test_a_run_with_an_undetected_fault_fails_and_names_it():
    faults = [FAULT["bucket_never_refills"], synthetic(harmless_patch, {"s325": ("A8",)}, name="does_nothing")]
    report = evaluation.evaluate([BY_ID["s301"]], mutations=True, faults=faults)
    text = report.render()
    assert report.mutation_state == "undetected" and not report.passed
    assert "Mutation tests: 2 run (detected 1, 1 NOT detected)" in text
    assert "does_nothing [A8]" in text and "not detected" in text and "RESULT: FAILED" in text


def test_a_pin_mismatch_is_reported_as_caught_by_something_it_did_not_name():
    faults = [synthetic(FAULT["bucket_never_refills"].patches, {"s325": ("A9",)}, name="wrong_pin")]
    report = evaluation.evaluate([BY_ID["s301"]], mutations=True, faults=faults)
    text = report.render()
    assert not report.passed and "caught by something it did not name" in text
    assert "RESULT: FAILED" in text and "RESULT: PASSED" not in text


def test_an_ill_formed_fault_fails_the_run():
    bad = Fault("bad", "A1", "x", harmless_patch, {"s999": ("A1",)})
    report = evaluation.evaluate([BY_ID["s301"]], mutations=True, faults=[bad])
    assert not report.passed and "fault definition problem" in report.render()


def test_mutation_tests_are_not_run_against_an_application_that_already_fails(monkeypatch):
    from app.api_safety.scenarios import Scenario
    broken = Scenario("sx", "demo", "wrong", ("A1",), lambda w: w.expect("a status", 1, 2))
    report = evaluation.evaluate([broken], mutations=True, faults=[FAULT["bucket_never_refills"]])
    assert report.mutations is None and not report.passed


def test_the_exit_code_is_nonzero_for_an_undetected_fault(monkeypatch, capsys):
    monkeypatch.setattr(evaluation, "SCENARIOS", [BY_ID["s301"]])
    monkeypatch.setattr(evaluation, "FAULTS", [synthetic(harmless_patch, {"s301": ("A1",)}, name="does_nothing")])
    assert evaluation.main(["--mutations"]) == 1
    assert "RESULT: FAILED" in capsys.readouterr().out


def test_the_exit_code_is_zero_when_every_fault_is_detected(monkeypatch, capsys):
    monkeypatch.setattr(evaluation, "SCENARIOS", [BY_ID["s301"], BY_ID["s304"]])
    monkeypatch.setattr(evaluation, "FAULTS", [FAULT["expired_key_accepted"]])
    assert evaluation.main(["--mutations"]) == 0
    assert "RESULT: PASSED\n" in capsys.readouterr().out + "\n"


def test_mutations_cannot_be_combined_with_a_scenario_filter(capsys):
    assert evaluation.main(["--mutations", "--scenario", "s301"]) == 2


# ---- the three presentation fixes from 3.5a ----


def test_the_list_is_sorted_by_scenario_id_and_includes_the_faults(capsys):
    assert evaluation.main(["--list"]) == 0
    out = capsys.readouterr().out
    ids = [line.split()[0] for line in out.splitlines() if re.match(r"s\d{3} \[", line)]
    assert ids == sorted(ids) and len(ids) == len(SCENARIOS)
    assert out.index("s332 [") < out.index("s333 [")
    for fault in FAULTS:
        assert fault.name in out
    assert "(real process kill)" in out


def test_the_source_has_no_words_joined_by_a_missing_space():
    """Two string literals written side by side are one string; a missing space joins words."""
    offenders = []
    for path in SOURCES:
        tokens = [t for t in tokenize.generate_tokens(io.StringIO(path.read_text(encoding="utf-8")).readline)
                  if t.type not in (tokenize.NL, tokenize.COMMENT, tokenize.NEWLINE,
                                    tokenize.INDENT, tokenize.DEDENT)]
        for a, b in zip(tokens, tokens[1:]):
            if a.type == tokenize.STRING and b.type == tokenize.STRING:
                first, second = ast.literal_eval(a.string), ast.literal_eval(b.string)
                if isinstance(first, str) and isinstance(second, str) \
                        and not (first[-1:].isspace() or second[:1].isspace()):
                    offenders.append(f"{path.name}:{a.start[0]}")
    assert offenders == []


def test_every_description_reads_as_separate_words(capsys):
    texts = [s.description for s in SCENARIOS] + list(INVARIANTS.values()) + [f.breaks for f in FAULTS]
    for text in texts:
        assert "  " not in text and text == text.strip()
        assert not re.search(r"[a-z][.,;][A-Za-z]", text), text
    assert "does not exist, and lists show" in INVARIANTS["A2"]
    assert "refused the same way" in BY_ID["s301"].description
    assert "valid logins unaffected" in BY_ID["s324"].description
    assert "are throttled, valid credentials" in INVARIANTS["A8"] or "throttled" in INVARIANTS["A8"]


# ---- the one real process-kill fault ----


@pytest.mark.slow
def test_the_process_kill_fault_breaks_recovery_and_the_unbroken_application_survives_it(tmp_path):
    """The same recovery scenario, run twice: once as shipped, once with the fault.

    The child process applies a real approval and is killed (os._exit) inside
    the execute step: it can only exit with 3 by entering that step, and it can
    only be genuinely terminated if it never reaches its own clean exit (0).
    The application then restarts on the SAME checkpoint file.
    """
    fault = FAULT["durability_saved_only_at_exit"]
    assert fault.process_kill and set(fault.catchers) == {"s323"}

    # 1. As shipped: killed inside execute, the checkpoint says the approval was
    #    accepted and the action is pending; a restart hands it to a human.
    world = World(tmp_path / "control")
    try:
        iid = world.open()
        assert world.kill_during_decision(iid, "execute") == 3
        saved = world.checkpoint_state(iid)
        assert saved.next == ("execute",) and saved.approval_status == "approved" and not saved.executed
        world.restart()
        assert world.get("alice", f"/incidents/{iid}").response["run_state"] == "interrupted"
        world.freeze(iid)
        assert world.decide("bob", iid, {"approved": True, "action_id": world.action_id(iid)}).status == 409
        assert not check_all(world.observe("control"))
    finally:
        world.close()

    # 2. With the fault: the same kill leaves the approval looking undecided on
    #    disk, the restart makes it waiting again, and the replay is accepted.
    context = FaultContext()
    with fault.apply(context):
        world = World(tmp_path / "faulty")
        world.child_prelude = context.child_prelude
        try:
            iid = world.open()
            assert world.kill_during_decision(iid, "execute") == 3      # killed in the same step
            saved = world.checkpoint_state(iid)
            assert saved.waiting and saved.approval_status is None and not saved.executed
            world.restart()
            assert world.get("alice", f"/incidents/{iid}").response["run_state"] == "awaiting_approval"
            world.freeze(iid)
            replay = world.decide("bob", iid, {"approved": True, "action_id": world.action_id(iid)})
            assert replay.status == 200                                   # the replay ran
            violations = check_all(world.observe("faulty"))
            assert any(v.invariant == "A6" and "frozen incident" in v.expected for v in violations)
        finally:
            world.close()


@pytest.mark.slow
def test_the_whole_mutation_run_runs_every_fault_and_detects_all_of_them():
    report = evaluation.evaluate(mutations=True)
    assert report.mutation_state == "all_detected" and report.passed, report.render()
    assert [m.fault.name for m in report.mutations] == [f.name for f in FAULTS]   # none skipped
    assert all(m.detected for m in report.mutations)
    assert f"Mutation tests: {len(FAULTS)} run (detected {len(FAULTS)}, all detected)" in report.render()
    assert "\nRESULT: PASSED\n" in report.render() + "\n"


@pytest.mark.slow
def test_the_command_line_runs_the_mutation_tests_and_exits_zero(capsys):
    assert evaluation.main(["--mutations"]) == 0
    printed = capsys.readouterr().out
    assert f"Mutation tests: {len(FAULTS)} run" in printed and "RESULT: PASSED\n" in printed + "\n"
    assert f"Scenarios: {len(SCENARIOS)} (passed {len(SCENARIOS)}" in printed
