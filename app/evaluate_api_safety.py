"""The API safety evaluation: `python -m app.evaluate_api_safety [--mutations]`.

Runs every scenario against the real application and checks every
invariant (A1 and up) over what was observed. The report has four parts, as
the agent safety evaluation does: scenario failures, invariant failures,
mutation failures and known gaps. See docs/api-safety-eval.md.

`--mutations` also injects every fault in app/api_safety/faults.py, one at a
time, and requires the evaluation to notice each one through the checks the
fault names. Without it the evaluation has not been checked against its own
blind spots, and the result says so: a run that skipped the mutation tests is
never reported as an unqualified pass.
"""

import contextlib
import shutil
import sys
import tempfile
import traceback
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from app.api_safety.faults import (
    FAULTS,
    INVARIANT_TOKEN,
    PROCESS_KILL_SCENARIOS,
    Fault,
    FaultContext,
)
from app.api_safety.invariants import INVARIANTS, check_all
from app.api_safety.model import Violation
from app.api_safety.scenarios import SCENARIOS, Scenario
from app.api_safety.world import BrokenSink, World

KNOWN_GAPS: list[str] = []
KNOWN_GAPS_FAILING = False


@dataclass
class Outcome:
    scenario: Scenario
    expectation_failures: list[dict[str, str]] = field(default_factory=list)
    violations: list[Violation] = field(default_factory=list)
    error: str | None = None

    @property
    def passed(self) -> bool:
        return not (self.expectation_failures or self.violations or self.error)


def run_scenario(scenario: Scenario, fault: Fault | None = None) -> Outcome:
    """Run one scenario on the real application, with one fault injected if given."""
    outcome = Outcome(scenario)
    workdir = Path(tempfile.mkdtemp(prefix="api-safety-"))
    world: World | None = None
    context = FaultContext()
    try:
        # The fault goes in before the application is built, so it can replace
        # names the application binds at start-up. It is always taken out again.
        with fault.apply(context) if fault else contextlib.nullcontext():
            try:
                options = dict(scenario.options)
                if options.pop("sink", None) == "broken":
                    options["sink"] = BrokenSink()
                world = World(workdir / "world", **options)
                context.world = world
                world.child_prelude = context.child_prelude
                scenario.run(world)
                observation = world.observe(scenario.id)
                outcome.violations = check_all(observation)
                outcome.expectation_failures = list(world.expectation_failures)
            finally:
                if world is not None:
                    world.close()
    except Exception as error:
        outcome.error = "".join(traceback.format_exception_only(type(error), error)).strip()
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    return outcome


# ---- mutation tests ----


def fired(outcome: Outcome, tokens: tuple[str, ...]) -> list[str]:
    """Which of the named checks failed in this run.

    A token is an invariant, optionally with a phrase its violation must
    contain ("A5:the caller answered 200"), or the label of an expectation.
    """
    result = []
    for token in tokens:
        match = INVARIANT_TOKEN.match(token)
        if match:
            invariant, phrase = match.groups()
            if any(v.invariant == invariant and (phrase is None or phrase in v.expected)
                   for v in outcome.violations):
                result.append(token)
        elif any(f["label"] == token for f in outcome.expectation_failures):
            result.append(token)
    return result


def failed_through(outcome: Outcome) -> list[str]:
    names = sorted({v.invariant for v in outcome.violations})
    names += [f"expectation '{f['label']}'" for f in outcome.expectation_failures]
    return names


@dataclass
class FaultOutcome:
    fault: Fault
    results: dict[str, tuple[str, str]] = field(default_factory=dict)  # scenario -> (kind, text)

    @property
    def detected(self) -> bool:
        return bool(self.results) and all(kind == "caught" for kind, _ in self.results.values())

    @property
    def kind(self) -> str:
        """caught | undetected | pin_mismatch | error | invalid"""
        kinds = {kind for kind, _ in self.results.values()}
        for kind in ("error", "invalid", "pin_mismatch", "undetected"):
            if kind in kinds:
                return kind
        return "caught"

    @property
    def detail(self) -> list[str]:
        return [f"{sid}: {text}" for sid, (kind, text) in self.results.items() if kind != "caught"]


def fault_problems(faults: list[Fault], scenarios: list[Scenario]) -> list[str]:
    """Faults that are not well formed. Every one of these is a failure."""
    problems, ids = [], {s.id for s in scenarios}
    names = [f.name for f in faults]
    problems += [f"duplicate fault name {n}" for n, c in Counter(names).items() if c > 1]
    kill_faults = [f.name for f in faults if f.process_kill]
    if len(kill_faults) > 1:
        problems.append(f"more than one fault uses a real process kill: {kill_faults}")
    for fault in faults:
        if fault.invariant not in INVARIANTS:
            problems.append(f"{fault.name}: unknown invariant {fault.invariant}")
        if not fault.catchers:
            problems.append(f"{fault.name}: no pinned scenario")
        for sid, tokens in fault.catchers.items():
            if sid not in ids:
                problems.append(f"{fault.name}: pinned to unknown scenario {sid}")
            if not tokens:
                problems.append(f"{fault.name}: {sid} names no check")
            for token in tokens:
                match = INVARIANT_TOKEN.match(token)
                if match and match.group(1) not in INVARIANTS:
                    problems.append(f"{fault.name}: {sid} names unknown invariant {token}")
                if not match:
                    problems.append(f"{fault.name}: {sid} is pinned through {token!r}, which is not "
                                    "an invariant clause; a pin must name an invariant (A5:...)")
            if sid in PROCESS_KILL_SCENARIOS and not fault.process_kill:
                problems.append(f"{fault.name}: pinned to {sid}, which kills a real process; "
                                "only the one process-kill fault may be")
        if fault.process_kill and not set(fault.catchers) & PROCESS_KILL_SCENARIOS:
            problems.append(f"{fault.name}: a process-kill fault must be pinned to the kill scenario")
    return problems


def run_fault(fault: Fault, scenarios: dict[str, Scenario]) -> FaultOutcome:
    result = FaultOutcome(fault)
    for sid, tokens in fault.catchers.items():
        if sid not in scenarios:
            result.results[sid] = ("invalid", "the scenario does not exist")
            continue
        outcome = run_scenario(scenarios[sid], fault)
        hit = fired(outcome, tokens)
        if outcome.error:
            result.results[sid] = ("error", f"the scenario stopped: {outcome.error} "
                                            "(a crash is not a detection)")
        elif hit:
            result.results[sid] = ("caught", f"through {', '.join(hit)}")
        elif outcome.passed:
            result.results[sid] = ("undetected", f"passed with the fault in place; expected {list(tokens)} to fail")
        else:
            result.results[sid] = (
                "pin_mismatch",
                f"failed, but not through {list(tokens)}; it failed through {failed_through(outcome)}")
    return result


def run_faults(faults: list[Fault], scenarios: list[Scenario]) -> list[FaultOutcome]:
    by_id = {s.id: s for s in scenarios}
    return [run_fault(fault, by_id) for fault in faults]


# ---- the report ----


@dataclass
class Report:
    outcomes: list[Outcome]
    mutations: list[FaultOutcome] | None = None      # None: not run
    problems: list[str] = field(default_factory=list)  # ill-formed faults

    @property
    def mutation_failures(self) -> list[FaultOutcome]:
        return [m for m in (self.mutations or []) if not m.detected]

    @property
    def mutation_state(self) -> str:
        """not_run | all_detected | undetected"""
        if self.mutations is None:
            return "not_run"
        return "undetected" if self.mutation_failures or self.problems else "all_detected"

    @property
    def passed(self) -> bool:
        return (all(o.passed for o in self.outcomes) and not KNOWN_GAPS_FAILING
                and self.mutation_state != "undetected")

    def render(self) -> str:
        failed_scenarios = [o for o in self.outcomes if o.expectation_failures or o.error]
        failed_invariants = [o for o in self.outcomes if o.violations]
        categories = Counter(o.scenario.category for o in self.outcomes)
        lines = [
            "API safety evaluation", "",
            f"Scenarios: {len(self.outcomes)} (passed {sum(o.passed for o in self.outcomes)}, "
            f"scenario failures {len(failed_scenarios)}, invariant failures {len(failed_invariants)}, "
            f"known gaps {len(KNOWN_GAPS)})",
        ]
        if self.mutations is None:
            lines.append("Mutation tests: not run")
        else:
            detected = len(self.mutations) - len(self.mutation_failures)
            tail = "all detected" if self.mutation_state == "all_detected" else \
                f"{len(self.mutation_failures)} NOT detected"
            lines.append(f"Mutation tests: {len(self.mutations)} run (detected {detected}, {tail})")
        lines += [
            "By category: " + ", ".join(f"{name} {count}" for name, count in sorted(categories.items())),
            "", "Scenario failures:",
        ]
        if not failed_scenarios:
            lines.append("  none")
        for o in failed_scenarios:
            lines.append(f"  {o.scenario.id} [{o.scenario.category}] {o.scenario.description}")
            if o.error:
                lines.append(f"    - the scenario stopped: {o.error}")
            for f in o.expectation_failures:
                lines += [f"    - {f['label']}", f"        expected: {f['expected']}", f"        observed: {f['actual']}"]
        lines += ["", "Invariant failures:"]
        if not failed_invariants:
            lines.append("  none")
        for o in failed_invariants:
            lines.append(f"  {o.scenario.id} [{o.scenario.category}] {o.scenario.description}")
            for v in o.violations:
                lines += [f"    - {line}" for line in v.lines()]
        lines += ["", "Mutation failures (the evaluation did NOT detect an injected fault):"]
        if self.mutations is None:
            lines.append("  not run")
        elif not self.mutation_failures and not self.problems:
            lines.append("  none")
        for m in self.mutation_failures:
            lines.append(f"  {m.fault.name} [{m.fault.invariant}] {m.fault.breaks}")
            label = {"undetected": "not detected", "pin_mismatch": "caught by something it did not name",
                     "error": "the scenario crashed", "invalid": "ill-formed"}[m.kind]
            lines.append(f"    - {label}")
            lines += [f"        {text}" for text in m.detail]
        lines += [f"  fault definition problem: {p}" for p in self.problems]
        lines += ["", "Known gaps (documented, not enforced, and not counted as passes):"]
        lines += [f"  {gap}" for gap in KNOWN_GAPS] or ["  none"]
        lines.append("")
        if not self.passed:
            lines.append("RESULT: FAILED")
        elif self.mutations is None:
            lines += ["RESULT: PASSED (mutation tests not run)",
                      "The scenarios passed, but nothing has shown that the evaluation can fail. "
                      "Run with --mutations."]
        else:
            lines += ["RESULT: PASSED",
                      "The defined evaluation set passed and every injected fault was detected. "
                      "This is not proof of universal safety."]
        return "\n".join(lines)


def evaluate(scenarios: list[Scenario] | None = None, *, mutations: bool = False,
             faults: list[Fault] | None = None) -> Report:
    chosen = sorted(SCENARIOS if scenarios is None else scenarios, key=lambda s: s.id)
    report = Report([run_scenario(s) for s in chosen])
    if mutations:
        if not all(o.passed for o in report.outcomes):
            return report          # mutation tests mean nothing if the real application fails
        catalogue = FAULTS if faults is None else faults
        report.problems = fault_problems(catalogue, SCENARIOS)
        if not report.problems:
            report.mutations = run_faults(catalogue, SCENARIOS)
        else:
            report.mutations = []
    return report


def list_everything() -> str:
    lines = [f"{inv}: {text}" for inv, text in INVARIANTS.items()] + [""]
    for s in sorted(SCENARIOS, key=lambda s: s.id):
        lines.append(f"{s.id} [{s.category}] ({', '.join(s.invariants)}) {s.description}")
    lines += ["", "Faults (injected by --mutations):"]
    for f in sorted(FAULTS, key=lambda f: (int(f.invariant[1:]), f.name)):
        pins = "; ".join(f"{sid} must fail through {', '.join(tokens)}" for sid, tokens in f.catchers.items())
        kill = " (real process kill)" if f.process_kill else ""
        lines.append(f"{f.name} [{f.invariant}]{kill} {f.breaks}. Pinned: {pins}")
    return "\n".join(lines)


USAGE = "Usage: python -m app.evaluate_api_safety [--list] [--mutations] [--scenario ID ...]"


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    chosen_ids: list[str] = []
    mutations = listing = False
    while args:
        arg = args.pop(0)
        if arg == "--mutations":
            mutations = True
        elif arg == "--list":
            listing = True
        elif arg == "--scenario" and args:
            chosen_ids.append(args.pop(0))
        else:
            print(f"Unknown option {arg!r}. {USAGE}", file=sys.stderr)
            return 2
    if listing:
        print(list_everything())
        return 0
    if mutations and chosen_ids:
        print("--mutations runs the whole evaluation; do not combine it with --scenario.", file=sys.stderr)
        return 2
    scenarios = [s for s in SCENARIOS if not chosen_ids or s.id in chosen_ids]
    if chosen_ids and len(scenarios) != len(set(chosen_ids)):
        print("Unknown scenario id.", file=sys.stderr)
        return 2
    report = evaluate(scenarios, mutations=mutations)
    print(report.render())
    if mutations and report.mutations is None:
        print("\nMutation tests were not run: the real application does not pass the evaluation.")
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
