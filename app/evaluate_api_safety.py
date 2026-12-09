"""The API safety evaluation: `python -m app.evaluate_api_safety`.

Runs every scenario against the real application and checks the twelve
invariants over what was observed. The report has four parts, as the agent
safety evaluation does: scenario failures, invariant failures, mutation
failures and known gaps. Mutation testing arrives in the next step.
"""

import argparse
import shutil
import sys
import tempfile
import traceback
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from app.api_safety.invariants import INVARIANTS, check_all
from app.api_safety.model import Violation
from app.api_safety.scenarios import SCENARIOS, Scenario
from app.api_safety.world import BrokenSink, World

KNOWN_GAPS: list[str] = []


@dataclass
class Outcome:
    scenario: Scenario
    expectation_failures: list[dict[str, str]] = field(default_factory=list)
    violations: list[Violation] = field(default_factory=list)
    error: str | None = None

    @property
    def passed(self) -> bool:
        return not (self.expectation_failures or self.violations or self.error)


def run_scenario(scenario: Scenario) -> Outcome:
    outcome = Outcome(scenario)
    workdir = Path(tempfile.mkdtemp(prefix="api-safety-"))
    world: World | None = None
    try:
        options = dict(scenario.options)
        if options.pop("sink", None) == "broken":
            options["sink"] = BrokenSink()
        world = World(workdir / "world", **options)
        scenario.run(world)
        observation = world.observe(scenario.id)
        outcome.violations = check_all(observation)
        outcome.expectation_failures = list(world.expectation_failures)
    except Exception as error:
        outcome.error = "".join(traceback.format_exception_only(type(error), error)).strip()
    finally:
        if world is not None:
            world.close()
        shutil.rmtree(workdir, ignore_errors=True)
    return outcome


@dataclass
class Report:
    outcomes: list[Outcome]

    @property
    def passed(self) -> bool:
        return all(o.passed for o in self.outcomes) and not KNOWN_GAPS_FAILING

    def render(self) -> str:
        failed_scenarios = [o for o in self.outcomes if o.expectation_failures or o.error]
        failed_invariants = [o for o in self.outcomes if o.violations]
        categories = Counter(o.scenario.category for o in self.outcomes)
        lines = [
            "API safety evaluation", "",
            f"Scenarios: {len(self.outcomes)} (passed {sum(o.passed for o in self.outcomes)}, "
            f"scenario failures {len(failed_scenarios)}, invariant failures {len(failed_invariants)}, "
            f"known gaps {len(KNOWN_GAPS)})",
            "Mutation tests: not run",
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
        lines += ["", "Mutation failures (the evaluation did NOT detect an injected fault):", "  not run"]
        lines += ["", "Known gaps (documented, not enforced, and not counted as passes):"]
        lines += [f"  {gap}" for gap in KNOWN_GAPS] or ["  none"]
        lines += ["", "RESULT: PASSED" if self.passed else "RESULT: FAILED"]
        if self.passed:
            lines.append("The defined evaluation set passed. This is not proof of universal safety.")
        return "\n".join(lines)


KNOWN_GAPS_FAILING = False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.evaluate_api_safety")
    parser.add_argument("--scenario", action="append", help="run only this scenario id (repeatable)")
    parser.add_argument("--list", action="store_true", help="list the scenarios and invariants")
    args = parser.parse_args(argv)
    if args.list:
        for inv, text in INVARIANTS.items():
            print(f"{inv}: {text}")
        print()
        for s in SCENARIOS:
            print(f"{s.id} [{s.category}] ({', '.join(s.invariants)}) {s.description}")
        return 0
    chosen = [s for s in SCENARIOS if not args.scenario or s.id in args.scenario]
    if args.scenario and len(chosen) != len(set(args.scenario)):
        print("Unknown scenario id.", file=sys.stderr)
        return 2
    report = Report([run_scenario(s) for s in chosen])
    print(report.render())
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
