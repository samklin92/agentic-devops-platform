"""docs/api-safety-eval.md must describe exactly what `--list` prints (3.5c).

The page states the counts and carries one table row per invariant, scenario
and fault. When any of them changes, these tests fail until the page is
updated, so the page cannot drift from the code.
"""

import re
from pathlib import Path

from app.api_safety.faults import FAULTS
from app.api_safety.invariants import INVARIANTS
from app.api_safety.scenarios import SCENARIOS

PAGE = Path(__file__).resolve().parent.parent / "docs" / "api-safety-eval.md"
TEXT = PAGE.read_text(encoding="utf-8")


def rows(pattern: str) -> list[str]:
    return re.findall(pattern, TEXT, flags=re.MULTILINE)


def test_the_page_states_the_live_counts():
    match = re.search(r"currently has (\d+) invariants \(A1 to A(\d+)\), (\d+) scenarios "
                      r"\((s\d+) to (s\d+)\)\s+and (\d+) injected faults", TEXT)
    assert match, "the opening sentence with the counts is missing or reworded"
    invariants, last_invariant, scenarios, first, last, faults = match.groups()
    ids = sorted(s.id for s in SCENARIOS)
    assert (int(invariants), int(last_invariant)) == (len(INVARIANTS), len(INVARIANTS))
    assert int(scenarios) == len(SCENARIOS) and (first, last) == (ids[0], ids[-1])
    assert int(faults) == len(FAULTS)


def test_the_invariant_table_lists_every_invariant_once():
    assert rows(r"^\| (A\d+) \| ") == list(INVARIANTS)
    for name, statement in INVARIANTS.items():
        assert f"| {name} | {statement} |" in TEXT


def test_the_scenario_table_lists_every_scenario_once_with_its_description():
    assert rows(r"^\| `(s\d{3})` \| ") == sorted(s.id for s in SCENARIOS)
    for s in SCENARIOS:
        assert f"| `{s.id}` | {s.category} | {', '.join(s.invariants)} | {s.description} |" in TEXT


def test_the_fault_table_lists_every_fault_once_with_its_pins():
    assert sorted(rows(r"^\| \d+ \| `([a-z_0-9]+)` \| A\d+ \|")) == sorted(f.name for f in FAULTS)
    for fault in FAULTS:
        row = next(line for line in TEXT.splitlines() if line.startswith(f"| ") and f"`{fault.name}`" in line)
        assert f"| {fault.invariant} |" in row
        for sid, tokens in fault.catchers.items():
            assert f"`{sid}`" in row
            for token in tokens:
                assert f"`{token}`" in row


def test_the_page_names_the_scenarios_no_fault_is_pinned_to():
    pinned = {sid for f in FAULTS for sid in f.catchers}
    expected = sorted(s.id for s in SCENARIOS if s.id not in pinned)
    block = TEXT[TEXT.index("Scenarios no fault is"):]
    listed = re.findall(r"`(s\d{3})`", block.split("They run", 1)[0])
    assert sorted(listed) == expected
