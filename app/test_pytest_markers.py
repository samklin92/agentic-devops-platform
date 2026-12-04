"""Guards for the `slow` marker.

The marker exists so that `pytest -m "not slow"` can be a fast loop. It must
never be a way for a test to drop out of the suite: a plain `pytest` runs
every test, and the fast and slow selections together are exactly that set.
"""

import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent


def test_the_slow_marker_is_registered_and_markers_are_strict(pytestconfig):
    names = [line.split(":")[0].strip() for line in pytestconfig.getini("markers")]
    assert "slow" in names
    assert "--strict-markers" in pytestconfig.getini("addopts")


def test_the_configuration_never_deselects_anything_by_default(pytestconfig):
    addopts = list(pytestconfig.getini("addopts"))
    selecting = ("-m", "-k", "--markexpr", "--deselect", "--ignore", "--ignore-glob")
    for argument in addopts:
        name = argument.split("=", 1)[0]
        assert name not in selecting, f"addopts selects tests: {argument}"
        assert "not slow" not in argument, f"addopts hides slow tests: {argument}"
    assert addopts == ["--strict-markers"]


def collected(*arguments: str) -> tuple[int, int | None, str]:
    """(tests selected, tests collected in all if some were deselected, raw summary)."""
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", *arguments],
        cwd=REPO, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stdout[-2000:] + result.stderr[-2000:]
    match = re.search(r"(\d+)(?:/(\d+))? tests? collected", result.stdout + result.stderr)
    assert match, result.stdout[-500:]
    selected = int(match.group(1))
    total = int(match.group(2)) if match.group(2) else None
    return selected, total, match.group(0)


@pytest.mark.slow
def test_every_test_runs_by_default_and_fast_plus_slow_is_exactly_that_set():
    everything, deselected_total, summary = collected()
    slow, slow_total, _ = collected("-m", "slow")
    fast, fast_total, _ = collected("-m", "not slow")

    assert deselected_total is None, f"a plain run deselects tests: {summary}"
    assert slow > 0 and fast > 0
    assert slow + fast == everything
    assert slow_total == everything and fast_total == everything
