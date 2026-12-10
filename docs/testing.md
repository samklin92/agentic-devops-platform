# Running the tests

```
# Fast development feedback
python -m pytest -m "not slow" -q

# The complete suite, before committing
python -m pytest -q
```

A plain `pytest` runs **every** test. `slow` is a label, not a filter: the
configuration (`pytest.ini`) deselects nothing, and `--strict-markers` makes
a misspelt marker an error instead of a test that quietly runs unmarked.

## What is marked `slow`

Tests that start subprocesses or servers, run the full safety evaluation, or
are otherwise expensive per test:

- every test in `test_supervisor_stdio_integration.py`,
  `test_api_investigators_stdio.py` and `test_api_crash_recovery.py`
  (MCP subprocesses and killed processes),
- the tests that start a real uvicorn server or run the key tool as a
  program,
- the tests that run the whole safety evaluation or all of its injected
  faults in one go (`evaluate_safety`, `safety_mutations` and the API
  safety evaluation), plus its one real process-kill test,
- a handful of heavy concurrency tests.

Cheap parametrized checks stay in the fast loop even when the whole group
is slow in total, including the per-fault detection tests and the invalid
decision matrix. The fast loop is about a third of the suite's runtime and
keeps nearly every test.

## The guarantee

`test_pytest_markers.py` checks that the configuration deselects nothing and
that the default run, the `slow` selection and the `not slow` selection
satisfy `slow + fast == everything`. A test cannot drop out of the suite by
being marked.

## Marking a new test

Mark a test `slow` when it starts a process or a real server, runs the whole
evaluation, or costs roughly half a second or more on its own:

```python
@pytest.mark.slow
def test_something_heavy(): ...
```

or `pytestmark = pytest.mark.slow` for a whole module.

## Refreshing the list

Timings differ by machine, and subprocess and fsync costs are much larger on
Windows. To see where the time goes:

```
python -m pytest -q --durations=30
```

Mark tests that are slow individually, not parametrized groups whose cases
are each cheap. The exception is a shared fixture: pytest charges an
expensive module-scoped fixture to whichever test uses it first, so every
test that uses it is marked together (the `outcomes` fixture in
`test_safety_mutations.py`, which runs all the injected faults once, is the
example). A single `--durations` line like `26.70s setup ...` is the sign.

## Running in parallel

The suite shares no state between tests (each uses its own temporary
directory and database), and it passes under `pytest-xdist`, which is pinned
in `requirements.txt`:

```
python -m pytest -m "not slow" -q -n 4
```

Measured on a 4-core Windows machine: the fast loop took 5m14s serially and
2m32s with `-n 4`. An expensive module-scoped fixture runs once per worker
that needs it, which is one more reason such fixtures' consumers are marked
`slow` together.

Timings on one machine vary a lot from run to run (first runs are slower
while imports and antivirus scans warm up). Nothing in the suite uses the
network.
