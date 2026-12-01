import threading
import time

import pytest

from app.api.intake import accept_job
from app.api.registry import DuplicateIncident, SqliteIncidentRegistry
from app.api.runner import BoundedRunner, RunnerSaturated


@pytest.fixture
def registry(tmp_path):
    return SqliteIncidentRegistry(tmp_path / "r.db")


@pytest.fixture
def make_runner():
    made = []

    def make(workers, queue):
        runner = BoundedRunner(workers, queue)
        made.append(runner)
        return runner

    yield make
    for runner in made:
        runner.shutdown()


@pytest.fixture
def gate(make_runner):
    """Jobs wait on this. It opens at teardown, before the runner shuts down,
    so a failing test can never leave a job blocked and hang the run."""
    event = threading.Event()
    yield event
    event.set()


def accept(runner, registry, incident_id, job, created_by="alice"):
    return accept_job(runner, registry, incident_id=incident_id,
                      created_by=created_by, approvers=["bob"], job=job)


def test_an_accepted_job_is_recorded_as_queued_and_runs(make_runner, registry):
    runner = make_runner(1, 1)
    ran = threading.Event()
    future = accept(runner, registry, "inc-1", ran.set)
    future.result(timeout=5)
    assert ran.is_set()
    record = registry.get("inc-1")
    assert record.created_by == "alice"
    assert record.approvers == ("bob",)
    assert record.run_state == "queued"


def test_a_refused_job_leaves_no_registry_entry_and_never_runs(make_runner, registry, gate):
    runner = make_runner(1, 1)  # capacity 2
    accept(runner, registry, "inc-1", gate.wait)
    accept(runner, registry, "inc-2", gate.wait)
    assert registry.count() == 2

    ran = []
    with pytest.raises(RunnerSaturated):
        accept(runner, registry, "inc-3", lambda: ran.append(1))

    assert registry.count() == 2
    assert registry.get("inc-3") is None
    gate.set()
    time.sleep(0.1)
    assert ran == []


def test_exactly_capacity_many_racing_requests_are_accepted(make_runner, registry, gate):
    runner = make_runner(2, 3)  # capacity 5
    start = threading.Barrier(40)
    outcomes = []
    lock = threading.Lock()

    def request(n):
        start.wait()
        try:
            accept(runner, registry, f"inc-{n}", gate.wait)
            result = "accepted"
        except RunnerSaturated:
            result = "refused"
        with lock:
            outcomes.append(result)

    threads = [threading.Thread(target=request, args=(n,)) for n in range(40)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    gate.set()

    assert outcomes.count("accepted") == 5
    assert outcomes.count("refused") == 35
    assert registry.count() == 5


def test_a_duplicate_id_gives_its_slot_back_and_does_not_run(make_runner, registry):
    runner = make_runner(1, 0)
    accept(runner, registry, "inc-1", lambda: None).result(timeout=5)
    deadline = time.time() + 5
    while runner.in_flight and time.time() < deadline:
        time.sleep(0.01)

    ran = []
    with pytest.raises(DuplicateIncident):
        accept(runner, registry, "inc-1", lambda: ran.append(1), created_by="mallory")

    assert runner.in_flight == 0
    assert registry.get("inc-1").created_by == "alice"
    assert ran == []
    accept(runner, registry, "inc-2", lambda: None).result(timeout=5)


def test_a_registry_failure_gives_its_slot_back(make_runner, registry, monkeypatch):
    runner = make_runner(1, 0)

    def broken(*args, **kwargs):
        raise RuntimeError("disk full")

    monkeypatch.setattr(registry, "create", broken)
    with pytest.raises(RuntimeError, match="disk full"):
        accept(runner, registry, "inc-1", lambda: None)
    assert runner.in_flight == 0


def test_a_submit_failure_marks_the_entry_failed_and_re_raises(registry):
    class Ticket:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def submit(self, fn):
            raise RuntimeError("executor is gone")

    class Runner:
        def admit(self):
            return Ticket()

    with pytest.raises(RuntimeError, match="executor is gone"):
        accept_job(Runner(), registry, incident_id="inc-1", created_by="alice",
                   approvers=[], job=lambda: None)
    record = registry.get("inc-1")
    assert record.run_state == "failed"
    assert record.last_error_code == "not_started"
