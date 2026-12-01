import threading
import time

import pytest

from app.api.runner import BoundedRunner, RunnerSaturated


@pytest.fixture
def make_runner():
    made = []

    def make(workers, queue_limit):
        runner = BoundedRunner(workers, queue_limit)
        made.append(runner)
        return runner

    yield make
    for runner in made:
        runner.shutdown()


@pytest.fixture
def gate(make_runner):
    """Opens at teardown, before the runner shuts down, so a failing test
    cannot leave a job blocked and hang the run."""
    event = threading.Event()
    yield event
    event.set()


def test_capacity_is_workers_plus_queue(make_runner):
    assert make_runner(2, 3).capacity == 5


@pytest.mark.parametrize("workers, queue", [(0, 1), (-1, 0), (1, -1)])
def test_invalid_sizes_are_refused(workers, queue):
    with pytest.raises(ValueError):
        BoundedRunner(workers, queue)


def test_admission_is_refused_at_capacity_and_nothing_is_queued(make_runner, gate):
    runner = make_runner(1, 2)
    admitted = [runner.admit() for _ in range(3)]
    futures = [a.submit(gate.wait) for a in admitted]
    assert runner.in_flight == 3

    with pytest.raises(RunnerSaturated):
        runner.admit()
    assert runner.in_flight == 3

    gate.set()
    for future in futures:
        future.result(timeout=5)


def test_a_finished_job_frees_its_slot(make_runner):
    runner = make_runner(1, 0)
    runner.admit().submit(lambda: "done").result(timeout=5)
    # The slot is freed as the job ends, so wait briefly for the worker.
    deadline = time.time() + 5
    while runner.in_flight and time.time() < deadline:
        time.sleep(0.01)
    assert runner.in_flight == 0
    runner.admit().submit(lambda: "again").result(timeout=5)


def test_only_workers_many_jobs_run_at_once(make_runner):
    runner = make_runner(2, 6)
    lock = threading.Lock()
    running = 0
    peak = 0

    def job():
        nonlocal running, peak
        with lock:
            running += 1
            peak = max(peak, running)
        time.sleep(0.05)
        with lock:
            running -= 1

    futures = [runner.admit().submit(job) for _ in range(8)]
    for future in futures:
        future.result(timeout=10)
    assert peak == 2


def test_racing_admissions_never_exceed_capacity(make_runner):
    runner = make_runner(2, 4)  # capacity 6
    start = threading.Barrier(64)
    tickets, refused = [], []
    lock = threading.Lock()

    def attempt():
        start.wait()
        try:
            ticket = runner.admit()
        except RunnerSaturated:
            with lock:
                refused.append(1)
        else:
            with lock:
                tickets.append(ticket)

    threads = [threading.Thread(target=attempt) for _ in range(64)]
    [t.start() for t in threads]
    [t.join() for t in threads]

    assert len(tickets) == 6
    assert len(refused) == 58
    assert runner.in_flight == 6
    for ticket in tickets:
        ticket.release()
    assert runner.in_flight == 0


def test_a_job_that_raises_still_frees_its_slot_and_reports_the_error(make_runner):
    runner = make_runner(1, 0)

    def boom():
        raise RuntimeError("job failed")

    future = runner.admit().submit(boom)
    with pytest.raises(RuntimeError, match="job failed"):
        future.result(timeout=5)
    deadline = time.time() + 5
    while runner.in_flight and time.time() < deadline:
        time.sleep(0.01)
    assert runner.in_flight == 0


def test_an_unused_admission_gives_its_slot_back(make_runner):
    runner = make_runner(1, 0)
    with runner.admit():
        assert runner.in_flight == 1
        with pytest.raises(RunnerSaturated):
            runner.admit()
    assert runner.in_flight == 0
    runner.admit().release()
    assert runner.in_flight == 0


def test_release_is_safe_to_repeat(make_runner):
    runner = make_runner(1, 1)
    ticket = runner.admit()
    ticket.release()
    ticket.release()
    assert runner.in_flight == 0


def test_an_admission_can_be_used_once(make_runner):
    runner = make_runner(1, 1)
    ticket = runner.admit()
    ticket.submit(lambda: 1).result(timeout=5)
    with pytest.raises(RuntimeError):
        ticket.submit(lambda: 2)
    released = runner.admit()
    released.release()
    with pytest.raises(RuntimeError):
        released.submit(lambda: 3)


def test_shutdown_refuses_new_work_and_lets_running_jobs_finish():
    runner = BoundedRunner(1, 1)
    started = threading.Event()
    release = threading.Event()

    def slow():
        started.set()
        release.wait(5)
        return "finished"

    future = runner.admit().submit(slow)
    assert started.wait(5)
    stopper = threading.Thread(target=runner.shutdown)
    stopper.start()
    time.sleep(0.05)
    with pytest.raises(RunnerSaturated):
        runner.admit()
    release.set()
    stopper.join(5)
    assert future.result(timeout=5) == "finished"


def test_arguments_reach_the_job(make_runner):
    runner = make_runner(1, 0)
    assert runner.admit().submit(lambda a, b=0: a + b, 2, b=3).result(timeout=5) == 5
