"""A worker pool with bounded admission.

`ThreadPoolExecutor(max_workers=n)` bounds how many jobs run at once, but
its queue has no limit. This runner also bounds how many jobs are accepted:
`admit()` reserves one of `workers + queue_limit` slots or raises
`RunnerSaturated` at once, before anything has been stored. A slot is
freed when the job finishes, or when an unused admission is released.
"""

import threading
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any


class RunnerSaturated(Exception):
    """No capacity: the job was not accepted and nothing was stored."""


class Admission:
    """One reserved slot. Submit one job with it, or release it."""

    def __init__(self, runner: "BoundedRunner") -> None:
        self._runner = runner
        self._lock = threading.Lock()
        self._spent = False

    def submit(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Future:
        with self._lock:
            if self._spent:
                raise RuntimeError("An admission can be used once.")
            self._spent = True
        return self._runner._start(fn, args, kwargs)

    def release(self) -> None:
        """Give the slot back if no job was submitted. Safe to repeat."""
        with self._lock:
            if self._spent:
                return
            self._spent = True
        self._runner._free()

    def __enter__(self) -> "Admission":
        return self

    def __exit__(self, *exc: object) -> None:
        self.release()


class BoundedRunner:
    def __init__(
        self, workers: int, queue_limit: int, name: str = "api-worker"
    ) -> None:
        if workers < 1 or queue_limit < 0:
            raise ValueError("workers must be at least 1 and queue_limit at least 0.")
        self._capacity = workers + queue_limit
        self._lock = threading.Lock()
        self._in_flight = 0
        self._closed = False
        self._executor = ThreadPoolExecutor(
            max_workers=workers, thread_name_prefix=name
        )

    @property
    def capacity(self) -> int:
        return self._capacity

    @property
    def in_flight(self) -> int:
        """Slots in use: jobs running, jobs waiting and unspent admissions."""
        with self._lock:
            return self._in_flight

    def admit(self) -> Admission:
        with self._lock:
            if self._closed:
                raise RunnerSaturated("The runner is shutting down.")
            if self._in_flight >= self._capacity:
                raise RunnerSaturated("No capacity for another job.")
            self._in_flight += 1
        return Admission(self)

    def shutdown(self) -> None:
        """Refuse new work, drop jobs not yet started and wait for running ones."""
        with self._lock:
            self._closed = True
        self._executor.shutdown(wait=True, cancel_futures=True)

    def _free(self) -> None:
        with self._lock:
            self._in_flight -= 1

    def _start(self, fn: Callable[..., Any], args: tuple, kwargs: dict) -> Future:
        def job() -> Any:
            try:
                return fn(*args, **kwargs)
            finally:
                self._free()

        try:
            return self._executor.submit(job)
        except BaseException:
            self._free()
            raise
