"""Shared helpers for the Slack tests. TEST ONLY.

`RecordingResponder` stands in for the real transport. It takes a use of the
channel exactly as the real one does, so use limits and expiry apply, and it
records what it was asked to send instead of sending it.
"""

import copy
import threading
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Call:
    url: str
    payload: dict
    timeout: float | None
    thread: str


class RecordingResponder:
    def __init__(self, fail_with: BaseException | None = None, gate: threading.Event | None = None):
        self.calls: list[Call] = []
        self.fail_with = fail_with
        self.gate = gate
        self._lock = threading.Lock()

    def post(self, channel, payload: Any, *, timeout: float | None = None) -> None:
        if self.gate is not None:
            self.gate.wait(20)
        url = channel._take_use()
        with self._lock:
            self.calls.append(
                Call(url, copy.deepcopy(payload), timeout, threading.current_thread().name)
            )
        if self.fail_with is not None:
            raise self.fail_with

    @property
    def payloads(self) -> list[dict]:
        with self._lock:
            return [call.payload for call in self.calls]
