"""The API's own record of each incident: who owns it and where its run is.

Graph state is unchanged and stays in the checkpoint. This registry holds
only what the API needs to decide who may see or decide an incident, and
whether its run is queued, running, waiting for a decision or over. The
interface is small so the PostgreSQL milestone can replace the SQLite
implementation.

Every state change is a compare-and-set: it applies only if the incident
is still in the state the caller expects, so two workers can never both
move one incident.
"""

import json
import re
import sqlite3
from collections.abc import Callable, Collection, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol

RUN_STATES = (
    "queued",
    "running",
    "awaiting_approval",
    "deciding",
    "finished",
    "failed",
    "interrupted",
)
# A restart ends runs that were queued or running. A run waiting for a
# decision keeps its pause in the checkpoint and survives a restart. A run
# that was being decided is reconciled from its checkpoint (reconcile.py).
RESTART_ENDS = ("queued", "running")
_ALLOWED: dict[str, frozenset[str]] = {
    "queued": frozenset({"running", "failed", "interrupted"}),
    "running": frozenset({"awaiting_approval", "finished", "failed", "interrupted"}),
    # Moving to `deciding` is the claim on a decision: it succeeds for one
    # caller only, across threads and processes sharing the file.
    "awaiting_approval": frozenset({"deciding", "running", "failed"}),
    "deciding": frozenset({"awaiting_approval", "finished", "failed", "interrupted"}),
    "finished": frozenset(),
    "failed": frozenset(),
    "interrupted": frozenset(),
}
_ERROR_CODE = re.compile(r"^[a-z_]{1,64}$")
_MAX_ID_LENGTH = 128
_MAX_APPROVERS = 32


class DuplicateIncident(Exception):
    pass


@dataclass(frozen=True)
class IncidentRecord:
    incident_id: str
    created_by: str
    approvers: tuple[str, ...]
    run_state: str
    last_error_code: str | None
    created_at: datetime
    updated_at: datetime


class IncidentRegistry(Protocol):
    def create(
        self, incident_id: str, created_by: str, approvers: Sequence[str]
    ) -> IncidentRecord: ...

    def get(self, incident_id: str) -> IncidentRecord | None: ...

    def transition(
        self,
        incident_id: str,
        expected: Collection[str],
        new: str,
        error_code: str | None = None,
    ) -> bool: ...

    def list_involving(
        self, principal_id: str, limit: int = 50
    ) -> list[IncidentRecord]: ...

    def list_in_state(self, state: str) -> list[IncidentRecord]: ...

    def mark_interrupted(self) -> int: ...

    def count(self) -> int: ...


def _identifier(value: object, what: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{what} must be a non-empty string.")
    if len(value) > _MAX_ID_LENGTH:
        raise ValueError(f"{what} is too long.")
    return value


_SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    created_by TEXT NOT NULL,
    approvers TEXT NOT NULL,
    run_state TEXT NOT NULL,
    last_error_code TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
)
"""


class SqliteIncidentRegistry:
    def __init__(
        self,
        path: str | Path,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._path = str(path)
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        Path(self._path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute(_SCHEMA)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        # One short-lived connection per call: safe to use from any thread.
        connection = sqlite3.connect(self._path, timeout=30, isolation_level=None)
        try:
            yield connection
        finally:
            connection.close()

    def _now(self) -> str:
        return self._clock().isoformat()

    def create(
        self, incident_id: str, created_by: str, approvers: Sequence[str]
    ) -> IncidentRecord:
        incident_id = _identifier(incident_id, "incident_id")
        created_by = _identifier(created_by, "created_by")
        if isinstance(approvers, str) or len(approvers) > _MAX_APPROVERS:
            raise ValueError("approvers must be a short list of principal ids.")
        unique = sorted({_identifier(a, "approver") for a in approvers})
        now = self._now()
        try:
            with self._connect() as connection:
                connection.execute(
                    "INSERT INTO incidents (incident_id, created_by, approvers, "
                    "run_state, last_error_code, created_at, updated_at) "
                    "VALUES (?, ?, ?, 'queued', NULL, ?, ?)",
                    (incident_id, created_by, json.dumps(unique), now, now),
                )
        except sqlite3.IntegrityError:
            raise DuplicateIncident(incident_id) from None
        record = self.get(incident_id)
        assert record is not None
        return record

    _COLUMNS = (
        "incident_id, created_by, approvers, run_state, "
        "last_error_code, created_at, updated_at"
    )

    @staticmethod
    def _record(row: tuple) -> IncidentRecord:
        return IncidentRecord(
            incident_id=row[0],
            created_by=row[1],
            approvers=tuple(json.loads(row[2])),
            run_state=row[3],
            last_error_code=row[4],
            created_at=datetime.fromisoformat(row[5]),
            updated_at=datetime.fromisoformat(row[6]),
        )

    def get(self, incident_id: str) -> IncidentRecord | None:
        with self._connect() as connection:
            row = connection.execute(
                f"SELECT {self._COLUMNS} FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
        return None if row is None else self._record(row)

    def list_involving(
        self, principal_id: str, limit: int = 50
    ) -> list[IncidentRecord]:
        """Incidents the principal created or may decide, newest first."""
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500.")
        with self._connect() as connection:
            rows = connection.execute(
                f"SELECT {self._COLUMNS} FROM incidents "
                "WHERE created_by = ? OR EXISTS ("
                "SELECT 1 FROM json_each(incidents.approvers) WHERE value = ?) "
                "ORDER BY created_at DESC, incident_id DESC LIMIT ?",
                (principal_id, principal_id, limit),
            ).fetchall()
        return [self._record(row) for row in rows]

    def list_in_state(self, state: str) -> list[IncidentRecord]:
        if state not in RUN_STATES:
            raise ValueError("Unknown run state.")
        with self._connect() as connection:
            rows = connection.execute(
                f"SELECT {self._COLUMNS} FROM incidents WHERE run_state = ? "
                "ORDER BY created_at, incident_id",
                (state,),
            ).fetchall()
        return [self._record(row) for row in rows]

    def transition(
        self,
        incident_id: str,
        expected: Collection[str],
        new: str,
        error_code: str | None = None,
    ) -> bool:
        """Move an incident to `new` if it is in one of the `expected` states.

        Returns False, and changes nothing, if it is not. Raises ValueError
        for a state or move that does not exist: that is a bug in the caller.
        """
        expected = tuple(expected)
        if new not in RUN_STATES or not expected:
            raise ValueError("Unknown run state.")
        for state in expected:
            if state not in RUN_STATES:
                raise ValueError("Unknown run state.")
            if new not in _ALLOWED[state]:
                raise ValueError(f"A run cannot move from {state} to {new}.")
        if error_code is not None:
            if new not in ("failed", "interrupted"):
                raise ValueError("An error code goes only with failed or interrupted.")
            if not _ERROR_CODE.fullmatch(error_code):
                raise ValueError("An error code is a short lowercase code.")
        marks = ",".join("?" for _ in expected)
        with self._connect() as connection:
            cursor = connection.execute(
                f"UPDATE incidents SET run_state = ?, last_error_code = ?, "
                f"updated_at = ? WHERE incident_id = ? AND run_state IN ({marks})",
                (new, error_code, self._now(), incident_id, *expected),
            )
            return cursor.rowcount == 1

    def mark_interrupted(self) -> int:
        """End runs a restart cut short. Returns how many were ended."""
        marks = ",".join("?" for _ in RESTART_ENDS)
        with self._connect() as connection:
            cursor = connection.execute(
                f"UPDATE incidents SET run_state = 'interrupted', "
                f"last_error_code = 'process_restarted', updated_at = ? "
                f"WHERE run_state IN ({marks})",
                (self._now(), *RESTART_ENDS),
            )
            return cursor.rowcount

    def count(self) -> int:
        with self._connect() as connection:
            return connection.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
