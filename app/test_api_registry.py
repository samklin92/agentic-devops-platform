import sqlite3
import threading
from datetime import datetime, timedelta, timezone

import pytest

from app.api.registry import (
    RUN_STATES,
    DuplicateIncident,
    SqliteIncidentRegistry,
)


@pytest.fixture
def registry(tmp_path):
    return SqliteIncidentRegistry(tmp_path / "registry.sqlite")


def test_create_returns_a_queued_record(registry):
    record = registry.create("inc-1", "alice", ["carol", "bob", "carol"])
    assert record.incident_id == "inc-1"
    assert record.created_by == "alice"
    assert record.approvers == ("bob", "carol")
    assert record.run_state == "queued"
    assert record.last_error_code is None
    assert record.created_at.tzinfo is not None
    assert record.created_at == record.updated_at
    assert registry.get("inc-1") == record


def test_a_second_create_with_the_same_id_is_refused_and_changes_nothing(registry):
    first = registry.create("inc-1", "alice", ["bob"])
    with pytest.raises(DuplicateIncident):
        registry.create("inc-1", "mallory", ["mallory"])
    assert registry.get("inc-1") == first
    assert registry.count() == 1


@pytest.mark.parametrize(
    "incident_id, created_by, approvers",
    [
        ("", "alice", []),
        ("   ", "alice", []),
        ("inc", "", []),
        ("inc", "  ", []),
        ("inc", "alice", [""]),
        ("inc", "alice", [" "]),
        ("inc", "alice", [7]),
        ("inc", "alice", "bob"),
        ("x" * 129, "alice", []),
        ("inc", "a" * 129, []),
        ("inc", "alice", ["p%d" % n for n in range(33)]),
        (None, "alice", []),
    ],
)
def test_invalid_input_is_refused_and_stores_nothing(
    registry, incident_id, created_by, approvers
):
    with pytest.raises(ValueError):
        registry.create(incident_id, created_by, approvers)
    assert registry.count() == 0


def test_text_that_looks_like_sql_is_stored_as_text(registry):
    nasty = "x'); DROP TABLE incidents;--"
    registry.create(nasty, "alice", [nasty])
    assert registry.get(nasty).created_by == "alice"
    assert registry.get(nasty).approvers == (nasty,)
    assert registry.count() == 1


def test_get_of_an_unknown_incident_is_none(registry):
    assert registry.get("nope") is None


def test_transition_applies_only_from_an_expected_state(registry):
    registry.create("inc-1", "alice", [])
    assert registry.transition("inc-1", ["queued"], "running") is True
    assert registry.get("inc-1").run_state == "running"
    assert registry.transition("inc-1", ["queued"], "running") is False
    assert registry.get("inc-1").run_state == "running"


def test_transition_moves_the_updated_time_only(tmp_path):
    clock_times = iter(
        datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc) + timedelta(minutes=n)
        for n in range(10)
    )
    registry = SqliteIncidentRegistry(tmp_path / "r.db", clock=lambda: next(clock_times))
    created = registry.create("inc-1", "alice", [])
    registry.transition("inc-1", ["queued"], "running")
    moved = registry.get("inc-1")
    assert moved.created_at == created.created_at
    assert moved.updated_at > created.updated_at


def test_transition_of_an_unknown_incident_is_false(registry):
    assert registry.transition("nope", ["queued"], "running") is False


@pytest.mark.parametrize(
    "expected, new",
    [
        (["finished"], "running"),
        (["failed"], "running"),
        (["interrupted"], "running"),
        (["queued"], "finished"),
        (["queued"], "awaiting_approval"),
        (["awaiting_approval"], "finished"),
        (["awaiting_approval"], "interrupted"),
        (["finished"], "failed"),
    ],
)
def test_a_move_that_does_not_exist_is_a_bug_and_raises(registry, expected, new):
    registry.create("inc-1", "alice", [])
    with pytest.raises(ValueError):
        registry.transition("inc-1", expected, new)


@pytest.mark.parametrize("new", ["done", "", "RUNNING"])
def test_an_unknown_state_is_refused(registry, new):
    registry.create("inc-1", "alice", [])
    with pytest.raises(ValueError):
        registry.transition("inc-1", ["queued"], new)
    with pytest.raises(ValueError):
        registry.transition("inc-1", [new], "running")
    with pytest.raises(ValueError):
        registry.transition("inc-1", [], "running")


def test_every_legal_move_can_be_made(registry):
    registry.create("inc-1", "alice", [])
    assert registry.transition("inc-1", ["queued"], "running")
    assert registry.transition("inc-1", ["running"], "awaiting_approval")
    assert registry.transition("inc-1", ["awaiting_approval"], "running")
    assert registry.transition("inc-1", ["running"], "finished")
    assert registry.get("inc-1").run_state == "finished"
    assert set(RUN_STATES) == {
        "queued", "running", "awaiting_approval", "deciding", "finished", "failed", "interrupted",
    }


def test_an_error_code_goes_only_with_failed_or_interrupted(registry):
    registry.create("inc-1", "alice", [])
    with pytest.raises(ValueError):
        registry.transition("inc-1", ["queued"], "running", error_code="oops")
    assert registry.transition("inc-1", ["queued"], "failed", error_code="not_started")
    assert registry.get("inc-1").last_error_code == "not_started"


@pytest.mark.parametrize(
    "code", ["Has Spaces", "UPPER", "with-dash", "", "x" * 65, "trace\nback"]
)
def test_an_error_code_is_a_short_lowercase_code_never_free_text(registry, code):
    registry.create("inc-1", "alice", [])
    with pytest.raises(ValueError):
        registry.transition("inc-1", ["queued"], "failed", error_code=code)


def test_mark_interrupted_ends_only_queued_and_running_runs(registry):
    for name in ("queued", "running", "awaiting", "finished", "failed"):
        registry.create(name, "alice", [])
    registry.transition("running", ["queued"], "running")
    registry.transition("awaiting", ["queued"], "running")
    registry.transition("awaiting", ["running"], "awaiting_approval")
    registry.transition("finished", ["queued"], "running")
    registry.transition("finished", ["running"], "finished")
    registry.transition("failed", ["queued"], "failed", "boom")

    assert registry.mark_interrupted() == 2

    states = {n: registry.get(n).run_state for n in
              ("queued", "running", "awaiting", "finished", "failed")}
    assert states == {
        "queued": "interrupted",
        "running": "interrupted",
        "awaiting": "awaiting_approval",
        "finished": "finished",
        "failed": "failed",
    }
    assert registry.get("queued").last_error_code == "process_restarted"
    assert registry.get("failed").last_error_code == "boom"
    assert registry.mark_interrupted() == 0


def test_records_survive_a_new_registry_on_the_same_file(tmp_path):
    path = tmp_path / "r.db"
    SqliteIncidentRegistry(path).create("inc-1", "alice", ["bob"])
    again = SqliteIncidentRegistry(path)
    assert again.get("inc-1").approvers == ("bob",)
    assert again.count() == 1


def test_the_same_id_created_from_many_threads_succeeds_once(registry):
    start = threading.Barrier(8)
    results = []
    lock = threading.Lock()

    def attempt(n):
        start.wait()
        try:
            registry.create("inc-1", f"user-{n}", [])
            outcome = "created"
        except DuplicateIncident:
            outcome = "duplicate"
        with lock:
            results.append(outcome)

    threads = [threading.Thread(target=attempt, args=(n,)) for n in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(results) == ["created"] + ["duplicate"] * 7
    assert registry.count() == 1


def test_only_one_of_many_racing_transitions_wins(registry):
    registry.create("inc-1", "alice", [])
    start = threading.Barrier(8)
    wins = []
    lock = threading.Lock()

    def attempt():
        start.wait()
        won = registry.transition("inc-1", ["queued"], "running")
        with lock:
            wins.append(won)

    threads = [threading.Thread(target=attempt) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert wins.count(True) == 1
    assert registry.get("inc-1").run_state == "running"


def test_the_table_has_no_state_check_so_new_states_need_no_migration(tmp_path):
    path = tmp_path / "r.db"
    SqliteIncidentRegistry(path)
    with sqlite3.connect(path) as connection:
        sql = connection.execute(
            "SELECT sql FROM sqlite_master WHERE name = 'incidents'"
        ).fetchone()[0]
    assert "CHECK" not in sql.upper()


# ---- listing what a principal is involved in ----


def test_list_involving_returns_created_and_assigned_incidents_newest_first(tmp_path):
    from datetime import datetime, timedelta, timezone

    ticks = iter(datetime(2026, 12, 1, tzinfo=timezone.utc) + timedelta(minutes=n) for n in range(50))
    registry = SqliteIncidentRegistry(tmp_path / "r.db", clock=lambda: next(ticks))
    registry.create("a", "alice", ["bob"])
    registry.create("b", "carol", ["alice"])
    registry.create("c", "dave", ["bob"])
    registry.create("d", "alice", [])

    assert [r.incident_id for r in registry.list_involving("alice")] == ["d", "b", "a"]
    assert [r.incident_id for r in registry.list_involving("bob")] == ["c", "a"]
    assert [r.incident_id for r in registry.list_involving("carol")] == ["b"]
    assert registry.list_involving("nobody") == []


def test_list_involving_honours_the_limit(registry):
    for n in range(5):
        registry.create(f"inc-{n}", "alice", [])
    assert len(registry.list_involving("alice", limit=2)) == 2
    assert len(registry.list_involving("alice", limit=500)) == 5


@pytest.mark.parametrize("limit", [0, -1, 501, True, "5", None, 1.5])
def test_list_involving_refuses_a_bad_limit(registry, limit):
    with pytest.raises(ValueError):
        registry.list_involving("alice", limit=limit)


def test_a_substring_of_an_approver_id_is_not_involvement(registry):
    registry.create("inc-1", "alice", ["bobby"])
    assert registry.list_involving("bob") == []
    assert registry.list_involving("bobby")[0].incident_id == "inc-1"


def test_list_involving_treats_the_principal_as_text(registry):
    registry.create("inc-1", "alice", ["bob"])
    assert registry.list_involving("x' OR '1'='1") == []
    assert registry.list_involving('%') == []


# ---- the decision claim ----


def waiting(registry, name="inc-1"):
    registry.create(name, "alice", ["bob"])
    registry.transition(name, ["queued"], "running")
    registry.transition(name, ["running"], "awaiting_approval")


def test_a_decision_claims_a_waiting_incident_and_settles_it_every_legal_way(registry):
    for new, code in (("awaiting_approval", None), ("finished", None),
                      ("failed", "decision_error"), ("interrupted", "decision_in_flight")):
        waiting(registry, f"to-{new}")
        assert registry.transition(f"to-{new}", ["awaiting_approval"], "deciding")
        assert registry.get(f"to-{new}").run_state == "deciding"
        assert registry.transition(f"to-{new}", ["deciding"], new, code)
        assert registry.get(f"to-{new}").run_state == new


@pytest.mark.parametrize("state", ["queued", "running", "finished", "failed", "interrupted"])
def test_only_a_waiting_incident_can_be_claimed(registry, state):
    registry.create("inc-1", "alice", [])
    path = {
        "queued": [],
        "running": [("queued", "running")],
        "finished": [("queued", "running"), ("running", "finished")],
        "failed": [("queued", "failed")],
        "interrupted": [("queued", "interrupted")],
    }[state]
    for old, new in path:
        assert registry.transition("inc-1", [old], new, "x_y" if new in ("failed", "interrupted") else None)
    with pytest.raises(ValueError):
        registry.transition("inc-1", [state], "deciding")


@pytest.mark.parametrize("new", ["running", "queued", "deciding"])
def test_a_deciding_incident_has_only_the_settling_moves(registry, new):
    waiting(registry)
    registry.transition("inc-1", ["awaiting_approval"], "deciding")
    with pytest.raises(ValueError):
        registry.transition("inc-1", ["deciding"], new)


def test_a_second_claim_on_a_claimed_incident_is_refused_not_an_error(registry):
    waiting(registry)
    assert registry.transition("inc-1", ["awaiting_approval"], "deciding") is True
    assert registry.transition("inc-1", ["awaiting_approval"], "deciding") is False
    assert registry.get("inc-1").run_state == "deciding"


@pytest.mark.parametrize("round_number", range(6))
def test_only_one_of_many_simultaneous_claims_wins(registry, round_number):
    waiting(registry)
    start = threading.Barrier(12)
    wins = []
    lock = threading.Lock()

    def claim():
        start.wait()
        won = registry.transition("inc-1", ["awaiting_approval"], "deciding")
        with lock:
            wins.append(won)

    threads = [threading.Thread(target=claim) for _ in range(12)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert wins.count(True) == 1 and wins.count(False) == 11


def test_a_restart_does_not_touch_an_incident_being_decided(registry):
    waiting(registry)
    registry.transition("inc-1", ["awaiting_approval"], "deciding")
    assert registry.mark_interrupted() == 0
    assert registry.get("inc-1").run_state == "deciding"


def test_list_in_state_returns_only_that_state_oldest_first(tmp_path):
    from datetime import datetime, timedelta, timezone

    ticks = iter(datetime(2026, 12, 1, tzinfo=timezone.utc) + timedelta(minutes=n) for n in range(50))
    registry = SqliteIncidentRegistry(tmp_path / "r.db", clock=lambda: next(ticks))
    for name in ("a", "b", "c"):
        waiting(registry, name)
    registry.transition("a", ["awaiting_approval"], "deciding")
    registry.transition("c", ["awaiting_approval"], "deciding")
    assert [r.incident_id for r in registry.list_in_state("deciding")] == ["a", "c"]
    assert [r.incident_id for r in registry.list_in_state("awaiting_approval")] == ["b"]
    assert registry.list_in_state("finished") == []


@pytest.mark.parametrize("state", ["", "done", "DECIDING", None])
def test_list_in_state_refuses_an_unknown_state(registry, state):
    with pytest.raises(ValueError):
        registry.list_in_state(state)
