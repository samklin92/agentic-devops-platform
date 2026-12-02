import logging
from types import SimpleNamespace

import pytest
from langgraph.types import Command

import app.supervisor.graph as graph_module
from app.api import reconcile
from app.api.graph_session import (
    graph_session,
    initialize_checkpoint_db,
    invoke_graph,
    thread_config,
)
from app.api.reconcile import (
    Verdict,
    classify_checkpoint,
    read_verdict,
    reconcile_deciding,
    settle,
)
from app.api.registry import SqliteIncidentRegistry
from app.state.graph_state import new_platform_state
from app.test_supervisor_graph import FakeInvestigator, crash_loop_finding, make_incident

INVESTIGATORS = {"kubernetes": FakeInvestigator(crash_loop_finding())}


@pytest.fixture
def db_path(tmp_path):
    path = str(tmp_path / "c.sqlite")
    initialize_checkpoint_db(path)
    return path


@pytest.fixture
def registry(tmp_path):
    return SqliteIncidentRegistry(tmp_path / "r.db")


def pause(db_path, incident_id="inc-001"):
    with graph_session(db_path, INVESTIGATORS) as graph:
        invoke_graph(graph, new_platform_state(make_incident(incident_id=incident_id)), incident_id)
        return graph.get_state(thread_config(incident_id)).values["proposed_action"].action_id


def approve(db_path, incident_id, action_id):
    with graph_session(db_path, INVESTIGATORS) as graph:
        invoke_graph(graph, Command(resume={"approved": True, "decided_by": "bob",
                                            "action_id": action_id}), incident_id)


def snapshot_of(db_path, incident_id="inc-001"):
    with graph_session(db_path, INVESTIGATORS) as graph:
        return graph.get_state(thread_config(incident_id))


def deciding(registry, incident_id="inc-001"):
    registry.create(incident_id, "alice", ["bob"])
    registry.transition(incident_id, ["queued"], "running")
    registry.transition(incident_id, ["running"], "awaiting_approval")
    assert registry.transition(incident_id, ["awaiting_approval"], "deciding")


# ---- the classifier on real checkpoints ----


def test_a_checkpoint_waiting_at_the_approval_step_is_waiting(db_path):
    pause(db_path)
    assert classify_checkpoint(snapshot_of(db_path)) == Verdict("awaiting_approval")


def test_a_completed_run_is_finished(db_path):
    approve(db_path, "inc-001", pause(db_path))
    assert classify_checkpoint(snapshot_of(db_path)) == Verdict("finished")


def test_a_checkpoint_that_does_not_exist_is_for_a_human(db_path):
    assert classify_checkpoint(snapshot_of(db_path, "never-ran")) == Verdict(
        "interrupted", "checkpoint_missing")


def test_an_approval_accepted_with_its_execution_pending_is_for_a_human(db_path, monkeypatch):
    action_id = pause(db_path)

    def dies(**kwargs):
        raise RuntimeError("the process died here")

    monkeypatch.setattr(graph_module, "ExecutionRecord", dies)
    with pytest.raises(RuntimeError):
        approve(db_path, "inc-001", action_id)
    monkeypatch.undo()

    snapshot = snapshot_of(db_path)
    assert snapshot.next == ("execute",)
    assert snapshot.values["approval"].status == "approved"
    assert snapshot.values["execution"] is None
    assert classify_checkpoint(snapshot) == Verdict("interrupted", "decision_in_flight")


# ---- the classifier on checkpoints that should not exist ----


def fake(values, next_nodes=(), interrupts=False):
    tasks = [SimpleNamespace(interrupts=[SimpleNamespace(value={})] if interrupts else [])]
    return SimpleNamespace(values=values, next=tuple(next_nodes), tasks=tasks)


CLEAN = {"proposed_action": object(), "approval": None, "execution": None, "report": None}


@pytest.mark.parametrize(
    "snapshot",
    [
        fake({}),
        fake({}, ("approval",), True),
    ],
)
def test_an_empty_state_is_missing_whatever_else_it_claims(snapshot):
    assert classify_checkpoint(snapshot) == Verdict("interrupted", "checkpoint_missing")


@pytest.mark.parametrize(
    "overrides",
    [
        {"approval": object()},
        {"execution": object()},
        {"report": object()},
        {"proposed_action": None},
    ],
)
def test_waiting_with_anything_already_decided_executed_or_reported_is_inconsistent(overrides):
    snapshot = fake({**CLEAN, **overrides}, ("approval",), True)
    assert classify_checkpoint(snapshot) == Verdict("interrupted", "checkpoint_inconsistent")


def test_a_completed_run_without_a_report_is_inconsistent():
    assert classify_checkpoint(fake({**CLEAN, "report": None}, ())) == Verdict(
        "interrupted", "checkpoint_inconsistent")


def test_paused_at_the_approval_node_without_a_request_is_not_waiting():
    # next says approval, but nothing is actually asking for a decision.
    assert classify_checkpoint(fake(CLEAN, ("approval",), interrupts=False)).kind == "interrupted"


@pytest.mark.parametrize("next_nodes", [("execute",), ("report",), ("route",), ("approval", "x")])
def test_paused_anywhere_else_is_in_flight(next_nodes):
    assert classify_checkpoint(fake({**CLEAN, "approval": object()}, next_nodes)) == Verdict(
        "interrupted", "decision_in_flight")


# ---- reading and settling ----


def test_an_unreadable_checkpoint_is_for_a_human_and_is_logged(db_path, monkeypatch, caplog):
    def broken(*args, **kwargs):
        raise OSError("disk on fire at /srv/data")

    monkeypatch.setattr(reconcile, "graph_session", broken)
    with caplog.at_level(logging.ERROR, logger="app.api"):
        verdict = read_verdict(db_path, INVESTIGATORS, "inc-001")
    assert verdict == Verdict("interrupted", "checkpoint_unreadable")
    assert "/srv/data" in caplog.text


def test_settle_moves_only_a_deciding_incident(registry):
    deciding(registry)
    assert settle(registry, "inc-001", Verdict("interrupted", "decision_in_flight"))
    record = registry.get("inc-001")
    assert (record.run_state, record.last_error_code) == ("interrupted", "decision_in_flight")
    assert not settle(registry, "inc-001", Verdict("finished"))
    assert registry.get("inc-001").run_state == "interrupted"


def test_a_code_is_only_recorded_for_an_interrupted_verdict(registry):
    deciding(registry)
    assert settle(registry, "inc-001", Verdict("awaiting_approval", "ignored"))
    assert registry.get("inc-001").last_error_code is None


# ---- reconciling a restart ----


def test_a_decision_in_flight_that_never_took_effect_goes_back_to_waiting(db_path, registry, caplog):
    pause(db_path)
    deciding(registry)
    with caplog.at_level(logging.WARNING, logger="app.api"):
        counts = reconcile_deciding(registry, db_path, INVESTIGATORS)
    assert counts == {"awaiting_approval": 1, "finished": 0, "interrupted": 0}
    assert registry.get("inc-001").run_state == "awaiting_approval"
    assert "must be submitted again" in caplog.text


def test_a_decision_that_completed_before_the_restart_is_finished(db_path, registry):
    approve(db_path, "inc-001", pause(db_path))
    deciding(registry)
    assert reconcile_deciding(registry, db_path, INVESTIGATORS)["finished"] == 1
    assert registry.get("inc-001").run_state == "finished"


def test_an_approved_but_unexecuted_decision_is_never_continued(db_path, registry, monkeypatch, caplog):
    action_id = pause(db_path)
    monkeypatch.setattr(graph_module, "ExecutionRecord", lambda **k: (_ for _ in ()).throw(RuntimeError("died")))
    with pytest.raises(RuntimeError):
        approve(db_path, "inc-001", action_id)
    monkeypatch.undo()
    deciding(registry)

    with caplog.at_level(logging.ERROR, logger="app.api"):
        counts = reconcile_deciding(registry, db_path, INVESTIGATORS)

    assert counts["interrupted"] == 1
    record = registry.get("inc-001")
    assert (record.run_state, record.last_error_code) == ("interrupted", "decision_in_flight")
    assert "needs human review" in caplog.text
    # Nothing ran: the action is still not executed and no decision was replayed.
    snapshot = snapshot_of(db_path)
    assert snapshot.values["execution"] is None
    assert snapshot.next == ("execute",)


def test_a_missing_checkpoint_fails_closed(db_path, registry):
    deciding(registry)  # the registry says deciding; there is no checkpoint at all
    assert reconcile_deciding(registry, db_path, INVESTIGATORS)["interrupted"] == 1
    assert registry.get("inc-001").last_error_code == "checkpoint_missing"


def test_an_unreadable_checkpoint_fails_closed_at_restart(db_path, registry, monkeypatch):
    pause(db_path)
    deciding(registry)
    monkeypatch.setattr(reconcile, "graph_session",
                        lambda *a, **k: (_ for _ in ()).throw(OSError("nope")))
    assert reconcile_deciding(registry, db_path, INVESTIGATORS)["interrupted"] == 1
    assert registry.get("inc-001").last_error_code == "checkpoint_unreadable"


def test_only_deciding_incidents_are_touched(db_path, registry):
    pause(db_path, "waiting")
    registry.create("waiting", "alice", ["bob"])
    registry.transition("waiting", ["queued"], "running")
    registry.transition("waiting", ["running"], "awaiting_approval")
    registry.create("done", "alice", ["bob"])
    registry.transition("done", ["queued"], "failed", "run_error")
    assert reconcile_deciding(registry, db_path, INVESTIGATORS) == {
        "awaiting_approval": 0, "finished": 0, "interrupted": 0}
    assert registry.get("waiting").run_state == "awaiting_approval"
    assert registry.get("done").run_state == "failed"


def test_each_deciding_incident_is_settled_from_its_own_checkpoint(db_path, registry):
    pause(db_path, "a")
    approve(db_path, "b", pause(db_path, "b"))
    for name in ("a", "b", "c"):
        deciding(registry, name)
    counts = reconcile_deciding(registry, db_path, INVESTIGATORS)
    assert counts == {"awaiting_approval": 1, "finished": 1, "interrupted": 1}
    assert [registry.get(n).run_state for n in "abc"] == ["awaiting_approval", "finished", "interrupted"]


def test_reconciling_twice_changes_nothing_the_second_time(db_path, registry):
    pause(db_path)
    deciding(registry)
    reconcile_deciding(registry, db_path, INVESTIGATORS)
    assert reconcile_deciding(registry, db_path, INVESTIGATORS) == {
        "awaiting_approval": 0, "finished": 0, "interrupted": 0}
