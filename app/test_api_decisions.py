import logging

import pytest

import app.supervisor.graph as graph_module
from app.api import decisions
from app.api.decisions import ALLOWED_KEYS, apply_decision, build_payload
from app.api.graph_session import graph_session, initialize_checkpoint_db, invoke_graph, thread_config
from app.api.registry import SqliteIncidentRegistry
from app.state.graph_state import new_platform_state
from app.test_supervisor_graph import FakeInvestigator, crash_loop_finding, make_incident
from langgraph.types import Command

INVESTIGATORS = {"kubernetes": FakeInvestigator(crash_loop_finding())}


@pytest.fixture
def db_path(tmp_path):
    path = str(tmp_path / "c.sqlite")
    initialize_checkpoint_db(path)
    return path


@pytest.fixture
def registry(tmp_path):
    return SqliteIncidentRegistry(tmp_path / "r.db")


def waiting(db_path, registry, incident_id="inc-001"):
    """An incident paused for approval and claimed for deciding."""
    with graph_session(db_path, INVESTIGATORS) as graph:
        invoke_graph(graph, new_platform_state(make_incident(incident_id=incident_id)), incident_id)
        action_id = graph.get_state(thread_config(incident_id)).values["proposed_action"].action_id
    registry.create(incident_id, "alice", ["bob"])
    registry.transition(incident_id, ["queued"], "running")
    registry.transition(incident_id, ["running"], "awaiting_approval")
    assert registry.transition(incident_id, ["awaiting_approval"], "deciding")
    return action_id


def decide(db_path, registry, action_id, who="bob", incident_id="inc-001", **body):
    body = {"action_id": action_id, **body}
    return apply_decision(db_path, INVESTIGATORS, registry, incident_id, build_payload(body, who))


def saved(db_path, incident_id="inc-001"):
    with graph_session(db_path, INVESTIGATORS) as graph:
        return graph.get_state(thread_config(incident_id))


# ---- the payload ----


def test_only_the_allowed_keys_are_passed_on():
    payload = build_payload({"approved": True, "action_id": "a", "reason": "r",
                             "incident_id": "x", "role": "root"}, "bob")
    assert payload == {"approved": True, "action_id": "a", "reason": "r", "decided_by": "bob"}
    assert ALLOWED_KEYS == {"approved", "action_id", "reason"}


def test_the_decider_is_always_the_authenticated_principal():
    assert build_payload({"approved": True, "decided_by": "mallory"}, "bob")["decided_by"] == "bob"


def test_absent_keys_are_left_out_and_types_are_kept():
    assert build_payload({}, "bob") == {"decided_by": "bob"}
    payload = build_payload({"approved": "yes", "action_id": 7, "reason": ["x"]}, "bob")
    assert payload["approved"] == "yes" and payload["action_id"] == 7 and payload["reason"] == ["x"]


# ---- the outcomes ----


def test_a_valid_approval_is_applied_and_the_incident_finishes(db_path, registry):
    action_id = waiting(db_path, registry)
    result = decide(db_path, registry, action_id, approved=True, reason="ok")
    assert (result.kind, result.run_state, result.outcome) == (
        "applied", "finished", "action_executed_simulated")
    assert registry.get("inc-001").run_state == "finished"
    values = saved(db_path).values
    assert values["approval"].decided_by == "bob"
    events = [e.event for e in values["audit_log"]]
    assert events.count("approval_granted") == 1 and events.count("execution_simulated") == 1


def test_a_valid_rejection_finishes_without_executing(db_path, registry):
    action_id = waiting(db_path, registry)
    result = decide(db_path, registry, action_id, approved=False, reason="wait")
    assert (result.kind, result.run_state, result.outcome) == ("applied", "finished", "action_rejected")
    assert saved(db_path).values["execution"] is None


def test_an_invalid_decision_with_attempts_left_returns_to_waiting(db_path, registry):
    action_id = waiting(db_path, registry)
    result = decide(db_path, registry, action_id, approved="yes")
    assert (result.kind, result.run_state, result.code) == (
        "rejected", "awaiting_approval", "approved_not_bool")
    assert (result.attempt, result.attempts_remaining) == (1, 4)
    assert registry.get("inc-001").run_state == "awaiting_approval"
    assert saved(db_path).values["approval"] is None


def test_the_recorded_decider_is_the_principal_even_when_the_body_names_another(db_path, registry):
    action_id = waiting(db_path, registry)
    decide(db_path, registry, action_id, who="bob", approved=True, decided_by="mallory")
    assert saved(db_path).values["approval"].decided_by == "bob"


def test_the_fifth_invalid_decision_exhausts_the_approval(db_path, registry):
    action_id = waiting(db_path, registry)
    for number in range(1, 5):
        result = decide(db_path, registry, action_id, approved="yes")
        assert (result.kind, result.attempt, result.attempts_remaining) == ("rejected", number, 5 - number)
        assert registry.transition("inc-001", ["awaiting_approval"], "deciding")
    result = decide(db_path, registry, action_id, approved="yes")
    assert (result.kind, result.run_state, result.attempts_remaining, result.outcome) == (
        "exhausted", "finished", 0, "approval_attempts_exhausted")
    assert registry.get("inc-001").run_state == "finished"
    values = saved(db_path).values
    assert values["approval"] is None and values["execution"] is None


# ---- the checkpoint is checked while the claim is held ----


def test_a_finished_checkpoint_is_not_resumed_and_the_registry_is_repaired(db_path, registry, monkeypatch):
    action_id = waiting(db_path, registry)
    decide(db_path, registry, action_id, approved=True)
    # The registry wrongly says it is waiting again, and a new claim succeeds.
    registry._connect  # noqa: B018 - the registry offers no way back, so go through SQL
    with registry._connect() as connection:
        connection.execute("UPDATE incidents SET run_state = 'deciding'")
    calls = []
    monkeypatch.setattr(decisions, "invoke_graph", lambda *a, **k: calls.append(1))
    result = decide(db_path, registry, action_id, approved=True)
    assert (result.kind, result.run_state) == ("stale", "finished")
    assert calls == []
    assert registry.get("inc-001").run_state == "finished"
    events = [e.event for e in saved(db_path).values["audit_log"]]
    assert events.count("approval_granted") == 1 and events.count("execution_simulated") == 1


def test_a_missing_checkpoint_is_never_resumed(db_path, registry, monkeypatch):
    registry.create("inc-001", "alice", ["bob"])
    registry.transition("inc-001", ["queued"], "running")
    registry.transition("inc-001", ["running"], "awaiting_approval")
    registry.transition("inc-001", ["awaiting_approval"], "deciding")
    calls = []
    monkeypatch.setattr(decisions, "invoke_graph", lambda *a, **k: calls.append(1))
    result = decide(db_path, registry, "any-id", approved=True)
    assert (result.kind, result.run_state, result.code) == ("stale", "interrupted", "checkpoint_missing")
    assert calls == []
    assert registry.get("inc-001").last_error_code == "checkpoint_missing"


def test_an_approval_already_accepted_is_never_replayed(db_path, registry, monkeypatch):
    action_id = waiting(db_path, registry)
    monkeypatch.setattr(graph_module, "ExecutionRecord",
                        lambda **k: (_ for _ in ()).throw(RuntimeError("died in execute")))
    first = decide(db_path, registry, action_id, approved=True)
    monkeypatch.undo()
    # The first attempt died after the approval was saved.
    assert first.kind == "failed" and first.run_state == "interrupted"
    assert registry.get("inc-001").last_error_code == "decision_in_flight"

    # A second decision, even with the registry forced back to deciding, is refused.
    with registry._connect() as connection:
        connection.execute("UPDATE incidents SET run_state = 'deciding'")
    calls = []
    monkeypatch.setattr(decisions, "invoke_graph", lambda *a, **k: calls.append(1))
    second = decide(db_path, registry, action_id, approved=True)
    assert (second.kind, second.run_state, second.code) == ("stale", "interrupted", "decision_in_flight")
    assert calls == []
    values = saved(db_path).values
    events = [e.event for e in values["audit_log"]]
    assert events.count("approval_granted") == 1
    assert events.count("execution_simulated") == 0 and values["execution"] is None


# ---- unexpected failures: the checkpoint decides the state ----


def test_a_failure_that_changed_nothing_allows_a_safe_retry(db_path, registry, monkeypatch, caplog):
    action_id = waiting(db_path, registry)
    real = decisions.invoke_graph

    def breaks(*args, **kwargs):
        raise RuntimeError("database is locked at /srv/secret")

    monkeypatch.setattr(decisions, "invoke_graph", breaks)
    with caplog.at_level(logging.ERROR, logger="app.api"):
        result = decide(db_path, registry, action_id, approved=True)

    assert (result.kind, result.run_state, result.code) == (
        "failed", "awaiting_approval", "decision_error"
    )
    record = registry.get("inc-001")
    assert record.run_state == "awaiting_approval"
    assert record.last_error_code is None
    assert "/srv/secret" not in repr(record) and "/srv/secret" in caplog.text
    assert saved(db_path).values["approval"] is None

    # Once the transient failure is gone, acquire a fresh claim and retry.
    monkeypatch.setattr(decisions, "invoke_graph", real)
    assert registry.transition("inc-001", ["awaiting_approval"], "deciding")
    retry = decide(db_path, registry, action_id, approved=True)

    assert (retry.kind, retry.run_state) == ("applied", "finished")
    assert registry.get("inc-001").run_state == "finished"
    assert saved(db_path).values["approval"].status == "approved"


def test_a_failure_after_the_run_completed_is_settled_as_applied(db_path, registry, monkeypatch):
    action_id = waiting(db_path, registry)
    real = decisions.invoke_graph

    def completes_then_breaks(*args, **kwargs):
        real(*args, **kwargs)
        raise RuntimeError("connection reset after the work was done")

    monkeypatch.setattr(decisions, "invoke_graph", completes_then_breaks)
    result = decide(db_path, registry, action_id, approved=True)
    assert (result.kind, result.run_state) == ("applied", "finished")
    assert registry.get("inc-001").run_state == "finished"


def test_a_failure_in_the_middle_of_the_action_ends_interrupted_for_a_human(db_path, registry, monkeypatch):
    action_id = waiting(db_path, registry)
    monkeypatch.setattr(graph_module, "ExecutionRecord",
                        lambda **k: (_ for _ in ()).throw(RuntimeError("died")))
    result = decide(db_path, registry, action_id, approved=True)
    assert (result.kind, result.run_state, result.code) == ("failed", "interrupted", "decision_in_flight")


def test_a_failure_with_an_unreadable_checkpoint_ends_interrupted(db_path, registry, monkeypatch):
    action_id = waiting(db_path, registry)
    monkeypatch.setattr(decisions, "invoke_graph", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    from app.api.reconcile import Verdict
    monkeypatch.setattr(decisions, "read_verdict", lambda *a, **k: Verdict("interrupted", "checkpoint_unreadable"))
    result = decide(db_path, registry, action_id, approved=True)
    assert (result.kind, result.run_state, result.code) == ("failed", "interrupted", "checkpoint_unreadable")


def test_settling_an_incident_that_moved_on_is_logged_not_fatal(db_path, registry, caplog):
    action_id = waiting(db_path, registry)
    real = decisions.invoke_graph

    def moved_on(graph, graph_input, incident_id):
        registry.transition(incident_id, ["deciding"], "interrupted", "process_restarted")
        return real(graph, graph_input, incident_id)

    with caplog.at_level(logging.WARNING, logger="app.api"):
        from unittest import mock
        with mock.patch.object(decisions, "invoke_graph", moved_on):
            result = decide(db_path, registry, action_id, approved=True)
    assert result.kind == "applied"
    assert "no longer deciding" in caplog.text
    assert registry.get("inc-001").run_state == "interrupted"


# ---- a failure inside the approval step must not leave a decision to be replayed ----


def failing_approval_step(monkeypatch):
    monkeypatch.setattr(graph_module, "parse_decision",
                        lambda raw, pending: (_ for _ in ()).throw(RuntimeError("failed in the step")))


@pytest.mark.parametrize(
    "first, second",
    [
        (("bob", {"approved": True}), ("carol", {"approved": False})),
        (("bob", {"approved": True}), ("carol", {"approved": "yes"})),
        (("bob", {"approved": False}), ("carol", {"approved": True})),
    ],
)
def test_a_decision_that_failed_inside_the_step_is_never_applied_in_place_of_the_next(
    db_path, registry, monkeypatch, first, second
):
    action_id = waiting(db_path, registry)
    failing_approval_step(monkeypatch)
    result = decide(db_path, registry, action_id, who=first[0], **first[1])
    monkeypatch.undo()

    # Not waiting any more: the framework holds the first decision.
    assert (result.kind, result.run_state, result.code) == ("failed", "interrupted", "resume_pending")
    record = registry.get("inc-001")
    assert (record.run_state, record.last_error_code) == ("interrupted", "resume_pending")

    # The claim cannot be taken again, so no second decision can reach the graph.
    assert not registry.transition("inc-001", ["awaiting_approval"], "deciding")
    values = saved(db_path).values
    assert values["approval"] is None and values["execution"] is None
    events = [e.event for e in values["audit_log"]]
    assert events.count("approval_granted") == 0 and events.count("approval_rejected") == 0
    assert events.count("execution_simulated") == 0


def test_a_stale_registry_cannot_get_a_second_decision_past_a_stored_one(db_path, registry, monkeypatch):
    """Even if the registry wrongly allowed a new claim, the checkpoint check refuses it."""
    action_id = waiting(db_path, registry)
    failing_approval_step(monkeypatch)
    decide(db_path, registry, action_id, who="bob", approved=True)
    monkeypatch.undo()
    with registry._connect() as connection:
        connection.execute("UPDATE incidents SET run_state = 'deciding'")
    calls = []
    monkeypatch.setattr(decisions, "invoke_graph", lambda *a, **k: calls.append(1))

    second = decide(db_path, registry, action_id, who="carol", approved=False)

    assert (second.kind, second.run_state, second.code) == ("stale", "interrupted", "resume_pending")
    assert calls == []
    assert saved(db_path).values["approval"] is None


def test_a_failure_before_anything_was_stored_is_still_safely_retryable(db_path, registry, monkeypatch):
    """Retry stays possible when the evidence shows nothing was stored at all."""
    action_id = waiting(db_path, registry)
    real = decisions.invoke_graph
    monkeypatch.setattr(decisions, "invoke_graph",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("could not even start")))
    first = decide(db_path, registry, action_id, who="bob", approved=True)
    assert (first.kind, first.run_state) == ("failed", "awaiting_approval")
    monkeypatch.setattr(decisions, "invoke_graph", real)

    assert registry.transition("inc-001", ["awaiting_approval"], "deciding")
    second = decide(db_path, registry, action_id, who="carol", approved=False)

    # The second decision is the one that is recorded.
    assert (second.kind, second.run_state, second.outcome) == ("applied", "finished", "action_rejected")
    approval = saved(db_path).values["approval"]
    assert (approval.status, approval.decided_by) == ("rejected", "carol")
