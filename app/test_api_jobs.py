import logging

import pytest

from app.api import jobs
from app.api.graph_session import initialize_checkpoint_db, read_state
from app.api.jobs import run_incident
from app.api.registry import SqliteIncidentRegistry
from app.state.models import Finding
from app.test_supervisor_graph import (
    FakeInvestigator,
    crash_loop_finding,
    make_incident,
    signalled,
)


@pytest.fixture
def db_path(tmp_path):
    path = str(tmp_path / "c.sqlite")
    initialize_checkpoint_db(path)
    return path


@pytest.fixture
def registry(tmp_path):
    registry = SqliteIncidentRegistry(tmp_path / "r.db")
    registry.create("inc-001", "alice", ["bob"])
    return registry


def run(db_path, registry, investigator):
    run_incident(db_path, {"kubernetes": investigator}, registry, make_incident())


def test_a_run_that_needs_a_decision_ends_awaiting_approval(db_path, registry):
    run(db_path, registry, FakeInvestigator(crash_loop_finding()))
    assert registry.get("inc-001").run_state == "awaiting_approval"
    values, pending = read_state(db_path, {"kubernetes": None}, "inc-001")
    assert pending["attempt"] == 1


def test_a_run_with_nothing_to_approve_ends_finished(db_path, registry):
    run(db_path, registry, FakeInvestigator(signalled("kubernetes")))
    assert registry.get("inc-001").run_state == "finished"
    values, _ = read_state(db_path, {"kubernetes": None}, "inc-001")
    assert values["report"].outcome == "no_action_proposed"


def test_insufficient_evidence_is_a_finished_run_whose_report_says_it_failed(db_path, registry):
    weak = Finding(agent_name="kubernetes", summary="Pod status unavailable")
    run(db_path, registry, FakeInvestigator(weak))
    # The run itself completed; the report carries the outcome.
    assert registry.get("inc-001").run_state == "finished"
    values, _ = read_state(db_path, {"kubernetes": None}, "inc-001")
    assert values["report"].outcome == "investigation_failed"


def test_a_specialist_failure_is_contained_and_the_run_still_finishes(db_path, registry):
    run(db_path, registry, FakeInvestigator(error=RuntimeError("boom")))
    assert registry.get("inc-001").run_state == "finished"
    values, _ = read_state(db_path, {"kubernetes": None}, "inc-001")
    assert values["report"].outcome == "investigation_failed"


def test_a_crash_is_recorded_as_failed_with_a_fixed_code_and_logged(
    db_path, registry, monkeypatch, caplog
):
    def broken(*args, **kwargs):
        raise RuntimeError("disk gone at /srv/secret/path")

    monkeypatch.setattr(jobs, "graph_session", broken)
    with caplog.at_level(logging.ERROR, logger="app.api"):
        run(db_path, registry, FakeInvestigator(crash_loop_finding()))

    record = registry.get("inc-001")
    assert record.run_state == "failed"
    assert record.last_error_code == "run_error"
    assert "/srv/secret/path" not in repr(record)
    assert "/srv/secret/path" in caplog.text
    assert "inc-001" in caplog.text


@pytest.mark.parametrize("state", ["failed", "interrupted"])
def test_nothing_runs_for_an_incident_that_is_no_longer_queued(db_path, registry, state):
    registry.transition("inc-001", ["queued"], state, "process_restarted" if state == "interrupted" else "x_y")
    investigator = FakeInvestigator(crash_loop_finding())
    run(db_path, registry, investigator)
    assert investigator.calls == 0
    assert registry.get("inc-001").run_state == state


def test_a_run_never_overwrites_a_state_set_while_it_was_running(db_path, registry):
    def interrupted_midway(incident):
        registry.mark_interrupted()
        return crash_loop_finding()

    run(db_path, registry, interrupted_midway)
    # The run finished its work but the registry had already moved on.
    assert registry.get("inc-001").run_state == "interrupted"


def test_the_incident_is_never_run_twice(db_path, registry):
    investigator = FakeInvestigator(crash_loop_finding())
    run(db_path, registry, investigator)
    run(db_path, registry, investigator)
    assert investigator.calls == 1
