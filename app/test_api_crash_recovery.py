"""A process killed in the middle of a decision, then a restart and a replay.

The child process applies a real decision through the production code and is
killed (os._exit) inside the execute step, after the approval was accepted.
The parent then restarts the application and tries to replay the approval.
It must never run twice, and never run unattended.
"""

import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.api.graph_session import graph_session, thread_config
from app.test_api_support import (
    HeaderAuthenticator,
    as_user,
    create_body,
    make_app,
    make_client,
    make_settings,
    shutdown,
    wait_for,
)
from app.api.main import create_app
from app.test_supervisor_graph import FakeInvestigator, crash_loop_finding

# Every test here starts subprocesses or servers: see docs/testing.md.
pytestmark = pytest.mark.slow

REPO = Path(__file__).resolve().parent.parent
INVESTIGATORS = {"kubernetes": FakeInvestigator(crash_loop_finding())}


KILL_IN_EXECUTE = "G.ExecutionRecord = lambda **kwargs: os._exit(3)      # killed inside the execute step"
KILL_IN_APPROVAL = "G.parse_decision = lambda raw, pending: os._exit(3)   # killed inside the approval step"


def kill_during_the_decision(tmp_path, incident_id, action_id, kill=KILL_IN_EXECUTE):
    """Run the production decision code in a child that dies inside a step."""
    script = textwrap.dedent(f"""
        import os, sys
        sys.path.insert(0, {str(REPO)!r})
        import app.supervisor.graph as G
        from app.api.decisions import apply_decision, build_payload
        from app.api.registry import SqliteIncidentRegistry
        {kill}
        registry = SqliteIncidentRegistry({str(tmp_path / "registry.sqlite")!r})
        assert registry.transition({incident_id!r}, ["awaiting_approval"], "deciding")
        apply_decision(
            {str(tmp_path / "checkpoints.sqlite")!r}, {{"kubernetes": lambda incident: None}},
            registry, {incident_id!r},
            build_payload({{"approved": True, "action_id": {action_id!r}}}, "bob"),
        )
        os._exit(0)   # only reached if the process was not killed
    """)
    env = {**os.environ, "PYTHONPATH": str(REPO)}
    return subprocess.run([sys.executable, "-c", script], env=env, cwd=REPO).returncode


def approval_step_kill_case(tmp_path):
    app = make_app(tmp_path)
    client = make_client(app)
    incident_id = client.post("/incidents", json=create_body(approvers=["bob", "carol"]),
                              headers=as_user("alice")).json()["incident_id"]
    action_id = wait_for(client, "alice", incident_id, {"awaiting_approval"})["proposed_action"]["action_id"]
    shutdown(app)
    assert kill_during_the_decision(tmp_path, incident_id, action_id, KILL_IN_APPROVAL) == 3
    return incident_id, action_id


@pytest.fixture
def crashed(tmp_path):
    """An incident whose decision was accepted and then the process was killed."""
    app = make_app(tmp_path)
    client = make_client(app)
    incident_id = client.post("/incidents", json=create_body(approvers=["bob"]),
                              headers=as_user("alice")).json()["incident_id"]
    view = wait_for(client, "alice", incident_id, {"awaiting_approval"})
    action_id = view["proposed_action"]["action_id"]
    shutdown(app)

    assert kill_during_the_decision(tmp_path, incident_id, action_id) == 3
    return tmp_path, incident_id, action_id


def checkpoint(tmp_path, incident_id):
    with graph_session(str(tmp_path / "checkpoints.sqlite"), INVESTIGATORS) as graph:
        return graph.get_state(thread_config(incident_id))


def restart(tmp_path):
    return create_app(make_settings(tmp_path), investigators=INVESTIGATORS,
                      authenticator=HeaderAuthenticator())


def audit_events(snapshot):
    return [e.event for e in snapshot.values["audit_log"]]


def test_the_checkpoint_after_the_kill_says_the_approval_was_accepted(crashed):
    tmp_path, incident_id, _ = crashed
    snapshot = checkpoint(tmp_path, incident_id)
    assert snapshot.next == ("execute",)
    assert snapshot.values["approval"].status == "approved"
    assert snapshot.values["execution"] is None
    assert audit_events(snapshot).count("approval_granted") == 1


def test_a_restart_hands_the_incident_to_a_human_and_runs_nothing(crashed):
    tmp_path, incident_id, _ = crashed
    app = restart(tmp_path)
    try:
        assert app.state.registry.get(incident_id).run_state == "deciding"
        with TestClient(app, raise_server_exceptions=False) as client:
            record = app.state.registry.get(incident_id)
            assert (record.run_state, record.last_error_code) == ("interrupted", "decision_in_flight")
            view = client.get(f"/incidents/{incident_id}", headers=as_user("alice")).json()
            assert view["run_state"] == "interrupted"
    finally:
        app.state.runner.shutdown()
    snapshot = checkpoint(tmp_path, incident_id)
    assert snapshot.values["execution"] is None
    assert snapshot.next == ("execute",)


def test_the_approval_cannot_be_replayed_after_the_restart(crashed):
    tmp_path, incident_id, action_id = crashed
    app = restart(tmp_path)
    try:
        with TestClient(app, raise_server_exceptions=False) as client:
            for user in ("bob", "carol"):
                response = client.post(
                    f"/incidents/{incident_id}/decision",
                    json={"approved": True, "action_id": action_id}, headers=as_user(user))
                assert response.status_code in (404, 409), response.text
            bob = client.post(f"/incidents/{incident_id}/decision",
                              json={"approved": True, "action_id": action_id}, headers=as_user("bob"))
            assert bob.status_code == 409
            assert bob.json()["error"]["code"] == "not_awaiting_approval"
    finally:
        app.state.runner.shutdown()
    snapshot = checkpoint(tmp_path, incident_id)
    events = audit_events(snapshot)
    assert events.count("approval_granted") == 1
    assert events.count("execution_simulated") == 0 and snapshot.values["execution"] is None


def test_even_a_registry_that_wrongly_says_waiting_cannot_replay_the_approval(crashed):
    """The checkpoint is checked under the claim, so a stale registry is not enough."""
    tmp_path, incident_id, action_id = crashed
    app = restart(tmp_path)
    try:
        with TestClient(app, raise_server_exceptions=False) as client:
            with app.state.registry._connect() as connection:
                connection.execute("UPDATE incidents SET run_state = 'awaiting_approval'")
            response = client.post(
                f"/incidents/{incident_id}/decision",
                json={"approved": True, "action_id": action_id}, headers=as_user("bob"))
            assert response.status_code == 409
            assert response.json()["error"]["code"] == "not_awaiting_approval"
            record = app.state.registry.get(incident_id)
            assert (record.run_state, record.last_error_code) == ("interrupted", "decision_in_flight")
    finally:
        app.state.runner.shutdown()
    snapshot = checkpoint(tmp_path, incident_id)
    events = audit_events(snapshot)
    assert events.count("approval_granted") == 1
    assert events.count("execution_simulated") == 0 and snapshot.values["execution"] is None
    assert snapshot.next == ("execute",)


def test_a_kill_inside_the_approval_step_can_never_apply_the_wrong_decision(tmp_path):
    """Bob's approval was being applied when the process died; carol then rejects.

    Whatever state the restart settles on, carol's decision is either the one
    recorded or it is refused. Bob's approval must never be applied in its place.
    """
    incident_id, action_id = approval_step_kill_case(tmp_path)
    app = restart(tmp_path)
    try:
        with TestClient(app, raise_server_exceptions=False) as client:
            settled = app.state.registry.get(incident_id).run_state
            assert settled in ("awaiting_approval", "interrupted")
            response = client.post(
                f"/incidents/{incident_id}/decision",
                json={"approved": False, "action_id": action_id}, headers=as_user("carol"))
            if settled == "awaiting_approval":
                assert response.status_code == 200
                approval = response.json()["approval"]
                assert (approval["status"], approval["decided_by"]) == ("rejected", "carol")
            else:
                assert response.status_code == 409
    finally:
        app.state.runner.shutdown()
    snapshot = checkpoint(tmp_path, incident_id)
    assert audit_events(snapshot).count("approval_granted") == 0
    assert audit_events(snapshot).count("execution_simulated") == 0
    assert snapshot.values["execution"] is None
