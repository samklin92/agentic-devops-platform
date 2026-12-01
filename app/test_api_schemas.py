import pytest
from pydantic import ValidationError

from app.api.graph_session import (
    awaiting_approval,
    graph_session,
    initialize_checkpoint_db,
    pending_approval_payload,
    read_state,
    thread_config,
)
from app.api.registry import SqliteIncidentRegistry
from app.api.schemas import (
    CreateIncident,
    FindingView,
    IncidentView,
    build_audit_view,
    build_incident_view,
    summarize,
)
from app.state.graph_state import new_platform_state
from app.state.models import Finding
from app.test_supervisor_graph import FakeInvestigator, crash_loop_finding, make_incident
from langgraph.types import Command


def body(**overrides):
    data = {
        "description": "pod is crashing",
        "environment": "production",
        "approvers": ["bob"],
    }
    data.update(overrides)
    return data


# ---- request model ----


def test_a_minimal_request_is_valid_and_defaults_the_severity():
    model = CreateIncident(**body())
    assert model.severity == "medium"
    assert model.namespace is None and model.service is None


def test_text_is_stripped():
    assert CreateIncident(**body(description="  pod down  ")).description == "pod down"


@pytest.mark.parametrize(
    "override",
    [
        {"description": ""},
        {"description": "   "},
        {"description": "x" * 2001},
        {"severity": "urgent"},
        {"environment": ""},
        {"environment": "e" * 33},
        {"approvers": []},
        {"approvers": ["p%d" % n for n in range(33)]},
        {"approvers": ["has space"]},
        {"approvers": ["x" * 129]},
        {"approvers": [""]},
        {"approvers": "bob"},
    ],
)
def test_out_of_range_input_is_refused(override):
    with pytest.raises(ValidationError):
        CreateIncident(**body(**override))


@pytest.mark.parametrize("field", ["incident_id", "source", "received_at", "created_by", "anything"])
def test_a_field_the_server_owns_cannot_be_supplied(field):
    with pytest.raises(ValidationError) as error:
        CreateIncident(**body(**{field: "x"}))
    assert error.value.errors()[0]["type"] == "extra_forbidden"


@pytest.mark.parametrize(
    "field, good, bad",
    [
        ("namespace", ["production", "a", "a-b", "a" * 63], ["Prod", "a_b", "-a", "a-", "a" * 64, "a.b", ""]),
        ("pod_name", ["inventory-api", "a.b-c", "a" * 253], ["Inventory", "a_b", ".a", "a.", "a" * 254, ""]),
        ("deployment", ["web", "web.v2"], ["Web", "web/v2", "web v2"]),
        ("service", ["payments"], ["Pay ments", "../etc/passwd", "a;b"]),
    ],
)
def test_names_follow_kubernetes_naming_rules(field, good, bad):
    for value in good:
        assert getattr(CreateIncident(**body(**{field: value})), field) == value
    for value in bad:
        with pytest.raises(ValidationError):
            CreateIncident(**body(**{field: value}))


@pytest.mark.parametrize("principal", ["alice", "a.b-c_d", "user@example.com", "svc:ci", "A" * 128])
def test_principal_ids_may_use_a_safe_character_set(principal):
    assert CreateIncident(**body(approvers=[principal])).approvers == [principal]


@pytest.mark.parametrize("principal", ["a b", "a/b", "a;b", "a'b", "<x>", "a\nb"])
def test_other_characters_are_refused_in_principal_ids(principal):
    with pytest.raises(ValidationError):
        CreateIncident(**body(approvers=[principal]))


# ---- views, built from real saved state ----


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


def run_to_pause(db_path, investigators):
    with graph_session(db_path, investigators) as graph:
        graph.invoke(new_platform_state(make_incident()), thread_config("inc-001"))


def decide(db_path, investigators, **decision):
    with graph_session(db_path, investigators) as graph:
        graph.invoke(Command(resume=decision), thread_config("inc-001"))


def test_an_incident_that_saved_nothing_has_an_empty_view(db_path, registry):
    values, pending = read_state(db_path, {"kubernetes": FakeInvestigator(crash_loop_finding())}, "inc-001")
    assert values == {} and pending is None
    view = build_incident_view(registry.get("inc-001"), values, pending)
    assert view.run_state == "queued"
    assert view.created_by == "alice" and view.approvers == ["bob"]
    assert view.description is None and view.status is None
    assert view.findings == [] and view.correlations == []
    assert view.proposed_action is None and view.pending_approval is None
    assert view.approval is None and view.execution is None and view.report is None
    assert view.supervisor_hops == 0 and view.approval_attempts == 0


def test_a_paused_incident_shows_the_proposal_and_the_pending_request(db_path, registry):
    investigators = {"kubernetes": FakeInvestigator(crash_loop_finding())}
    run_to_pause(db_path, investigators)
    values, pending = read_state(db_path, investigators, "inc-001")
    view = build_incident_view(registry.get("inc-001"), values, pending)

    assert view.status == "awaiting_approval"
    assert view.description == make_incident().description
    assert view.routing.selected_agents == ["kubernetes"]
    assert [f.agent_name for f in view.findings] == ["kubernetes"]
    assert view.findings[0].signals == ["crash_loop"]
    assert [e.source_tool for e in view.findings[0].evidence] == ["get_pod_status", "get_pod_events"]
    assert view.proposed_action.action_type == "rollout_restart"
    assert view.pending_approval.action_id == view.proposed_action.action_id
    assert (view.pending_approval.attempt, view.pending_approval.attempts_remaining) == (1, 5)
    assert view.pending_approval.last_rejection is None
    assert view.approval is None and view.execution is None and view.report is None
    assert view.supervisor_hops > 0


def test_a_rejected_attempt_shows_in_the_pending_request(db_path, registry):
    investigators = {"kubernetes": FakeInvestigator(crash_loop_finding())}
    run_to_pause(db_path, investigators)
    decide(db_path, investigators, approved="yes", decided_by="bob")
    values, pending = read_state(db_path, investigators, "inc-001")
    view = build_incident_view(registry.get("inc-001"), values, pending)
    assert view.pending_approval.attempt == 2
    assert view.pending_approval.attempts_remaining == 4
    assert view.pending_approval.last_rejection == "approved_not_bool"
    assert view.approval_attempts == 1


def test_a_finished_incident_shows_the_decision_the_execution_and_the_report(db_path, registry):
    investigators = {"kubernetes": FakeInvestigator(crash_loop_finding())}
    run_to_pause(db_path, investigators)
    values, _ = read_state(db_path, investigators, "inc-001")
    action_id = values["proposed_action"].action_id
    decide(db_path, investigators, approved=True, decided_by="bob", action_id=action_id, reason="ok")

    values, pending = read_state(db_path, investigators, "inc-001")
    view = build_incident_view(registry.get("inc-001"), values, pending)
    assert pending is None
    assert view.pending_approval is None
    assert view.approval.status == "approved" and view.approval.decided_by == "bob"
    assert view.execution.simulated is True
    assert view.report.outcome == "action_executed_simulated"
    assert view.report.action_id == action_id
    assert view.status == "completed"


def test_the_audit_view_lists_every_entry_in_order(db_path):
    investigators = {"kubernetes": FakeInvestigator(crash_loop_finding())}
    run_to_pause(db_path, investigators)
    values, _ = read_state(db_path, investigators, "inc-001")
    entries = build_audit_view(values)
    assert [e.event for e in entries] == [e.event for e in values["audit_log"]]
    assert entries[0].actor and entries[0].timestamp is not None
    assert build_audit_view({}) == []


def test_the_views_leave_internals_out(db_path, registry):
    failing = Finding(agent_name="kubernetes", summary="kubernetes investigation failed.",
                      status="failed", error_message="/srv/app password=hunter2 traceback")
    investigators = {"kubernetes": FakeInvestigator(failing)}
    run_to_pause(db_path, investigators)
    values, pending = read_state(db_path, investigators, "inc-001")
    view = build_incident_view(registry.get("inc-001"), values, pending)
    dumped = view.model_dump_json()
    assert "hunter2" not in dumped and "/srv/app" not in dumped
    assert "error_message" not in FindingView.model_fields
    for internal in ("limits", "usage", "agent_call_counts", "last_decision_rejection"):
        assert internal not in IncidentView.model_fields


def test_a_summary_has_no_graph_fields(registry):
    summary = summarize(registry.get("inc-001"))
    assert set(summary.model_dump()) == {
        "incident_id", "run_state", "created_by", "approvers",
        "created_at", "updated_at", "last_error_code",
    }


# ---- snapshot helpers ----


def test_awaiting_approval_is_true_only_at_the_pause(db_path):
    investigators = {"kubernetes": FakeInvestigator(crash_loop_finding())}
    with graph_session(db_path, investigators) as graph:
        assert not awaiting_approval(graph.get_state(thread_config("inc-001")))
        graph.invoke(new_platform_state(make_incident()), thread_config("inc-001"))
        paused = graph.get_state(thread_config("inc-001"))
        assert awaiting_approval(paused)
        assert pending_approval_payload(paused)["attempt"] == 1
    action_id = paused.values["proposed_action"].action_id
    decide(db_path, investigators, approved=False, decided_by="bob", action_id=action_id)
    with graph_session(db_path, investigators) as graph:
        done = graph.get_state(thread_config("inc-001"))
    assert not awaiting_approval(done) and pending_approval_payload(done) is None
