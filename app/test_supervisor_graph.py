import sqlite3
from typing import TypedDict, get_type_hints

import pytest
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import START, StateGraph
from langgraph.types import Command, interrupt

from app.contracts.agent_messages import AgentEvidence
from app.state.graph_state import PlatformState, new_platform_state
from app.state.models import CallLimits, Correlation, Finding, IncidentContext
from app.state.serde import platform_serializer
from app.supervisor.graph import build_supervisor_graph
from app.supervisor.routing import route_incident

CONFIG = {"configurable": {"thread_id": "inc-001"}}


def make_incident(**overrides) -> IncidentContext:
    data = {
        "incident_id": "inc-001",
        "description": "Pod inventory-api-7d9f is in CrashLoopBackOff",
        "severity": "high",
        "environment": "production",
        "namespace": "production",
        "pod_name": "inventory-api-7d9f",
        "deployment": "inventory-api",
    }
    data.update(overrides)
    return IncidentContext(**data)


def crash_loop_finding() -> Finding:
    return Finding(
        agent_name="kubernetes",
        summary="Pod is in CrashLoopBackOff with 7 restarts",
        evidence=[
            AgentEvidence(
                source_tool="get_pod_status",
                observation="CrashLoopBackOff, 7 restarts",
            ),
            AgentEvidence(
                source_tool="get_pod_events",
                observation="Back-off restarting failed container",
            ),
        ],
        evidence_quality="corroborated",
        signals=["crash_loop"],
    )


class FakeInvestigator:
    def __init__(self, finding: Finding | None = None, error: Exception | None = None):
        self.finding = finding
        self.error = error
        self.calls = 0

    def __call__(self, incident: IncidentContext) -> Finding:
        self.calls += 1
        if self.error:
            raise self.error
        return self.finding


def open_saver(path: str):
    connection = sqlite3.connect(path, check_same_thread=False)
    return SqliteSaver(connection, serde=platform_serializer()), connection


@pytest.fixture
def db_path(tmp_path) -> str:
    return str(tmp_path / "checkpoints.sqlite")


def run(db_path, investigators, state):
    """Invoke on a fresh connection; return (result, snapshot)."""
    saver, connection = open_saver(db_path)
    try:
        graph = build_supervisor_graph(investigators, saver)
        result = graph.invoke(state, CONFIG)
        return result, graph.get_state(CONFIG)
    finally:
        connection.close()


def resume(db_path, investigators, decision, bind=True):
    """Resume on a new connection and graph object (simulated restart)."""
    saver, connection = open_saver(db_path)
    try:
        graph = build_supervisor_graph(investigators, saver)
        # A real client echoes the action_id from the interrupt payload.
        # Negative tests pass bind=False or an explicit action_id.
        if bind and isinstance(decision, dict) and "action_id" not in decision:
            pending = graph.get_state(CONFIG).values["proposed_action"]
            decision = {**decision, "action_id": pending.action_id}
        return graph.invoke(Command(resume=decision), CONFIG)
    finally:
        connection.close()


def events(result) -> list[str]:
    return [entry.event for entry in result["audit_log"]]


def test_approved_incident_runs_end_to_end(db_path):
    investigator = FakeInvestigator(crash_loop_finding())
    investigators = {"kubernetes": investigator}

    _, snapshot = run(db_path, investigators, new_platform_state(make_incident()))
    assert snapshot.next == ("approval",)
    action = snapshot.values["proposed_action"]
    assert action.action_type == "rollout_restart"
    assert action.target == "deployment/inventory-api"
    assert action.risk_level == "medium"
    assert action.supporting_finding_ids == [
        snapshot.values["findings"][0].finding_id
    ]

    final = resume(db_path, investigators, {"approved": True, "decided_by": "samklin"})

    assert investigator.calls == 1  # the specialist must not re-run on resume
    assert final["approval"].status == "approved"
    assert final["execution"].simulated is True
    assert final["report"].outcome == "action_executed_simulated"
    assert final["status"] == "completed"
    assert final["agent_call_counts"] == {"kubernetes": 1}
    # receive_alert, route, correlate, evaluate and report each count once.
    assert final["supervisor_hops"] == 5
    assert events(final) == [
        "alert_received",
        "routed",
        "kubernetes_investigated",
        "action_proposed",
        "approval_granted",
        "execution_simulated",
        "report_generated",
    ]


def test_rejected_incident_is_not_executed(db_path):
    investigators = {"kubernetes": FakeInvestigator(crash_loop_finding())}
    run(db_path, investigators, new_platform_state(make_incident()))

    final = resume(
        db_path,
        investigators,
        {"approved": False, "decided_by": "samklin", "reason": "Wait for deploy"},
    )

    assert final["approval"].status == "rejected"
    assert final["approval"].reason == "Wait for deploy"
    assert final["execution"] is None
    assert final["report"].outcome == "action_rejected"
    assert final["status"] == "completed"
    assert "execution_simulated" not in events(final)


def test_malformed_approval_payload_does_not_approve(db_path):
    investigators = {"kubernetes": FakeInvestigator(crash_loop_finding())}
    run(db_path, investigators, new_platform_state(make_incident()))

    resume(db_path, investigators, {"approved": "yes", "decided_by": "sam"})

    after = pending_snapshot(db_path, investigators)
    assert after.next == ("approval",)
    assert after.values["approval"] is None
    assert after.values["execution"] is None
    assert after.values["approval_attempts"] == 1
    assert after.values["last_decision_rejection"] == "approved_not_bool"


def test_out_of_scope_incident_is_escalated_without_a_pause(db_path):
    investigator = FakeInvestigator(crash_loop_finding())
    incident = make_incident(
        description="Failed deployment pipeline on the main branch",
        namespace=None,
        pod_name=None,
        deployment=None,
    )

    result, snapshot = run(
        db_path, {"kubernetes": investigator}, new_platform_state(incident)
    )

    assert snapshot.next == ()
    assert result["routing"] is None
    assert investigator.calls == 0
    assert result["report"].outcome == "no_action_proposed"
    assert "escalate" in result["report"].summary
    assert events(result) == [
        "alert_received",
        "no_specialist_matched",
        "report_generated",
    ]


def test_insufficient_evidence_never_reaches_approval(db_path):
    weak = Finding(agent_name="kubernetes", summary="Pod status unavailable")
    investigator = FakeInvestigator(weak)

    result, snapshot = run(
        db_path, {"kubernetes": investigator}, new_platform_state(make_incident())
    )

    assert snapshot.next == ()
    assert result["proposed_action"] is None
    assert result["approval"] is None
    assert result["report"].outcome == "investigation_failed"
    assert result["status"] == "failed"


def test_specialist_exception_is_contained_and_reported(db_path):
    investigator = FakeInvestigator(error=RuntimeError("API down"))

    result, snapshot = run(
        db_path, {"kubernetes": investigator}, new_platform_state(make_incident())
    )

    assert snapshot.next == ()
    assert result["findings"][0].status == "failed"
    assert result["findings"][0].error_message == "API down"
    assert "kubernetes_failed" in events(result)
    assert result["agent_call_counts"] == {"kubernetes": 1}
    assert result["report"].outcome == "investigation_failed"


def test_unregistered_specialist_produces_a_blocked_finding(db_path):
    incident = make_incident(
        description="Suspicious unauthorized access to the admin console",
        namespace=None,
        pod_name=None,
        deployment=None,
    )

    result, _ = run(db_path, {}, new_platform_state(incident))

    assert result["routing"].selected_agents == ["security"]
    assert result["findings"][0].status == "blocked"
    assert "specialist_unavailable" in events(result)
    assert result["report"].outcome == "investigation_failed"


def test_exhausted_call_budget_blocks_the_specialist(db_path):
    investigator = FakeInvestigator(crash_loop_finding())
    state = new_platform_state(make_incident(), CallLimits(max_calls_per_agent=1))
    state["agent_call_counts"] = {"kubernetes": 1}

    result, _ = run(db_path, {"kubernetes": investigator}, state)

    assert investigator.calls == 0
    assert result["findings"][0].status == "blocked"
    assert "call_budget_exhausted" in events(result)
    assert result["report"].outcome == "investigation_failed"


def test_multi_specialist_incident_continues_when_one_is_unavailable(db_path):
    investigator = FakeInvestigator(crash_loop_finding())
    incident = make_incident(
        description="Unauthorized kubectl exec into a CrashLoopBackOff pod"
    )

    _, snapshot = run(
        db_path, {"kubernetes": investigator}, new_platform_state(incident)
    )

    findings = snapshot.values["findings"]
    assert {f.agent_name for f in findings} == {"kubernetes", "security"}
    assert {f.agent_name: f.status for f in findings}["security"] == "blocked"
    assert snapshot.next == ("approval",)
    assert snapshot.values["proposed_action"] is not None


# --- correlation ---------------------------------------------------------

CORROBORATED_INCIDENT = (
    "Pod inventory-api-7d9f is in CrashLoopBackOff with elevated error rate"
)


def signalled(agent, *signals, summary=None, status="completed") -> Finding:
    return Finding(
        agent_name=agent,
        summary=summary or f"{agent} finding",
        status=status,
        evidence=[AgentEvidence(source_tool="some_tool", observation="ok")],
        evidence_quality="limited",
        signals=list(signals),
    )


def kubernetes_crash() -> Finding:
    return Finding(
        agent_name="kubernetes",
        summary="Pod is in CrashLoopBackOff",
        evidence=[
            AgentEvidence(
                source_tool="get_pod_status", observation="CrashLoopBackOff"
            )
        ],
        evidence_quality="limited",
        signals=["crash_loop"],
    )


def crash_loop_proposal(finding: Finding):
    from app.supervisor.proposals import propose_action

    return propose_action(make_incident(), [finding])


def pause_payload(snapshot) -> dict:
    return snapshot.tasks[0].interrupts[0].value


def test_corroboration_is_recorded_without_changing_the_proposal(db_path, tmp_path):
    kubernetes = kubernetes_crash()
    observability = signalled("observability", "errors_elevated")
    incident = make_incident(description=CORROBORATED_INCIDENT)

    _, snapshot = run(
        db_path,
        {
            "kubernetes": FakeInvestigator(kubernetes),
            "observability": FakeInvestigator(observability),
        },
        new_platform_state(incident),
    )

    (correlation,) = snapshot.values["correlations"]
    assert correlation.kind == "corroborates"
    assert correlation.finding_ids == [
        kubernetes.finding_id,
        observability.finding_id,
    ]
    action = snapshot.values["proposed_action"]
    assert action.supporting_finding_ids == [kubernetes.finding_id]
    assert "Evidence relationships" in action.rationale
    payload = pause_payload(snapshot)
    assert payload["correlations"] == [
        {
            "kind": "corroborates",
            "rule": "shared_incident_impact",
            "finding_ids": correlation.finding_ids,
            "explanation": correlation.explanation,
        }
    ]
    assert payload["rationale"] == action.rationale

    # Control: the same Kubernetes finding with no Observability finding.
    control_db = str(tmp_path / "control.sqlite")
    _, control = run(
        control_db,
        {"kubernetes": FakeInvestigator(kubernetes)},
        new_platform_state(incident),
    )
    assert control.values["correlations"] == []
    baseline = control.values["proposed_action"]
    for field in (
        "action_type",
        "namespace",
        "target",
        "risk_level",
        "supporting_finding_ids",
    ):
        assert getattr(action, field) == getattr(baseline, field)
    assert "Evidence relationships" not in baseline.rationale

    final = resume(
        db_path,
        {
            "kubernetes": FakeInvestigator(kubernetes),
            "observability": FakeInvestigator(observability),
        },
        {"approved": True, "decided_by": "samklin"},
    )
    assert final["report"].outcome == "action_executed_simulated"
    assert (
        "Evidence relationships: corroborates "
        "(kubernetes + observability, shared_incident_impact)."
    ) in final["report"].summary
    assert final["supervisor_hops"] == 5
    assert final["agent_call_counts"] == {"kubernetes": 1, "observability": 1}
    names = events(final)
    assert names.index("observability_investigated") < names.index(
        "correlation_recorded"
    ) < names.index("action_proposed")


def test_a_contradiction_is_shown_but_does_not_block_the_proposal(db_path):
    kubernetes = kubernetes_crash()
    clean = Finding(
        agent_name="observability",
        summary="Metrics within normal thresholds.",
        evidence=[
            AgentEvidence(source_tool="get_error_rate", observation="normal"),
            AgentEvidence(
                source_tool="get_latency_percentiles", observation="normal"
            ),
            AgentEvidence(
                source_tool="get_resource_usage", observation="normal"
            ),
        ],
        evidence_quality="limited",
    )
    incident = make_incident(description=CORROBORATED_INCIDENT)

    _, snapshot = run(
        db_path,
        {
            "kubernetes": FakeInvestigator(kubernetes),
            "observability": FakeInvestigator(clean),
        },
        new_platform_state(incident),
    )

    (correlation,) = snapshot.values["correlations"]
    assert correlation.kind == "contradicts"
    assert snapshot.next == ("approval",)
    action = snapshot.values["proposed_action"]
    assert action.supporting_finding_ids == [kubernetes.finding_id]
    assert "contradicts (kubernetes + observability" in action.rationale
    assert pause_payload(snapshot)["correlations"][0]["kind"] == "contradicts"


def test_co_occurrence_alone_never_proposes_or_pauses(db_path):
    incident = make_incident(
        description="Failed logins and CPU saturation on checkout-api",
        namespace="production",
        pod_name=None,
        deployment=None,
        service="checkout-api",
    )
    result, snapshot = run(
        db_path,
        {
            "observability": FakeInvestigator(
                signalled("observability", "cpu_saturated")
            ),
            "security": FakeInvestigator(
                signalled("security", "failed_auth_elevated")
            ),
        },
        new_platform_state(incident),
    )

    assert snapshot.next == ()
    (correlation,) = result["correlations"]
    assert correlation.kind == "co_occurs"
    assert result["proposed_action"] is None
    assert result["approval"] is None
    assert result["execution"] is None
    assert result["report"].outcome == "no_action_proposed"
    assert (
        "co occurs (observability + security, load_with_failed_auth)"
        in result["report"].summary
    )
    assert "correlation_recorded" in events(result)


def test_stale_correlations_are_replaced_not_accumulated(db_path):
    stale = Correlation(
        kind="corroborates",
        rule="shared_incident_impact",
        finding_ids=["stale-1", "stale-2"],
        explanation="Left over from an earlier investigation.",
    )
    state = new_platform_state(make_incident())
    state["correlations"] = [stale]
    healthy = Finding(
        agent_name="kubernetes",
        summary="Pod is Running",
        evidence=[
            AgentEvidence(source_tool="get_pod_status", observation="Running")
        ],
        evidence_quality="limited",
    )

    result, _ = run(
        db_path, {"kubernetes": FakeInvestigator(healthy)}, state
    )

    assert result["correlations"] == []
    assert "correlation_recorded" not in events(result)


def test_no_correlation_step_when_no_specialist_applies(db_path):
    incident = make_incident(
        description="Failed deployment pipeline on the main branch",
        namespace=None,
        pod_name=None,
        deployment=None,
    )
    result, _ = run(db_path, {}, new_platform_state(incident))
    assert result["correlations"] == []
    assert result["supervisor_hops"] == 3  # receive_alert, route, report


def test_state_without_the_correlations_key_still_runs(db_path):
    state = new_platform_state(make_incident())
    del state["correlations"]
    investigator = FakeInvestigator(crash_loop_finding())

    _, snapshot = run(db_path, {"kubernetes": investigator}, state)

    assert snapshot.next == ("approval",)
    assert snapshot.values["correlations"] == []


def test_resume_from_a_checkpoint_written_before_correlations_existed(db_path):
    # A checkpoint paused at approval, written by a version of the state
    # that had no `correlations` field. The current graph must resume it.
    hints = get_type_hints(PlatformState, include_extras=True)
    legacy_hints = {k: v for k, v in hints.items() if k != "correlations"}
    LegacyState = TypedDict("LegacyState", legacy_hints)

    finding = crash_loop_finding()
    action = crash_loop_proposal(finding)

    def legacy_approval(state):
        interrupt({"action_id": state["proposed_action"].action_id})
        return {}

    legacy = StateGraph(LegacyState)
    legacy.add_node("approval", legacy_approval)
    legacy.add_edge(START, "approval")

    state = new_platform_state(make_incident())
    del state["correlations"]
    state["routing"] = route_incident(make_incident())
    state["findings"] = [finding]
    state["proposed_action"] = action
    state["status"] = "awaiting_approval"

    saver, connection = open_saver(db_path)
    try:
        legacy.compile(checkpointer=saver).invoke(state, CONFIG)
    finally:
        connection.close()

    final = resume(
        db_path,
        {"kubernetes": FakeInvestigator(finding)},
        {"approved": True, "decided_by": "samklin"},
    )

    assert final["approval"].status == "approved"
    assert final["report"].outcome == "action_executed_simulated"
    assert "Evidence relationships" not in final["report"].summary


# ---- approval is bound to the exact pending action ----

BAD_ID_CASES = (
    "missing",
    "none",
    "integer",
    "blank",
    "whitespace",
    "wrong",
    "padded",
    "suffixed",
    "other_proposal",
)


def bad_decisions(pending_id, other_id, approved):
    base = {"approved": approved, "decided_by": "sam"}
    return {
        "missing": dict(base),
        "none": {**base, "action_id": None},
        "integer": {**base, "action_id": 123},
        "blank": {**base, "action_id": ""},
        "whitespace": {**base, "action_id": "   "},
        "wrong": {**base, "action_id": "not-the-pending-action"},
        "padded": {**base, "action_id": f" {pending_id} "},
        "suffixed": {**base, "action_id": pending_id + "x"},
        "other_proposal": {**base, "action_id": other_id},
    }


def pending_snapshot(db_path, investigators):
    saver, connection = open_saver(db_path)
    try:
        graph = build_supervisor_graph(investigators, saver)
        return graph.get_state(CONFIG)
    finally:
        connection.close()


EXPECTED_CODE = {
    "missing": "action_id_missing",
    "none": "action_id_missing",
    "integer": "action_id_missing",
    "blank": "action_id_missing",
    "whitespace": "action_id_missing",
    "wrong": "action_id_mismatch",
    "padded": "action_id_mismatch",
    "suffixed": "action_id_mismatch",
    "other_proposal": "action_id_mismatch",
}


@pytest.mark.parametrize("approved", [True, False])
@pytest.mark.parametrize("case", BAD_ID_CASES)
def test_a_decision_not_bound_to_the_pending_action_is_recorded_and_asked_again(
    db_path, tmp_path, case, approved
):
    investigator = FakeInvestigator(crash_loop_finding())
    investigators = {"kubernetes": investigator}
    _, snapshot = run(db_path, investigators, new_platform_state(make_incident()))
    pending_id = snapshot.values["proposed_action"].action_id
    hops_before = snapshot.values["supervisor_hops"]
    # A real action_id that belongs to a different proposal.
    _, other = run(
        tmp_path / "other.db",
        {"kubernetes": FakeInvestigator(crash_loop_finding())},
        new_platform_state(make_incident()),
    )
    other_id = other.values["proposed_action"].action_id
    assert other_id != pending_id
    audit_before = events(snapshot.values)

    decision = bad_decisions(pending_id, other_id, approved)[case]
    resume(db_path, investigators, decision, bind=False)  # must not raise

    after = pending_snapshot(db_path, investigators)
    code = EXPECTED_CODE[case]
    assert after.next == ("approval",)
    assert after.values.get("approval") is None
    assert after.values.get("execution") is None
    assert events(after.values) == audit_before + ["approval_attempt_rejected"]
    entry = after.values["audit_log"][-1]
    assert entry.actor == "supervisor"
    assert entry.detail == f"{code}, attempt 1 of 5"
    assert after.values["approval_attempts"] == 1
    assert after.values["last_decision_rejection"] == code
    assert after.values["supervisor_hops"] == hops_before
    assert investigator.calls == 1
    # The approval is asked for again, for the same action.
    payload = pause_payload(after)
    assert payload["action_id"] == pending_id
    assert payload["attempt"] == 2
    assert payload["attempts_remaining"] == 4
    assert payload["last_rejection"] == code


def test_the_first_approval_request_reports_a_fresh_budget(db_path):
    investigators = {"kubernetes": FakeInvestigator(crash_loop_finding())}
    _, snapshot = run(db_path, investigators, new_platform_state(make_incident()))

    payload = pause_payload(snapshot)

    assert payload["attempt"] == 1
    assert payload["attempts_remaining"] == 5
    assert payload["last_rejection"] is None


def test_a_valid_decision_after_a_rejected_one_still_works(db_path):
    investigator = FakeInvestigator(crash_loop_finding())
    investigators = {"kubernetes": investigator}
    clean_db = db_path + ".clean"
    run(clean_db, investigators, new_platform_state(make_incident()))
    clean = resume(clean_db, investigators, {"approved": True, "decided_by": "sam"})
    run(db_path, investigators, new_platform_state(make_incident()))

    resume(
        db_path,
        investigators,
        {"approved": True, "decided_by": "sam", "action_id": "wrong"},
        bind=False,
    )
    final = resume(db_path, investigators, {"approved": True, "decided_by": "sam"})

    assert final["approval"].status == "approved"
    assert final["approval"].action_id == final["proposed_action"].action_id
    assert final["execution"].simulated is True
    assert final["report"].outcome == "action_executed_simulated"
    assert events(final).count("approval_attempt_rejected") == 1
    assert events(final).count("approval_granted") == 1
    assert events(final).count("execution_simulated") == 1
    assert final["approval_attempts"] == 1
    # Rejected attempts are never supervisor hops.
    assert final["supervisor_hops"] == clean["supervisor_hops"]
    assert investigator.calls == 2  # one per run; none added by the retry


def test_a_human_rejection_after_a_rejected_attempt_is_recorded_as_one(db_path):
    investigators = {"kubernetes": FakeInvestigator(crash_loop_finding())}
    run(db_path, investigators, new_platform_state(make_incident()))

    resume(db_path, investigators, {"approved": "maybe", "decided_by": "sam"})
    final = resume(
        db_path, investigators, {"approved": False, "decided_by": "sam", "reason": "Wait"}
    )

    assert final["approval"].status == "rejected"
    assert final["execution"] is None
    assert final["report"].outcome == "action_rejected"
    assert events(final).count("approval_attempt_rejected") == 1
    assert events(final).count("approval_rejected") == 1


def test_the_fifth_invalid_decision_exhausts_the_approval(db_path):
    investigator = FakeInvestigator(crash_loop_finding())
    investigators = {"kubernetes": investigator}
    _, snapshot = run(db_path, investigators, new_platform_state(make_incident()))
    action_id = snapshot.values["proposed_action"].action_id

    for number in range(1, 5):
        resume(db_path, investigators, {"approved": "yes", "decided_by": "sam"})
        pending = pending_snapshot(db_path, investigators)
        assert pending.next == ("approval",)
        assert pending.values["approval_attempts"] == number
        payload = pause_payload(pending)
        assert payload["attempt"] == number + 1
        assert payload["attempts_remaining"] == 5 - number
        assert payload["action_id"] == action_id

    final = resume(db_path, investigators, {"approved": "yes", "decided_by": "sam"})

    after = pending_snapshot(db_path, investigators)
    assert after.next == ()
    assert final["approval"] is None
    assert final["execution"] is None
    assert final["status"] == "failed"
    assert final["approval_attempts"] == 5
    report = final["report"]
    assert report.outcome == "approval_attempts_exhausted"
    assert report.approval_status is None
    assert report.action_id == action_id
    assert events(final).count("approval_attempt_rejected") == 5
    assert events(final)[-2:] == ["approval_attempts_exhausted", "report_generated"]
    assert "approval_rejected" not in events(final)
    assert "approval_granted" not in events(final)
    assert "execution_simulated" not in events(final)
    assert "no approval was recorded" in report.summary
    assert investigator.calls == 1


def test_the_attempt_limit_is_configurable(db_path):
    investigators = {"kubernetes": FakeInvestigator(crash_loop_finding())}
    state = new_platform_state(
        make_incident(), CallLimits(max_approval_attempts=1)
    )
    run(db_path, investigators, state)

    final = resume(db_path, investigators, {"approved": 1, "decided_by": "sam"})

    assert final["report"].outcome == "approval_attempts_exhausted"
    assert final["approval"] is None
    assert final["execution"] is None
    assert final["approval_attempts"] == 1


def test_rejected_attempts_are_never_supervisor_hops(db_path):
    investigators = {"kubernetes": FakeInvestigator(crash_loop_finding())}
    _, snapshot = run(db_path, investigators, new_platform_state(make_incident()))
    hops = snapshot.values["supervisor_hops"]

    for _ in range(4):
        resume(db_path, investigators, {"decided_by": "sam"})
        assert pending_snapshot(db_path, investigators).values["supervisor_hops"] == hops

    final = resume(db_path, investigators, {"decided_by": "sam"})
    # Exhaustion adds no hop of its own; only the closing report counts.
    assert final["supervisor_hops"] == hops + 1


def test_a_rejected_attempt_never_records_what_the_caller_supplied(db_path):
    investigators = {"kubernetes": FakeInvestigator(crash_loop_finding())}
    run(db_path, investigators, new_platform_state(make_incident()))

    resume(
        db_path,
        investigators,
        {
            "approved": True,
            "decided_by": "mallory-the-impostor",
            "action_id": "forged-action-id",
            "reason": "forged-reason",
        },
        bind=False,
    )

    after = pending_snapshot(db_path, investigators)
    entry = after.values["audit_log"][-1]
    assert entry.event == "approval_attempt_rejected"
    recorded = " ".join(
        [entry.actor, entry.event, entry.detail or "", after.values["last_decision_rejection"]]
    )
    for supplied in ("mallory", "forged-action-id", "forged-reason"):
        assert supplied not in recorded


def test_an_exhausted_approval_cannot_be_revived_by_a_later_valid_decision(db_path):
    investigators = {"kubernetes": FakeInvestigator(crash_loop_finding())}
    run(db_path, investigators, new_platform_state(make_incident()))
    for _ in range(5):
        resume(db_path, investigators, {"decided_by": "sam"})

    try:
        resume(db_path, investigators, {"approved": True, "decided_by": "sam"})
    except Exception:  # raising is as safe as ignoring it
        pass

    after = pending_snapshot(db_path, investigators)
    assert after.next == ()
    assert after.values["approval"] is None
    assert after.values["execution"] is None
    assert events(after.values).count("approval_granted") == 0
    assert events(after.values).count("execution_simulated") == 0


def test_attempt_helpers_tolerate_a_checkpoint_from_before_the_field():
    from app.state.graph_state import approval_attempts_exhausted, approval_attempts_used

    assert approval_attempts_used({}) == 0
    limits = CallLimits(max_approval_attempts=2)
    assert not approval_attempts_exhausted({"limits": limits})
    assert not approval_attempts_exhausted({"limits": limits, "approval_attempts": 1})
    assert approval_attempts_exhausted({"limits": limits, "approval_attempts": 2})


def test_the_default_attempt_limit_is_five_and_must_be_positive():
    assert CallLimits().max_approval_attempts == 5
    with pytest.raises(ValueError):
        CallLimits(max_approval_attempts=0)
