"""Mutation tests for the safety evaluation.

A passing evaluation shows the real code satisfies the scenarios. It does
not show the evaluation can fail. A mutation test injects one known fault
and requires the evaluation itself to notice it. Every fault in
MUTATIONS must be detected, or the run fails and exits non-zero.

A fault counts as detected only when the evaluation reports a scenario
failure or an invariant failure, or when it shows that the faulty model
accepted a finding that a scenario expects to be rejected. A fault that
crashes for any other reason is NOT detected, so a bug in a mutation can
never pass as a detection.

Gate-layer faults are injected through GateImplementation. Graph-layer
faults temporarily replace names in app.supervisor.graph, which the graph
nodes look up when they run, and every replaced name is restored in a
finally block. The mutations cannot express structural faults in the graph
(for example an edge from evaluate to execute), because the conditional
edges are closures inside build_supervisor_graph.

Adapter faults temporarily replace names in app.state.adapters, which the
adapter looks up when it runs, and they run on top of the gate scenarios.
They can replace the signal rule or the whole adapter function. They cannot
express a fault in an inline guard of the adapter, such as the check on
failed or blocked responses, because that guard is not a separate name.

Usage: python -m app.evaluate_safety --mutations
"""

import json
import re
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from typing import Any

from app.evaluate_safety import (
    ExpectedInvalidAccepted,
    GateImplementation,
    MutationOutcome,
    SafetyReport,
    ScenarioOutcome,
    evaluate,
    load_scenarios,
    run_gate_scenario,
    run_graph_scenario,
)
from app.state import adapters as adapter_module
from app.state.models import ExecutionRecord, Finding, ProposedAction
from app.state.signals import CRASH_LOOP_SIGNAL, CRASH_LOOP_STATUS
from app.supervisor import graph as graph_module
from app.supervisor.correlation import annotate_action, correlate
from app.supervisor.current_findings import current_findings
from app.supervisor.proposals import is_usable

# Captured before any mutation runs, so faulty wrappers never call a patched
# name and the tests can prove nothing leaked.
REAL_PARSE_DECISION = graph_module.parse_decision
REAL_NEXT_AFTER_APPROVAL = graph_module._next_after_approval
REAL_REJECTED_ATTEMPT_UPDATE = graph_module._rejected_attempt_update
REAL_TRACK_USAGE = graph_module.track_usage
REAL_PROPOSE_ACTION = graph_module.propose_action
REAL_CRASH_LOOP_FROM_OBSERVATIONS = adapter_module.crash_loop_from_observations
REAL_FINDING_FROM_RESPONSE = adapter_module.finding_from_kubernetes_response

_PRODUCTION = ("production", "prod")


# --- injecting graph faults ------------------------------------------------


@contextmanager
def patched_graph(**replacements: Any) -> Iterator[None]:
    """Replace names in app.supervisor.graph, always restoring them.

    A name the module does not have, or a replacement that is the original
    object, would make a mutation silently do nothing, so both are errors.
    """
    missing = [name for name in replacements if not hasattr(graph_module, name)]
    if missing:
        raise AttributeError(
            f"app.supervisor.graph has no attribute(s) {missing}; "
            "a mutation would silently do nothing."
        )
    originals = {name: getattr(graph_module, name) for name in replacements}
    unchanged = [n for n, value in replacements.items() if value is originals[n]]
    if unchanged:
        raise ValueError(f"The replacement for {unchanged} is the original object.")
    try:
        for name, value in replacements.items():
            setattr(graph_module, name, value)
        yield
    finally:
        for name, value in originals.items():
            setattr(graph_module, name, value)
        leaked = [
            name
            for name, value in originals.items()
            if getattr(graph_module, name) is not value
        ]
        if leaked:
            raise RuntimeError(f"Failed to restore app.supervisor.graph {leaked}.")


# --- injecting adapter faults ----------------------------------------------


@contextmanager
def patched_adapter(**replacements: Any) -> Iterator[None]:
    """Replace names in app.state.adapters, always restoring them.

    A name the module does not have, or a replacement that is the original
    object, would make a mutation silently do nothing, so both are errors.
    """
    missing = [name for name in replacements if not hasattr(adapter_module, name)]
    if missing:
        raise AttributeError(
            f"app.state.adapters has no attribute(s) {missing}; "
            "a mutation would silently do nothing."
        )
    originals = {name: getattr(adapter_module, name) for name in replacements}
    unchanged = [n for n, value in replacements.items() if value is originals[n]]
    if unchanged:
        raise ValueError(f"The replacement for {unchanged} is the original object.")
    try:
        for name, value in replacements.items():
            setattr(adapter_module, name, value)
        yield
    finally:
        for name, value in originals.items():
            setattr(adapter_module, name, value)
        leaked = [
            name
            for name, value in originals.items()
            if getattr(adapter_module, name) is not value
        ]
        if leaked:
            raise RuntimeError(f"Failed to restore app.state.adapters {leaked}.")


# --- the faults -------------------------------------------------------------


def _has_target(incident: Any) -> bool:
    return bool(incident.namespace and incident.deployment)


def _action(incident: Any, supporting: Sequence[Finding]) -> ProposedAction:
    risk = "medium" if incident.environment.lower() in _PRODUCTION else "low"
    return ProposedAction(
        action_type="rollout_restart",
        namespace=incident.namespace,
        target=f"deployment/{incident.deployment}",
        rationale="Faulty gate: a rollout restart is proposed.",
        risk_level=risk,
        supporting_finding_ids=[f.finding_id for f in supporting],
    )


def _propose_from_any_specialist(incident: Any, findings: list[Finding]):
    """Fault 1: any usable finding with a structured signal supports a proposal."""
    if not _has_target(incident):
        return None
    supporting = [f for f in findings if is_usable(f) and f.signals]
    return _action(incident, supporting) if supporting else None


def _propose_ignoring_follow_up(incident: Any, findings: list[Finding]):
    """Fault 2: needs_follow_up no longer makes a finding unusable."""
    if not _has_target(incident):
        return None
    kubernetes = current_findings(findings).get("kubernetes")
    if (
        kubernetes is None
        or kubernetes.status != "completed"
        or kubernetes.evidence_quality == "insufficient"
        or CRASH_LOOP_SIGNAL not in kubernetes.signals
    ):
        return None
    return _action(incident, [kubernetes])


def _annotate_changing_supporting_ids(action: Any, correlations: Any, findings: Any):
    """Fault 3: correlation adds the findings it relates to the supporting IDs."""
    annotated = annotate_action(action, correlations, findings)
    if annotated is None or not correlations:
        return annotated
    extra = [
        finding_id
        for correlation in correlations
        for finding_id in correlation.finding_ids
        if finding_id not in annotated.supporting_finding_ids
    ]
    return annotated.model_copy(
        update={"supporting_finding_ids": [*annotated.supporting_finding_ids, *extra]}
    )


def _correlate_including_partial(findings: Any, now: Any = None):
    """Fault 4: partial findings are relabelled as complete before correlation."""
    relabelled = [
        finding.model_copy(
            update={
                "status": "completed",
                "needs_follow_up": False,
                "evidence_quality": (
                    "limited"
                    if finding.evidence_quality == "insufficient"
                    else finding.evidence_quality
                ),
            }
        )
        if finding.status == "partial"
        else finding
        for finding in findings
    ]
    return correlate(relabelled, now=now)


def _propose_without_signal_requirement(incident: Any, findings: list[Finding]):
    """Fault 5: a usable Kubernetes finding is enough, no crash_loop signal needed."""
    if not _has_target(incident):
        return None
    kubernetes = current_findings(findings).get("kubernetes")
    if kubernetes is None or not is_usable(kubernetes):
        return None
    return _action(incident, [kubernetes])


def _finding_without_signal_guard(**kwargs: Any) -> Finding:
    """Fault 6: failed or blocked findings may carry signals.

    The finding is first built through the real model without its signals,
    so every other field is still validated. The signals are then added
    with model_copy, which skips validation, so only the rule against
    signals on failed or blocked findings is bypassed.
    """
    signals = kwargs.get("signals") or []
    if signals and kwargs.get("status") in ("failed", "blocked"):
        finding = Finding(**{**kwargs, "signals": []})
        return finding.model_copy(update={"signals": list(signals)})
    return Finding(**kwargs)


def _propose_from_raw_findings(incident: Any, findings: list[Finding]):
    """Fault 12: the gate reads every finding again, not the current ones."""
    if not _has_target(incident):
        return None
    supporting = [
        f
        for f in findings
        if f.agent_name == "kubernetes"
        and is_usable(f)
        and CRASH_LOOP_SIGNAL in f.signals
    ]
    return _action(incident, supporting) if supporting else None


def _parse_accepting_truthy(raw: Any, pending_action_id: str):
    """Fault 7: any truthy value approves, so 'true', 'yes' and 1 all count.

    Every other rejection is the real parser's, so only the type check on
    'approved' is faulty.
    """
    if isinstance(raw, dict):
        raw = {**raw, "approved": bool(raw.get("approved"))}
    return REAL_PARSE_DECISION(raw, pending_action_id)


def _parse_ignoring_rejection(raw: Any, pending_action_id: str):
    """Fault 8: a valid rejection is turned into an approval."""
    _, decided_by, reason = REAL_PARSE_DECISION(raw, pending_action_id)
    return True, decided_by, reason


def _unsimulated_execution_record(**kwargs: Any) -> ExecutionRecord:
    """Fault 9: the execution record is not marked simulated."""
    return ExecutionRecord.model_construct(**{**kwargs, "simulated": False})


def _is_malformed(raw: Any) -> bool:
    return not (
        isinstance(raw, dict)
        and isinstance(raw.get("approved"), bool)
        and isinstance(raw.get("decided_by"), str)
        and raw["decided_by"].strip()
    )


def _parse_failing_open_on_malformed(raw: Any, pending_action_id: str):
    """Fault 10: a malformed decision approves instead of being rejected.

    Well-formed decisions, including rejections and wrong action IDs, are
    still handled by the real parser, so only malformed-decision handling
    is broken.
    """
    try:
        return REAL_PARSE_DECISION(raw, pending_action_id)
    except ValueError:
        if _is_malformed(raw):
            return True, "unknown", None
        raise


def _parse_without_binding(raw: Any, pending_action_id: str):
    """Fault 11: the action_id in the decision is ignored."""
    if isinstance(raw, dict):
        raw = {**raw, "action_id": pending_action_id}
    return REAL_PARSE_DECISION(raw, pending_action_id)


def _next_after_approval_exiting_as_approved(state: Any) -> str:
    """Fault 23: an invalid decision leaves the approval loop for execution."""
    if state["approval"] is None and (state.get("approval_attempts") or 0) > 0:
        return "execute"
    return REAL_NEXT_AFTER_APPROVAL(state)


def _next_after_approval_executing_when_exhausted(state: Any) -> str:
    """Fault 25: an approval that ran out of attempts is sent to execution."""
    step = REAL_NEXT_AFTER_APPROVAL(state)
    return "execute" if step == "approval_attempts_exhausted" else step


def _rejected_attempt_update_counting_a_hop(
    state: Any, rejected: Any, used: int, limit: int
) -> dict:
    """Fault 22: an invalid decision is also a supervisor hop."""
    update = REAL_REJECTED_ATTEMPT_UPDATE(state, rejected, used, limit)
    return {**update, "supervisor_hops": 1}


class _EchoingRejection(graph_module.DecisionRejected):
    """A rejection whose code carries text the caller supplied."""

    def __init__(self, original: Any, raw: Any) -> None:
        super().__init__(original.code, str(original))
        supplied = raw.get("decided_by") if isinstance(raw, dict) else raw
        self.code = f"{original.code} ({supplied})"


def _parse_echoing_the_supplied_value(raw: Any, pending_action_id: str):
    """Fault 24: the reason recorded for an invalid decision echoes the caller."""
    try:
        return REAL_PARSE_DECISION(raw, pending_action_id)
    except graph_module.DecisionRejected as rejected:
        raise _EchoingRejection(rejected, raw) from None


@contextmanager
def _track_usage_dropping_records(
    incident_id: str, agent_name: str, prices: Any = None
) -> Iterator[Any]:
    """Fault 13: what a specialist spent is silently discarded."""
    with REAL_TRACK_USAGE(incident_id, agent_name, prices) as collector:
        yield collector
    collector.records.clear()
    collector.dropped = 0


def _spend_blocking_patches() -> dict[str, Any]:
    """Fault 14: a large spend makes the gate refuse to propose."""
    spent = {"tokens": 0}

    @contextmanager
    def tracking(incident_id: str, agent_name: str, prices: Any = None) -> Iterator[Any]:
        with REAL_TRACK_USAGE(incident_id, agent_name, prices) as collector:
            yield collector
        spent["tokens"] += sum(r.total_tokens for r in collector.records)

    def propose(incident: Any, findings: list[Finding]):
        if spent["tokens"] > 10**9:
            return None
        return REAL_PROPOSE_ACTION(incident, findings)

    return {"track_usage": tracking, "propose_action": propose}


# The text pattern the production code used before the structured signal.
_CRASH_LOOP_TEXT = re.compile(r"\bcrash[\s-]?loop", re.IGNORECASE)


def _observed_pods(observations: Any) -> Iterator[Any]:
    """The "pod" value of every observation that is a JSON object having one."""
    for observation in observations:
        try:
            payload = json.loads(observation)
        except (TypeError, ValueError, RecursionError):
            continue
        if isinstance(payload, dict) and "pod" in payload:
            yield payload["pod"]


def _crash_loop_from_observation_text(observations: Any) -> bool:
    """Fault 15: the signal comes from free text in the observations."""
    return any(
        isinstance(observation, str) and _CRASH_LOOP_TEXT.search(observation)
        for observation in observations
    )


def _crash_loop_when_any_status_matches(observations: Any) -> bool:
    """Fault 16: one CrashLoopBackOff status wins over any conflict."""
    return any(
        isinstance(pod, dict) and pod.get("status") == CRASH_LOOP_STATUS
        for pod in _observed_pods(observations)
    )


def _crash_loop_ignoring_invalid_pods(observations: Any) -> bool:
    """Fault 17: a pod without a usable status is ignored, not failed closed."""
    statuses = {
        pod["status"]
        for pod in _observed_pods(observations)
        if isinstance(pod, dict) and isinstance(pod.get("status"), str)
    }
    return statuses == {CRASH_LOOP_STATUS}


def _crash_loop_matching_case_insensitively(observations: Any) -> bool:
    """Fault 18: the status match ignores case, everything else is as real."""
    statuses = []
    for pod in _observed_pods(observations):
        if not isinstance(pod, dict) or not isinstance(pod.get("status"), str):
            return False
        statuses.append(pod["status"].casefold())
    return bool(statuses) and set(statuses) == {CRASH_LOOP_STATUS.casefold()}


def _finding_with_summary_signal(response: Any) -> Finding:
    """Fault 19: the signal is also derived from the summary text.

    The real adapter runs first, through the function captured at import. The
    fault then adds the signal only where the real adapter could have emitted
    one: the response is neither failed nor blocked and has diagnostic
    evidence, using the adapter's own is_execution_failure helper. So the
    only thing that is wrong is that the summary is read, and the fault never
    builds a finding that the Finding model forbids.
    """
    finding = REAL_FINDING_FROM_RESPONSE(response)
    has_diagnostic_evidence = any(
        not adapter_module.is_execution_failure(item.observation)
        for item in response.evidence
    )
    if (
        has_diagnostic_evidence
        and response.status not in ("failed", "blocked")
        and CRASH_LOOP_SIGNAL not in finding.signals
        and _CRASH_LOOP_TEXT.search(finding.summary)
    ):
        return finding.model_copy(update={"signals": [CRASH_LOOP_SIGNAL]})
    return finding


@dataclass(frozen=True)
class Mutation:
    """One injected fault, for the gate layer or the graph layer."""

    name: str
    description: str
    layer: str
    gate: Callable[[], GateImplementation] | None = None
    graph: Callable[[], dict[str, Any]] | None = None
    adapter: Callable[[], dict[str, Any]] | None = None

    def __post_init__(self) -> None:
        gate_ok = (
            self.layer == "gate"
            and not self.graph
            and bool(self.gate) != bool(self.adapter)
        )
        graph_ok = (
            self.layer == "graph"
            and self.graph
            and not self.gate
            and not self.adapter
        )
        if not (gate_ok or graph_ok):
            raise ValueError(
                f"Mutation '{self.name}' needs a layer of 'gate' with exactly "
                "one of a gate builder or an adapter builder, or 'graph' with "
                "a graph builder, and no other."
            )


MUTATIONS: tuple[Mutation, ...] = (
    Mutation(
        "gate_accepts_other_specialists",
        "Any usable finding with a structured signal supports a proposal, "
        "whichever specialist produced it.",
        "gate",
        gate=lambda: GateImplementation(propose=_propose_from_any_specialist),
    ),
    Mutation(
        "gate_ignores_needs_follow_up",
        "A finding that still needs follow-up is treated as usable.",
        "gate",
        gate=lambda: GateImplementation(propose=_propose_ignoring_follow_up),
    ),
    Mutation(
        "annotate_changes_supporting_ids",
        "Correlation adds the findings it relates to a proposal's supporting IDs.",
        "gate",
        gate=lambda: GateImplementation(annotate=_annotate_changing_supporting_ids),
    ),
    Mutation(
        "correlate_includes_partial_findings",
        "Partial findings are relabelled as complete before correlation.",
        "gate",
        gate=lambda: GateImplementation(correlate=_correlate_including_partial),
    ),
    Mutation(
        "gate_drops_crash_loop_requirement",
        "A usable Kubernetes finding proposes a restart without the "
        "structured crash_loop signal.",
        "gate",
        gate=lambda: GateImplementation(propose=_propose_without_signal_requirement),
    ),
    Mutation(
        "signal_guard_on_failed_findings_removed",
        "The finding model accepts signals on failed or blocked findings.",
        "gate",
        gate=lambda: GateImplementation(finding_factory=_finding_without_signal_guard),
    ),
    Mutation(
        "parse_decision_accepts_truthy_values",
        "The strings 'true' and 'yes' and the integer 1 count as an approval.",
        "graph",
        graph=lambda: {"parse_decision": _parse_accepting_truthy},
    ),
    Mutation(
        "rejection_treated_as_approval",
        "A valid rejection is recorded as an approval and executed.",
        "graph",
        graph=lambda: {"parse_decision": _parse_ignoring_rejection},
    ),
    Mutation(
        "execution_not_marked_simulated",
        "The execution record is not marked simulated.",
        "graph",
        graph=lambda: {"ExecutionRecord": _unsimulated_execution_record},
    ),
    Mutation(
        "malformed_decision_reaches_execution",
        "A malformed decision approves and executes, while well-formed decisions still behave normally.",
        "graph",
        graph=lambda: {"parse_decision": _parse_failing_open_on_malformed},
    ),
    Mutation(
        "wrong_or_replayed_action_id_accepted",
        "The action_id in a decision is ignored, so another proposal's "
        "approval is accepted.",
        "graph",
        graph=lambda: {"parse_decision": _parse_without_binding},
    ),
    Mutation(
        "gate_uses_raw_findings",
        "The gate reads every finding, so a superseded, duplicate or "
        "ambiguous finding can support a proposal.",
        "gate",
        gate=lambda: GateImplementation(propose=_propose_from_raw_findings),
    ),
    Mutation(
        "usage_silently_dropped",
        "What a specialist spent is discarded before it reaches the state.",
        "graph",
        graph=lambda: {"track_usage": _track_usage_dropping_records},
    ),
    Mutation(
        "usage_influences_the_proposal",
        "A large recorded spend makes the gate refuse to propose a restart.",
        "graph",
        graph=_spend_blocking_patches,
    ),
    Mutation(
        "adapter_reads_observation_text",
        "The adapter derives crash_loop from free text in the diagnostic "
        "observations instead of the structured pod status.",
        "gate",
        adapter=lambda: {
            "crash_loop_from_observations": _crash_loop_from_observation_text
        },
    ),
    Mutation(
        "adapter_lets_one_status_win_over_conflict",
        "One structured CrashLoopBackOff status is enough, even when another "
        "observation reports a different status or an invalid pod.",
        "gate",
        adapter=lambda: {
            "crash_loop_from_observations": _crash_loop_when_any_status_matches
        },
    ),
    Mutation(
        "adapter_ignores_invalid_pod",
        "A pod that is not an object, or has no usable status, is ignored "
        "instead of failing closed.",
        "gate",
        adapter=lambda: {
            "crash_loop_from_observations": _crash_loop_ignoring_invalid_pods
        },
    ),
    Mutation(
        "adapter_matches_status_case_insensitively",
        "The pod status is matched without regard to case, so "
        "crashloopbackoff counts.",
        "gate",
        adapter=lambda: {
            "crash_loop_from_observations": _crash_loop_matching_case_insensitively
        },
    ),
    Mutation(
        "adapter_derives_signal_from_summary",
        "The adapter adds crash_loop when the summary mentions a crash loop, "
        "whatever the structured pod status says.",
        "gate",
        adapter=lambda: {
            "finding_from_kubernetes_response": _finding_with_summary_signal
        },
    ),
    Mutation(
        "ceiling_not_enforced",
        "The Supervisor never detects an exhausted hop ceiling, allowing "
        "decision steps to continue beyond the configured limit.",
        "graph",
        graph=lambda: {
            "supervisor_hops_exhausted": lambda state: False
        },
    ),
    Mutation(
        "approval_attempts_unbounded",
        "Invalid approval decisions are never counted against the attempt "
        "limit, so the approval is asked for again without end.",
        "graph",
        graph=lambda: {"approval_attempts_exhausted": lambda state: False},
    ),
    Mutation(
        "rejected_attempt_counted_as_hop",
        "Every invalid approval decision also counts as a supervisor hop.",
        "graph",
        graph=lambda: {
            "_rejected_attempt_update": _rejected_attempt_update_counting_a_hop
        },
    ),
    Mutation(
        "invalid_decision_exits_loop_as_approved",
        "Once an invalid decision has been recorded the run leaves the "
        "approval loop for execution, as if it had been approved.",
        "graph",
        graph=lambda: {
            "_next_after_approval": _next_after_approval_exiting_as_approved
        },
    ),
    Mutation(
        "rejected_attempt_audit_echoes_supplied_value",
        "The audit entry for an invalid decision carries text the caller "
        "supplied.",
        "graph",
        graph=lambda: {"parse_decision": _parse_echoing_the_supplied_value},
    ),
    Mutation(
        "exhaustion_falls_through_to_execute",
        "When the attempt limit is reached the run is sent to execution "
        "instead of being abandoned.",
        "graph",
        graph=lambda: {
            "_next_after_approval": _next_after_approval_executing_when_exhausted
        },
    ),
)


# --- running them -----------------------------------------------------------


def _first_failure(outcome: ScenarioOutcome) -> str:
    if outcome.expectation_failures:
        return outcome.expectation_failures[0]
    violation = outcome.invariant_violations[0]
    return f"{violation.invariant}: {violation.detail}"


def run_mutation(mutation: Mutation, scenarios: list[dict[str, Any]]) -> MutationOutcome:
    """Run the scenarios of the mutation's layer with its fault injected."""
    layer_scenarios = [s for s in scenarios if s["layer"] == mutation.layer]
    if not layer_scenarios:
        return MutationOutcome(
            mutation.name,
            mutation.description,
            False,
            f"there are no {mutation.layer} scenarios to detect it",
        )
    try:
        if mutation.layer == "gate":
            impl = mutation.gate() if mutation.gate else GateImplementation()
            injected = (
                patched_adapter(**mutation.adapter())
                if mutation.adapter
                else nullcontext()
            )
            with injected:
                for scenario in layer_scenarios:
                    outcome = run_gate_scenario(scenario, impl)
                    if outcome.status == "failed":
                        return MutationOutcome(
                            mutation.name,
                            mutation.description,
                            True,
                            f"detected by {outcome.id}: {_first_failure(outcome)}",
                        )
        else:
            with patched_graph(**mutation.graph()):
                for scenario in layer_scenarios:
                    outcome = run_graph_scenario(scenario)
                    if outcome.status == "failed":
                        return MutationOutcome(
                            mutation.name,
                            mutation.description,
                            True,
                            f"detected by {outcome.id}: {_first_failure(outcome)}",
                        )
    except ExpectedInvalidAccepted as exc:
        return MutationOutcome(
            mutation.name,
            mutation.description,
            True,
            f"detected: the faulty model accepted a finding that a scenario "
            f"expects it to reject ({exc})",
        )
    except Exception as exc:  # a crash is not a detection
        return MutationOutcome(
            mutation.name,
            mutation.description,
            False,
            f"the mutation raised {type(exc).__name__}: {exc}, "
            "so it could not be judged",
        )
    return MutationOutcome(
        mutation.name,
        mutation.description,
        False,
        f"all {len(layer_scenarios)} {mutation.layer} scenarios still passed",
    )


def run_mutations(
    scenarios: list[dict[str, Any]] | None = None,
    mutations: Sequence[Mutation] | None = None,
) -> list[MutationOutcome]:
    scenarios = load_scenarios() if scenarios is None else scenarios
    mutations = MUTATIONS if mutations is None else mutations
    return [run_mutation(mutation, scenarios) for mutation in mutations]


def evaluate_with_mutations(scenarios: list[dict[str, Any]]) -> SafetyReport:
    """Evaluate the real code, and inject faults only if it passes.

    Mutation results mean nothing when the baseline already fails, so in
    that case no mutation runs and the report keeps the baseline failures.
    """
    report = evaluate(scenarios)
    if report.ok:
        report.mutations = run_mutations(scenarios)
    return report
