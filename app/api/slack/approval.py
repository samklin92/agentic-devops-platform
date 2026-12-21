"""One verified Slack click, taken through the same checks as an API decision.

Nothing here is a second decision system: the principal comes from the link
file and the key file, and visibility, limits, authorization, the claim and
the graph are the ones the API uses.

A reply slot is reserved before anything is claimed. Replies about the state
of an incident go only to someone authorized to decide it; everyone else gets
the same generic text. A reply that cannot be delivered changes nothing.
"""

import logging
from concurrent.futures import Future
from dataclasses import dataclass
from functools import partial
from typing import Any

from fastapi import Request

from app.api import routes_decisions
from app.api.audit import emit_event, emit_slack_rejection
from app.api.auth import charge_principal
from app.api.authz import visible_record
from app.api.errors import ApiError
from app.api.graph_session import read_state
from app.api.runner import RunnerSaturated
from app.api.slack.message import (
    ApprovalSummary,
    build_decided_message,
    build_exhausted_message,
    build_reply,
    summarize,
)
from app.api.slack.payload import Interaction
from app.api.slack.responder import (
    INLINE_TIMEOUT_SECONDS,
    Delivery,
    ResponderError,
    log_failure,
    reserve_delivery,
)

logger = logging.getLogger("app.api")

# With less than this left, nothing is claimed.
CLAIM_FLOOR_SECONDS = 0.25
REASON = "Decided via Slack"


@dataclass
class _Progress:
    authorized: bool = False  # may this person hear about the incident's state?
    handed_off: bool = False  # does a late callback own the delivery now?


def decide(request: Request, interaction: Interaction, deadline: float) -> None:
    runtime = request.app.state.slack
    delivery = reserve_delivery(runtime.runner, interaction.channel, runtime.responder)
    if delivery is None:
        emit_slack_rejection(request, "busy", incident_id=interaction.incident_id)
        try:
            runtime.responder.post(
                interaction.channel, build_reply("busy"), timeout=INLINE_TIMEOUT_SECONDS)
        except ResponderError as error:
            log_failure(error)
        return

    progress = _Progress()
    try:
        try:
            message = _reply_for(request, interaction, deadline, delivery, progress)
        except Exception as error:
            logger.error("A Slack decision failed (%s).", type(error).__name__)
            emit_event(request, "request_failed", code="internal_error")
            message = build_reply("failed" if progress.authorized else "generic")
        if message is not None:
            delivery.submit_payload(message)
    finally:
        # A slot handed to a late callback must outlive this request.
        if not progress.handed_off:
            delivery.release()  # does nothing once submitted


def _audit_refusal(request: Request, error: ApiError) -> None:
    if not error.audited:
        emit_event(request, "request_rejected", status=error.status_code,
                   code=error.code, reason=error.reason)


def _turn_away(request: Request, reason: str, incident_id: str, reply: str) -> dict[str, Any]:
    emit_slack_rejection(request, reason, incident_id=incident_id)
    return build_reply(reply)


def _reply_for(
    request: Request,
    interaction: Interaction,
    deadline: float,
    delivery: Delivery,
    progress: _Progress,
) -> dict[str, Any] | None:
    """The message to send, or None when a late callback will send it."""
    state = request.app.state
    runtime = state.slack
    incident_id = interaction.incident_id

    if runtime.links is None:
        return _turn_away(request, "links_unavailable", incident_id, "generic")
    found = runtime.links.resolve(interaction.team_id, interaction.user_id)
    if found.status != "linked":
        return _turn_away(request, found.status, incident_id, "generic")
    # Roles are read from the key file now, never remembered or taken from Slack.
    principal = state.authenticator.principal_for(found.principal)
    if principal is None:
        return _turn_away(request, "link_inactive", incident_id, "generic")
    request.state.principal_id = principal.id

    try:
        charge_principal(request, principal)
        record = visible_record(state.registry, principal, incident_id)
        routes_decisions.charge_and_authorize(request, principal, record)
    except ApiError as error:
        _audit_refusal(request, error)
        if error.status_code == 429:
            return _rate_limited_reply(request, principal, incident_id, error)
        return build_reply("generic")
    progress.authorized = True

    pending = None
    if record.run_state == "awaiting_approval":
        _, pending = read_state(
            state.settings.checkpoint_db_path, state.investigators, incident_id)
    if pending is None or pending.get("action_id") != interaction.action_id:
        return _turn_away(request, "stale_action", incident_id, "stale")
    # Before submitting: the proposal is gone from the state afterwards.
    summary = summarize(incident_id, pending)

    remaining = deadline - runtime.monotonic()
    if remaining < CLAIM_FLOOR_SECONDS:
        return _turn_away(request, "busy", incident_id, "busy")
    body = {"approved": interaction.approve, "action_id": pending["action_id"],
            "reason": REASON}
    try:
        outcome = routes_decisions.submit_decision(
            request, record, principal, body, wait_seconds=remaining, via="slack")
    except RunnerSaturated:
        return _turn_away(request, "busy", incident_id, "busy")
    except ApiError as error:  # another decision got the claim first
        _audit_refusal(request, error)
        return build_reply("stale")

    message_for = partial(
        _outcome_message, summary=summary, principal_id=principal.id,
        approve=interaction.approve)
    if outcome.kind == "timeout":
        progress.handed_off = True
        outcome.future.add_done_callback(partial(_deliver_late, delivery, message_for))
        return None
    return message_for(outcome.kind)


def _rate_limited_reply(
    request: Request, principal, incident_id: str, error: ApiError
) -> dict[str, Any]:
    """The retry time, but only for someone who could have decided."""
    state = request.app.state
    try:
        record = visible_record(state.registry, principal, incident_id)
        routes_decisions.authorize_decision(  # pure: charges nothing
            principal, record,
            allow_self_approval=state.settings.allow_self_approval)
    except ApiError:
        return build_reply("generic")
    retry = min(max(int(error.headers["Retry-After"]), 1), 3600)
    return build_reply("rate_limited", retry_after=retry)


def _outcome_message(
    kind: str, *, summary: ApprovalSummary, principal_id: str, approve: bool
) -> dict[str, Any]:
    if kind == "applied":
        return build_decided_message(
            summary, "approved" if approve else "rejected", principal_id)
    if kind == "exhausted":
        return build_exhausted_message(summary)
    # "rejected" means the graph found the decision invalid, not a human Reject.
    if kind == "rejected":
        return build_reply("not_accepted")
    return build_reply("stale" if kind == "stale" else "failed")


def _deliver_late(delivery: Delivery, message_for, future: Future) -> None:
    """Runs on the graph worker: it only queues. The message is built later."""

    def build() -> dict[str, Any]:
        if future.cancelled() or future.exception() is not None:
            return build_reply("failed")
        return message_for(future.result().kind)

    try:
        delivery.submit(build)
    except Exception as error:
        logger.warning("Late Slack reply not queued (%s).", type(error).__name__)
