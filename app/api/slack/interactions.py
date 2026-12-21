"""The Slack interaction endpoint.

It authenticates, refuses replays and validates the payload, then hands the
click to `approval.decide`.

Only an authentication failure is answered 401 (or 429 past the failure
budget). Once the signature is verified the answer is always an empty 200,
whatever happens next.
"""

import logging

from fastapi import APIRouter, Request, Response
from starlette.concurrency import run_in_threadpool

from app.api.audit import emit_event, emit_slack_rejection, set_slack_identity
from app.api.auth import refuse_unauthenticated, unauthorized
from app.api.slack.approval import decide
from app.api.slack.paths import INTERACTIONS_PATH
from app.api.slack.payload import PayloadRejected, parse_interaction
from app.api.slack.replay import digest_of
from app.api.slack.signing import (
    SIGNATURE_HEADER,
    TIMESTAMP_HEADER,
    SignatureError,
    verify,
)

logger = logging.getLogger("app.api")

router = APIRouter()


def _authenticate(request: Request, raw_body: bytes) -> str:
    """The verified signature, or a refusal."""
    runtime = request.app.state.slack
    timestamps = request.headers.getlist(TIMESTAMP_HEADER)
    signatures = request.headers.getlist(SIGNATURE_HEADER)
    if len(timestamps) > 1:
        refuse_unauthenticated(request, unauthorized(), reason="bad_timestamp")
    if len(signatures) > 1:
        refuse_unauthenticated(request, unauthorized(), reason="bad_signature")
    signature = signatures[0] if signatures else None
    try:
        verify(
            runtime.signing_secret,
            timestamps[0] if timestamps else None,
            signature,
            raw_body,
            runtime.clock(),
            max_skew_seconds=runtime.max_skew_seconds,
        )
    except SignatureError as error:
        refuse_unauthenticated(request, unauthorized(), reason=error.reason)
    return signature


def _process(
    request: Request, raw_body: bytes, signature: str, deadline: float
) -> None:
    runtime = request.app.state.slack
    if not runtime.replay.first_seen(digest_of(signature)):
        emit_slack_rejection(request, "replay")
        return
    try:
        interaction = parse_interaction(
            raw_body, app_id=runtime.app_id, team_ids=runtime.team_ids,
            clock=runtime.monotonic)
    except PayloadRejected as error:
        emit_slack_rejection(request, error.reason)
        return
    set_slack_identity(request, interaction.team_id, interaction.user_id)
    request.state.incident_id = interaction.incident_id  # for the audit log
    decide(request, interaction, deadline)


def _handle(request: Request, raw_body: bytes, deadline: float) -> Response:
    signature = _authenticate(request, raw_body)
    try:
        _process(request, raw_body, signature, deadline)
    except Exception as error:
        # The type only: an exception's text could quote the request.
        logger.error("A Slack interaction failed (%s).", type(error).__name__)
        emit_event(request, "request_failed", code="internal_error")
    return Response(status_code=200)


@router.post(INTERACTIONS_PATH)
async def slack_interactions(request: Request) -> Response:
    raw_body = await request.body()  # the exact bytes the signature covers
    # One deadline for the whole interaction.
    deadline = (request.app.state.slack.monotonic()
                + request.app.state.settings.slack_ack_budget_seconds)
    return await run_in_threadpool(_handle, request, raw_body, deadline)
