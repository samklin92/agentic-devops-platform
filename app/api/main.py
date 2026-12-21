"""The app factory.

Components are built here, not at import time, so a test can pass its own
settings, registry, runner and scripted investigators, and two apps never
share state.
"""

import asyncio
import logging
import os
from collections.abc import Callable, Mapping
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from starlette.types import Scope

from app.api.apikeys import ApiKeyAuthenticator
from app.api.audit import AuditSink, LoggingAuditSink, emit_event
from app.api.auth import Authenticator, DenyAllAuthenticator
from app.api.body_limit import BodyLimitMiddleware
from app.api.errors import install_error_handlers
from app.api.graph_session import initialize_checkpoint_db
from app.api.investigators import default_investigators, validate_investigators
from app.api.ratelimit import Limiters, build_limiters
from app.api.reconcile import reconcile_deciding
from app.api.registry import IncidentRegistry, SqliteIncidentRegistry
from app.api.requestid import RequestIdMiddleware
from app.api.routes_decisions import router as decisions_router
from app.api.routes_incidents import router as incidents_router
from app.api.runner import BoundedRunner
from app.api.settings import Settings
from app.api.slack.interactions import router as slack_router
from app.api.slack.links import SlackLinks
from app.api.slack.paths import INTERACTIONS_PATH
from app.api.slack.responder import SlackResponder
from app.api.slack.runtime import build_slack_runtime
from app.supervisor.investigators import Investigator

logger = logging.getLogger("app.api")


def create_app(
    settings: Settings | None = None,
    investigators: Mapping[str, Investigator] | None = None,
    registry: IncidentRegistry | None = None,
    runner: BoundedRunner | None = None,
    authenticator: Authenticator | None = None,
    limiters: Limiters | None = None,
    audit_sink: AuditSink | None = None,
    slack_links: SlackLinks | None = None,
    slack_responder: SlackResponder | None = None,
    slack_runner: BoundedRunner | None = None,
    slack_clock: Callable[[], float] | None = None,
    slack_monotonic: Callable[[], float] | None = None,
) -> FastAPI:
    settings = settings or Settings()
    investigators = validate_investigators(
        investigators if investigators is not None else default_investigators()
    )
    owns_runner = runner is None
    owns_slack_runner = slack_runner is None
    registry = registry or SqliteIncidentRegistry(settings.registry_db_path)
    runner = runner or BoundedRunner(settings.worker_count, settings.queue_limit)
    initialize_checkpoint_db(settings.checkpoint_db_path)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        # A restart cut short every run that was queued or running. A run
        # waiting for a decision keeps its pause in the checkpoint.
        ended = registry.mark_interrupted()
        if ended:
            logger.warning("Marked %d interrupted run(s) after restart.", ended)
        # Incidents caught mid-decision are settled from their checkpoints.
        # On a worker thread: the graph must never run on the event loop.
        await asyncio.to_thread(
            reconcile_deciding, registry, settings.checkpoint_db_path, investigators)
        yield
        if owns_runner:
            runner.shutdown()
        # After the graph's runner, so a finishing decision can still reply.
        if app.state.slack is not None and owns_slack_runner:
            app.state.slack.runner.shutdown()

    docs = {} if settings.expose_docs else {
        "docs_url": None, "redoc_url": None, "openapi_url": None,
    }
    app = FastAPI(title="Agentic DevOps Platform", lifespan=lifespan, **docs)
    app.state.settings = settings
    app.state.investigators = investigators
    app.state.registry = registry
    app.state.runner = runner
    # Without an authenticator every protected endpoint answers 401. A key
    # file that cannot be used is the same thing: see apikeys.py.
    if authenticator is None:
        authenticator = (
            ApiKeyAuthenticator(settings.api_keys_path)
            if settings.api_keys_path
            else DenyAllAuthenticator()
        )
    app.state.authenticator = authenticator
    app.state.limiters = limiters or build_limiters(settings)
    app.state.audit_sink = audit_sink or LoggingAuditSink()

    def report_body_rejection(scope: Scope, status: int, code: str) -> None:
        emit_event(Request(scope), "request_rejected", status=status, code=code,
                   reason="body_limit")

    # The last middleware added is the outermost: every response, including the
    # ones the body limit produces itself, carries a request id.
    app.add_middleware(BodyLimitMiddleware, max_bytes=settings.max_body_bytes,
                       reporter=report_body_rejection,
                       path_limits=(
                           {INTERACTIONS_PATH: settings.slack_max_body_bytes}
                           if settings.slack_enabled else None))
    app.add_middleware(RequestIdMiddleware)
    install_error_handlers(app)
    app.include_router(incidents_router)
    app.include_router(decisions_router)
    # Without slack_enabled there is no runtime and no route (404).
    app.state.slack = None
    if settings.slack_enabled:
        app.state.slack = build_slack_runtime(
            settings, links=slack_links, responder=slack_responder, runner=slack_runner,
            clock=slack_clock, monotonic=slack_monotonic)
        app.include_router(slack_router)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    return app


def create_app_from_env() -> FastAPI:
    """Build the app from API_* environment variables.

    For `uvicorn app.api.main:create_app_from_env --factory`. Run ONE worker:
    rate-limit state is in memory, so each extra process would have its own
    buckets and multiply every limit. `python -m app.api.serve` does this for
    you and also refuses an unsafe proxy setting.
    """
    from app.api.settings import Settings as _Settings

    return create_app(_Settings.from_env(os.environ))
