"""The app factory.

Components are built here, not at import time, so a test can pass its own
settings, registry, runner and scripted investigators, and two apps never
share state.
"""

from collections.abc import Mapping
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api.body_limit import BodyLimitMiddleware
from app.api.errors import install_error_handlers
from app.api.graph_session import initialize_checkpoint_db
from app.api.investigators import default_investigators, validate_investigators
from app.api.registry import IncidentRegistry, SqliteIncidentRegistry
from app.api.runner import BoundedRunner
from app.api.settings import Settings
from app.supervisor.investigators import Investigator


def create_app(
    settings: Settings | None = None,
    investigators: Mapping[str, Investigator] | None = None,
    registry: IncidentRegistry | None = None,
    runner: BoundedRunner | None = None,
) -> FastAPI:
    settings = settings or Settings()
    investigators = validate_investigators(
        investigators if investigators is not None else default_investigators()
    )
    owns_runner = runner is None
    registry = registry or SqliteIncidentRegistry(settings.registry_db_path)
    runner = runner or BoundedRunner(settings.worker_count, settings.queue_limit)
    initialize_checkpoint_db(settings.checkpoint_db_path)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        yield
        if owns_runner:
            runner.shutdown()

    docs = {} if settings.expose_docs else {
        "docs_url": None, "redoc_url": None, "openapi_url": None,
    }
    app = FastAPI(title="Agentic DevOps Platform", lifespan=lifespan, **docs)
    app.state.settings = settings
    app.state.investigators = investigators
    app.state.registry = registry
    app.state.runner = runner

    app.add_middleware(BodyLimitMiddleware, max_bytes=settings.max_body_bytes)
    install_error_handlers(app)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    return app
