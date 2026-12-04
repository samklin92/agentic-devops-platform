"""One error format, and nothing in it that the caller or the server supplied.

Every error is {"error": {"code": ..., "message": ..., "details": [...]}}.
Validation errors report where a problem is and its type, never the value
sent, a field name the caller invented, or the framework's own message
(which can quote the input). An unexpected failure is logged in full on
the server and answered with a fixed message.
"""

import logging
import re
from collections.abc import Mapping
from http import HTTPStatus
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api.runner import RunnerSaturated

logger = logging.getLogger("app.api")

_LOCATIONS = {"body", "query", "path", "header", "cookie"}
_CODES = {
    400: "bad_request",
    401: "unauthorized",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    409: "conflict",
    413: "payload_too_large",
    422: "invalid_request",
    429: "rate_limited",
    503: "server_busy",
}


class ApiError(Exception):
    """An error the API raises on purpose, with a fixed code and message."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        headers: Mapping[str, str] | None = None,
        details: list[dict[str, Any]] | None = None,
        reason: str | None = None,
    ) -> None:
        super().__init__(code)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.headers = dict(headers or {})
        self.details = details
        # Why, in a fixed vocabulary. For the audit log only: never sent to callers.
        self.reason = reason
        # True once a specific audit event has recorded this rejection, so the
        # global handler does not record it a second time.
        self.audited = False


def error_response(
    status_code: int,
    code: str,
    message: str,
    details: list[dict[str, Any]] | None = None,
    headers: Mapping[str, str] | None = None,
) -> JSONResponse:
    body: dict[str, Any] = {"code": code, "message": message}
    if details is not None:
        body["details"] = details
    return JSONResponse(
        {"error": body}, status_code=status_code, headers=dict(headers or {})
    )


_FIELD_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


def _safe_detail(error: Mapping[str, Any]) -> dict[str, Any]:
    kind = str(error.get("type", "invalid"))
    safe: list[Any] = []
    for part in error.get("loc", ()):
        if isinstance(part, int):
            safe.append(part)
        elif isinstance(part, str) and (part in _LOCATIONS or _FIELD_NAME.match(part)):
            safe.append(part)
        else:
            safe.append("*")
    if kind == "extra_forbidden" and len(safe) > 1:
        # The last part is a field name the caller chose.
        safe[-1] = "*"
    return {"loc": safe, "type": kind}


def install_error_handlers(app: FastAPI) -> None:
    # Imported here: the audit module needs the rate limiter, which needs ApiError.
    from app.api.audit import emit_event

    @app.exception_handler(ApiError)
    async def handle_api_error(request: Request, exc: ApiError) -> JSONResponse:
        if not exc.audited:
            emit_event(request, "request_rejected", status=exc.status_code,
                       code=exc.code, reason=exc.reason)
        return error_response(
            exc.status_code,
            exc.code,
            exc.message,
            details=exc.details,
            headers=exc.headers,
        )

    @app.exception_handler(RunnerSaturated)
    async def handle_saturated(request: Request, exc: RunnerSaturated) -> JSONResponse:
        emit_event(request, "request_rejected", status=503, code="server_busy",
                   reason="no_capacity")
        retry_after = request.app.state.settings.retry_after_seconds
        return error_response(
            503,
            "server_busy",
            "The service is at capacity. Retry later.",
            headers={"Retry-After": str(retry_after)},
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        emit_event(request, "request_rejected", status=422, code="invalid_request",
                   reason="validation")
        return error_response(
            422,
            "invalid_request",
            "The request is not valid.",
            details=[_safe_detail(error) for error in exc.errors()],
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http(
        request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        try:
            message = HTTPStatus(exc.status_code).phrase
        except ValueError:
            message = "Error"
        emit_event(request, "request_rejected", status=exc.status_code,
                   code=_CODES.get(exc.status_code, "http_error"))
        return error_response(
            exc.status_code,
            _CODES.get(exc.status_code, "http_error"),
            message,
            headers=exc.headers,
        )

    @app.exception_handler(Exception)
    async def handle_unexpected(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled error in %s %s", request.method, request.url.path)
        emit_event(request, "request_failed", status=500, code="internal_error")
        # Starlette answers an unhandled error from outside every middleware, so
        # the request id middleware never sees this response: add the id here.
        request_id = getattr(request.state, "request_id", None)
        return error_response(
            500, "internal_error", "The server could not complete the request.",
            headers={"X-Request-ID": request_id} if request_id else None,
        )
