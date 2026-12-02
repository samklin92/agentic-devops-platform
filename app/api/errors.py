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
    ) -> None:
        super().__init__(code)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.headers = dict(headers or {})
        self.details = details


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
    @app.exception_handler(ApiError)
    async def handle_api_error(request: Request, exc: ApiError) -> JSONResponse:
        return error_response(
            exc.status_code,
            exc.code,
            exc.message,
            details=exc.details,
            headers=exc.headers,
        )

    @app.exception_handler(RunnerSaturated)
    async def handle_saturated(request: Request, exc: RunnerSaturated) -> JSONResponse:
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
        return error_response(
            exc.status_code,
            _CODES.get(exc.status_code, "http_error"),
            message,
            headers=exc.headers,
        )

    @app.exception_handler(Exception)
    async def handle_unexpected(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled error in %s %s", request.method, request.url.path)
        return error_response(
            500, "internal_error", "The server could not complete the request."
        )
