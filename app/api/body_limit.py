"""Reject oversized request bodies before a route reads them.

Checks Content-Length first, then counts the bytes actually received, so a
chunked body without a Content-Length is stopped too.
"""

import json
from collections.abc import Callable, Mapping

from starlette.types import ASGIApp, Message, Receive, Scope, Send


class _TooLarge(Exception):
    pass


def _error_body(code: str, message: str) -> bytes:
    return json.dumps({"error": {"code": code, "message": message}}).encode()


def _route_path(scope: Scope) -> str:
    """The path as routing sees it: root_path removed only if it leads the path."""
    path: str = scope["path"]
    root = scope.get("root_path", "")
    if root and path.startswith(root + "/"):
        return path[len(root):]
    return path


class BodyLimitMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        max_bytes: int,
        reporter: Callable[[Scope, int, str], None] | None = None,
        path_limits: Mapping[str, int] | None = None,
    ) -> None:
        self.app = app
        self.max_bytes = max_bytes
        self.reporter = reporter
        # Exact paths with an allowance of their own.
        self.path_limits = dict(path_limits or {})

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        max_bytes = self.path_limits.get(_route_path(scope), self.max_bytes)
        declared = dict(scope["headers"]).get(b"content-length")
        if declared is not None:
            try:
                size = int(declared)
                if size < 0:
                    raise ValueError
            except ValueError:
                self._report(scope, 400, "invalid_content_length")
                await self._reject(send, 400, "invalid_content_length",
                                   "Content-Length is not valid.")
                return
            if size > max_bytes:
                self._report(scope, 413, "payload_too_large")
                await self._reject(send, 413, "payload_too_large",
                                   "The request body is too large.")
                return

        received = 0
        rejected = False

        async def limited_receive() -> Message:
            nonlocal received, rejected
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > max_bytes and not rejected:
                    rejected = True
                    self._report(scope, 413, "payload_too_large")
                    await self._reject(send, 413, "payload_too_large",
                                       "The request body is too large.")
                    raise _TooLarge
            return message

        async def guarded_send(message: Message) -> None:
            # After the 413 nothing else may reach the client, including the
            # 500 that the framework would try to send for the aborted read.
            if not rejected:
                await send(message)

        try:
            await self.app(scope, limited_receive, guarded_send)
        except _TooLarge:
            return

    def _report(self, scope: Scope, status: int, code: str) -> None:
        if self.reporter is not None:
            self.reporter(scope, status, code)

    @staticmethod
    async def _reject(send: Send, status: int, code: str, message: str) -> None:
        body = _error_body(code, message)
        await send({
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
            ],
        })
        await send({"type": "http.response.body", "body": body})
