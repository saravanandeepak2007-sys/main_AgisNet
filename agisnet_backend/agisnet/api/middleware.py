"""Pure-ASGI middleware: request id, hard body-size cap (also for chunked uploads), security headers, ONE safe log line.

The log line holds the method, a route LABEL from a fixed set (never the raw path or query), the status, the duration and the
request id. Nothing from the body, headers or query is logged.
"""
from __future__ import annotations

import logging
import time
import uuid
from typing import Awaitable, Callable, Dict, FrozenSet

from ..contracts import CONTRACT_VERSION
from .contract import API_VERSION, HEADER_API_VERSION, HEADER_CONTRACT_VERSION
from .errors import MESSAGES

log = logging.getLogger("agisnet.api")

_SECURITY_HEADERS = (
    (b"cache-control", b"no-store"),
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (HEADER_API_VERSION.encode(), API_VERSION.encode()),                    # versions travel on EVERY response, errors included
    (HEADER_CONTRACT_VERSION.encode(), CONTRACT_VERSION.encode()),
)


def standard_headers(request_id: str) -> Dict[str, str]:
    """The headers every response must carry. Needed by the 500 handler: Starlette builds an unhandled-exception response in its
    OUTERMOST layer, which sits outside this middleware, so that one response would otherwise go out without them."""
    h = {k.decode(): v.decode() for k, v in _SECURITY_HEADERS}
    h["x-request-id"] = request_id
    return h


class _TooLarge(Exception):
    pass


class SecurityMiddleware:
    def __init__(self, app, *, max_body_bytes: int, known_routes: FrozenSet[str], clock: Callable[[], float] = time.monotonic) -> None:
        self.app, self.max_body, self.routes, self.clock = app, max_body_bytes, known_routes, clock

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        rid = uuid.uuid4().hex  # always server-generated: a client-supplied id could forge log lines
        scope.setdefault("state", {})["request_id"] = rid
        started = self.clock()
        status = {"code": 0}
        sent_start = {"v": False}

        async def send_wrapper(message) -> None:
            if message["type"] == "http.response.start":
                sent_start["v"] = True
                status["code"] = message["status"]
                headers = [(k, v) for k, v in message.get("headers", []) if k.lower() not in {h for h, _ in _SECURITY_HEADERS} | {b"x-request-id", b"server"}]
                headers += list(_SECURITY_HEADERS) + [(b"x-request-id", rid.encode("ascii"))]
                message = {**message, "headers": headers}
            await send(message)

        declared = None
        for k, v in scope.get("headers", []):
            if k == b"content-length":
                try:
                    declared = int(v)
                except ValueError:
                    declared = -1
                break
        try:
            if declared is not None and (declared < 0 or declared > self.max_body):
                await self._too_large(send_wrapper, rid, malformed=declared < 0)
            else:
                received = {"n": 0}

                async def receive_wrapper():
                    message = await receive()
                    if message["type"] == "http.request":
                        received["n"] += len(message.get("body", b""))
                        if received["n"] > self.max_body:
                            raise _TooLarge()
                    return message

                await self.app(scope, receive_wrapper, send_wrapper)
        except _TooLarge:
            if not sent_start["v"]:
                await self._too_large(send_wrapper, rid, malformed=False)
        finally:
            path = scope.get("path", "")
            label = path if path in self.routes else "unmatched"
            log.info("request id=%s method=%s route=%s status=%s ms=%d", rid, scope.get("method", "?")[:8], label,
                     status["code"], int((self.clock() - started) * 1000))

    @staticmethod
    async def _too_large(send: Callable[[dict], Awaitable[None]], rid: str, *, malformed: bool) -> None:
        code, status = ("invalid_request", 400) if malformed else ("payload_too_large", 413)
        body = ('{"error":{"code":"%s","message":"%s","request_id":"%s"}}' % (code, MESSAGES[code], rid)).encode("ascii")
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()), (b"connection", b"close")]})
        await send({"type": "http.response.body", "body": body})
