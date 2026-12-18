"""FastAPI application factory (Step 7).

Endpoints
  GET  /            public service landing response
  GET  /health      public liveness, no dependencies, constant body
  GET  /ready       public readiness: 200 only when token auth is configured
  GET  /v1/status   authenticated: configuration booleans and limits (never secrets)
  POST /v1/analyze  authenticated: {"text", "kind"?, "sender"?} -> the Step 2 ``AnalysisResult`` contract

Guarantees (each covered by tests): no request body, URL, query, header value or key is ever logged or echoed; validation
errors name only known field names; every error uses one static shape; no CORS (native app only); docs UI disabled and the
OpenAPI document exposed only outside prod; the body is size-capped before parsing; analysis runs under a concurrency cap.
"""
from __future__ import annotations

import logging
import threading
import time
from typing import Callable, Optional

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

from ..contracts import CONTRACT_VERSION, AnalysisResult
from ..core.settings import Settings
from ..orchestrator import AnalysisInputError, AnalysisService, is_effectively_empty
from .contract import API_VERSION, ERROR_RESPONSES, StatusResponse, build_openapi, url_ml_public_state
from .auth import TokenClaims, TokenError, verify_token
from .errors import ApiError, error_response
from .middleware import SecurityMiddleware, standard_headers
from .ratelimit import KeyedRateLimiter
from .schemas import ALLOWED_FIELDS, AnalyzeRequest

log = logging.getLogger("agisnet.api")
ROUTES = frozenset({"/", "/health", "/ready", "/v1/status", "/v1/analyze"})
NO_TELEMETRY = {"tracing": False, "metrics": False, "logs": False, "operation_spans": False, "auto_configure": False}


def _rid(request: Request) -> str:
    return getattr(request.state, "request_id", "unknown")


def create_app(settings: Settings, *, service: Optional[AnalysisService] = None, clock: Callable[[], float] = time.monotonic,
               wall_clock: Callable[[], float] = time.time) -> FastAPI:
    """``service`` defaults to the real wiring (real HTTPS transport, used only when a provider is configured). Tests inject a
    service built on a fake transport and must never construct one with the real transport."""
    svc = service or AnalysisService.from_settings(settings)
    dev_docs = settings.env != "prod"
    # FastAPI >= 0.165 has built-in OpenTelemetry whose own docs say it records exception messages, stack traces and request
    # bodies. A message must never leave this process, so EVERY channel is switched off explicitly and auto-configuration
    # (which an environment variable could otherwise turn on) is refused.
    app = FastAPI(title="AgisNet", version="1.0", docs_url=None, redoc_url=None,
                  openapi_url="/openapi.json" if dev_docs else None, telemetry=NO_TELEMETRY)

    secret = settings.app_token_secret
    revoked = settings.revoked_install_set()
    install_limiter = KeyedRateLimiter(settings.rate_limit_per_minute, settings.rate_limit_burst, clock=clock)
    fail_limiter = KeyedRateLimiter(settings.auth_fail_limit_per_minute, max(3, settings.auth_fail_limit_per_minute // 4), clock=clock)
    slots = threading.BoundedSemaphore(settings.max_concurrent_analyses)

    # ------------------------------------------------------------------ errors (static messages only)
    @app.exception_handler(ApiError)
    async def _api_error(request: Request, exc: ApiError) -> JSONResponse:
        return error_response(exc.status, exc.code, _rid(request), exc.headers, exc.fields)

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "http_error")
        return error_response(exc.status_code, code, _rid(request), {"Allow": "GET, POST"} if exc.status_code == 405 else None)

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        return error_response(422, "invalid_request", _rid(request))  # never echo the input

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception) -> JSONResponse:
        log.error("unhandled error id=%s kind=%s", _rid(request), type(exc).__name__)  # class name only: messages can hold data
        return error_response(500, "internal_error", _rid(request), standard_headers(_rid(request)))

    # ------------------------------------------------------------------ auth + limits
    def authenticate(request: Request) -> TokenClaims:
        if not settings.auth_configured():
            raise ApiError(503, "auth_not_configured")
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        try:
            if scheme.lower() != "bearer" or not token.strip():
                raise TokenError("missing")
            claims = verify_token(token.strip(), secret, now=wall_clock(), revoked=revoked)  # type: ignore[arg-type]
        except TokenError as exc:
            ip = request.client.host if request.client else "unknown"
            ok, retry = fail_limiter.acquire(ip)
            log.info("auth failed id=%s reason=%s", _rid(request), exc.code)  # fixed reason code, never the token
            if not ok:
                raise ApiError(429, "rate_limited", {"Retry-After": str(retry)}) from None
            raise ApiError(401, "unauthorized", {"WWW-Authenticate": "Bearer"}) from None
        ok, retry = install_limiter.acquire(claims.install_id)
        if not ok:
            raise ApiError(429, "rate_limited", {"Retry-After": str(retry)})
        return claims

    # ------------------------------------------------------------------ routes
    @app.get("/", include_in_schema=False)
    async def root() -> dict:
        return {
            "service": "AgisNet",
            "status": "ok",
            "health": "/health",
            "ready": "/ready",
        }

    @app.get("/health", include_in_schema=False)
    async def health() -> dict:
        return {"status": "ok"}

    @app.get("/ready", include_in_schema=False)
    async def ready() -> JSONResponse:
        if settings.auth_configured():
            return JSONResponse({"status": "ready"})
        return JSONResponse({"status": "not_ready", "reason": "auth_not_configured"}, status_code=503)

    @app.get("/v1/status", response_model=StatusResponse, responses={k: ERROR_RESPONSES[k] for k in (401, 429, 503)})
    async def status(request: Request) -> dict:
        authenticate(request)
        s = settings.safe_summary()
        return {"api_version": API_VERSION, "contract_version": CONTRACT_VERSION,
                "providers_configured": s["providers_configured"], "url_ml_enabled": False,  # no model is ever loaded in this build
                "url_ml": url_ml_public_state(settings),
                "max_message_chars": s["max_message_chars"], "max_urls_per_message": s["max_urls_per_message"],
                "max_request_bytes": s["max_request_bytes"], "rate_limit_per_minute": s["rate_limit_per_minute"]}

    @app.post("/v1/analyze", response_model=AnalysisResult, responses=ERROR_RESPONSES,
              openapi_extra={"requestBody": {"required": True, "content": {"application/json": {"schema": AnalyzeRequest.model_json_schema()}}}})
    async def analyze(request: Request) -> AnalysisResult:
        authenticate(request)
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            raise ApiError(415, "unsupported_media_type")
        raw = await request.body()  # already size-capped by the middleware
        try:
            req = AnalyzeRequest.model_validate_json(raw)
        except ValidationError as exc:
            names = sorted({str(e["loc"][0]) for e in exc.errors() if e.get("loc") and str(e["loc"][0]) in ALLOWED_FIELDS})
            raise ApiError(422, "invalid_request", fields=names or ["body"]) from None
        if is_effectively_empty(req.text):
            raise ApiError(422, "empty_message", fields=["text"])
        if len(req.text) > settings.max_message_chars:
            raise ApiError(413, "message_too_long", fields=["text"])
        if not slots.acquire(blocking=False):
            raise ApiError(503, "busy", {"Retry-After": "2"})
        try:
            return await run_in_threadpool(svc.analyze, req.text, kind=req.kind, sender=req.sender)
        except AnalysisInputError as exc:  # defence in depth: the service re-validates
            raise ApiError(413 if exc.code == "message_too_long" else 422, exc.code) from None
        finally:
            slots.release()

    app.openapi = lambda: app.openapi_schema or setattr(app, "openapi_schema", build_openapi(app)) or app.openapi_schema  # type: ignore[method-assign]
    app.add_middleware(SecurityMiddleware, max_body_bytes=settings.max_request_bytes, known_routes=ROUTES)
    return app
