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
import asyncio
import threading
import time
from typing import Callable, Optional

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

from ..contracts import CONTRACT_VERSION, AnalysisResult
from ..core.settings import Settings
from ..email.database import check_database_connection
from ..orchestrator import AnalysisInputError, AnalysisService, is_effectively_empty
from .contract import API_VERSION, ERROR_RESPONSES, StatusResponse, build_openapi, url_ml_public_state
from .auth import TokenClaims, TokenError, verify_token
from .errors import ApiError, error_response
from .middleware import SecurityMiddleware, standard_headers
from .ratelimit import KeyedRateLimiter
from .schemas import ALLOWED_FIELDS, AnalyzeRequest

log = logging.getLogger("agisnet.api")
ROUTES = frozenset({
    "/", "/health", "/ready", "/v1/status", "/v1/analyze",
})
NO_TELEMETRY = {"tracing": False, "metrics": False, "logs": False, "operation_spans": False, "auto_configure": False}
DATABASE_READY_TIMEOUT_SECONDS = 6.0


class GmailConsentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    enabled: bool


class GmailOAuthStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    consent: bool


def create_gmail_router(service, authenticate, *, pubsub_audience: str, pubsub_service_account: str,
                        pubsub_subscription: Optional[str] = None):
    """Build Gmail endpoints inside the API boundary; service code stays framework agnostic."""
    from fastapi import APIRouter, HTTPException
    from starlette.concurrency import run_in_threadpool
    from ..email.service import EmailServiceError, decode_pubsub_envelope, parse_pubsub_push
    from ..email.google_client import GmailApiError

    router = APIRouter(prefix="/v1/email", tags=["email"])

    def owner(request: Request) -> str:
        return authenticate(request).install_id

    @router.post("/oauth/start")
    async def oauth_start(request: Request, body: GmailOAuthStartRequest) -> dict[str, str]:
        if body.consent is not True:
            raise HTTPException(422, detail="Explicit Gmail authorization consent is required")
        try:
            return {"authorization_url": await run_in_threadpool(service.start_oauth, owner(request))}
        except EmailServiceError as exc:
            raise HTTPException(exc.status, detail=exc.code) from None

    @router.get("/oauth/callback", response_class=HTMLResponse, include_in_schema=False)
    async def oauth_callback(request: Request, state: str = "", code: str = "", error: str = "") -> HTMLResponse:
        if (error or "error" in request.query_params or not state or not code
                or any(len(request.query_params.getlist(key)) != 1 for key in ("state", "code"))):
            return HTMLResponse("<html><body>AgisNet Gmail connection was not completed. Return to AgisNet and try again.</body></html>", status_code=400)
        try:
            await run_in_threadpool(service.complete_oauth, state=state, code=code)
        except Exception:
            return HTMLResponse("<html><body>AgisNet could not complete the Gmail connection. Return to AgisNet and reconnect.</body></html>", status_code=400)
        return HTMLResponse("<html><body>Gmail is connected to AgisNet. Return to AgisNet to review connection status.</body></html>")

    @router.get("/connections")
    async def connections(request: Request) -> dict:
        return {"connections": await run_in_threadpool(service.list_connections, owner(request))}

    @router.put("/connections/{connection_id}/full-content-consent")
    async def set_full_content_consent(connection_id: str, body: GmailConsentRequest, request: Request) -> dict:
        try:
            return await run_in_threadpool(service.set_full_content_consent, owner(request), connection_id, body.enabled)
        except EmailServiceError as exc:
            raise HTTPException(exc.status, detail=exc.code) from None

    @router.put("/connections/{connection_id}/cloud-analysis-consent")
    async def set_cloud_consent(connection_id: str, body: GmailConsentRequest, request: Request) -> dict:
        try:
            return await run_in_threadpool(service.set_cloud_analysis_consent, owner(request), connection_id, body.enabled)
        except EmailServiceError as exc:
            raise HTTPException(exc.status, detail=exc.code) from None

    @router.put("/connections/{connection_id}/external-url-analysis-consent")
    async def set_external_url_analysis_consent(connection_id: str, body: GmailConsentRequest, request: Request) -> dict:
        try:
            return await run_in_threadpool(service.set_external_url_analysis_consent, owner(request), connection_id, body.enabled)
        except EmailServiceError as exc:
            raise HTTPException(exc.status, detail=exc.code) from None

    @router.post("/connections/{connection_id}/sync")
    async def sync(connection_id: str, request: Request) -> dict:
        connections = await run_in_threadpool(service.list_connections, owner(request))
        if not any(row["id"] == connection_id for row in connections):
            raise HTTPException(404, detail="gmail_connection_not_found")
        try:
            return await run_in_threadpool(service.sync_connection, connection_id)
        except EmailServiceError as exc:
            raise HTTPException(exc.status, detail=exc.code) from None
        except GmailApiError as exc:
            raise HTTPException(exc.status_code, detail=exc.code) from None

    @router.get("/connections/{connection_id}/messages")
    async def messages(connection_id: str, request: Request, limit: int = 50,
                       search: Optional[str] = None, page_token: Optional[str] = None) -> dict:
        try:
            return await run_in_threadpool(
                service.list_message_page, owner(request), connection_id,
                limit=limit, search=search, page_token=page_token,
            )
        except EmailServiceError as exc:
            raise HTTPException(exc.status, detail=exc.code) from None

    @router.post("/connections/{connection_id}/messages/{message_id}/analyze")
    async def analyze_message(connection_id: str, message_id: str, request: Request) -> dict:
        try:
            return await run_in_threadpool(service.analyze_message, owner(request), connection_id, message_id)
        except EmailServiceError as exc:
            raise HTTPException(exc.status, detail=exc.code) from None
        except GmailApiError as exc:
            raise HTTPException(exc.status_code, detail=exc.code) from None

    @router.delete("/connections/{connection_id}")
    async def disconnect(connection_id: str, request: Request) -> dict[str, str]:
        try:
            return {"status": await run_in_threadpool(service.disconnect, owner(request), connection_id)}
        except EmailServiceError as exc:
            raise HTTPException(exc.status, detail=exc.code) from None

    @router.delete("/data")
    async def delete_all_email_data(request: Request) -> dict[str, int]:
        return await run_in_threadpool(service.delete_all_user_data, owner(request))

    @router.post("/webhooks/gmail", include_in_schema=False)
    async def gmail_webhook(request: Request) -> dict[str, bool]:
        scheme, separator, token = request.headers.get("authorization", "").partition(" ")
        if (len(request.headers.getlist("authorization")) != 1 or not separator or scheme.lower() != "bearer"
                or not token or len(token) > 8192 or any(c.isspace() for c in token)):
            raise HTTPException(401, detail="webhook_unauthorized")
        try:
            from google.auth.transport.requests import Request as GoogleRequest
            from google.oauth2 import id_token
            claims = await run_in_threadpool(id_token.verify_oauth2_token, token, GoogleRequest(), audience=pubsub_audience)
        except Exception:
            raise HTTPException(401, detail="webhook_unauthorized") from None
        if (not isinstance(claims, dict) or claims.get("email") != pubsub_service_account
                or claims.get("email_verified") is not True):
            raise HTTPException(401, detail="webhook_unauthorized")
        try:
            push_body = decode_pubsub_envelope(await request.body(), pubsub_subscription)
            message_id, account, history_id = parse_pubsub_push(push_body)
            accepted = await run_in_threadpool(service.process_pubsub_event, message_id, account, history_id)
        except EmailServiceError as exc:
            raise HTTPException(exc.status, detail=exc.code) from None
        except Exception:
            raise HTTPException(503, detail="webhook_processing_failed") from None
        return {"accepted": accepted}

    return router


def create_gmail_unavailable_router(authenticate):
    """Keep Gmail API paths explicit when the operator has not completed setup.

    All app-facing routes still require AgisNet authentication. Returning a stable
    configuration error lets clients distinguish an intentionally disabled Gmail
    integration from a stale backend URL or an unknown route.
    """
    from fastapi import APIRouter

    router = APIRouter(prefix="/v1/email", tags=["email"])

    @router.get("/oauth/callback", response_class=HTMLResponse, include_in_schema=False)
    async def oauth_callback_unavailable() -> HTMLResponse:
        return HTMLResponse(
            "<html><body>AgisNet Gmail is not configured. Return to AgisNet and contact the operator.</body></html>",
            status_code=503,
        )

    @router.api_route("/{email_path:path}", methods=["GET", "POST", "PUT", "DELETE"], include_in_schema=False)
    async def gmail_unavailable(email_path: str, request: Request) -> JSONResponse:
        authenticate(request)
        request_id = getattr(request.state, "request_id", "unknown")
        return error_response(503, "gmail_not_configured", request_id, standard_headers(request_id))

    return router


def _rid(request: Request) -> str:
    return getattr(request.state, "request_id", "unknown")


def create_app(settings: Settings, *, service: Optional[AnalysisService] = None, clock: Callable[[], float] = time.monotonic,
               wall_clock: Callable[[], float] = time.time) -> FastAPI:
    """``service`` defaults to the real wiring (real HTTPS transport, used only when a provider is configured). Tests inject a
    service built on a fake transport and must never construct one with the real transport."""
    svc = service or AnalysisService.from_settings(settings)
    dev_docs = settings.env not in {"prod", "staging"}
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
        # Only expose fixed Gmail codes understood by the clients. Never echo arbitrary detail.
        if request.url.path.startswith("/v1/email/") and isinstance(exc.detail, str) and exc.detail in {
            "gmail_body_analysis_disabled", "gmail_full_content_consent_required",
            "gmail_connection_not_found", "gmail_message_not_found", "gmail_read_scope_not_granted",
            "google_reauth_required", "gmail_api_permission_denied", "google_timeout",
            "email_sync_failed", "google_unavailable", "email_analysis_unavailable",
            "gmail_consent_changed", "gmail_revocation_pending",
        }:
            code = exc.detail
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
        if not settings.auth_configured():
            return JSONResponse({"status": "not_ready", "reason": "auth_not_configured"}, status_code=503)

        # The engine is installed on app.state only when Gmail's complete database-backed
        # configuration is enabled. Do not make the stateless analysis API depend on PostgreSQL.
        database_engine = getattr(app.state, "gmail_database_engine", None)
        if settings.env == "staging" and database_engine is None:
            return JSONResponse({"status": "not_ready", "reason": "gmail_not_configured"}, status_code=503)
        if database_engine is not None:
            try:
                await asyncio.wait_for(
                    run_in_threadpool(check_database_connection, database_engine, gmail_schema=True)
                    if settings.env == "staging" else run_in_threadpool(check_database_connection, database_engine),
                    timeout=DATABASE_READY_TIMEOUT_SECONDS,
                )
            except Exception:
                # Never return SQLAlchemy exception text or a credential-bearing DSN.
                return JSONResponse({"status": "not_ready", "reason": "database_unavailable"}, status_code=503)
        return JSONResponse({"status": "ready"})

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

    gmail_enabled = settings.gmail_integration_configured()
    if gmail_enabled:
        from ..email.crypto import EmailTokenCipher
        from ..email.database import create_database_engine, create_session_factory
        from ..email.service import GmailEmailService, config_from_settings

        gmail_config = config_from_settings(settings)
        database_engine = create_database_engine(settings.database_url.get_secret_value())  # type: ignore[union-attr]
        app.state.gmail_database_engine = database_engine
        email_service = GmailEmailService(
            create_session_factory(database_engine),
            EmailTokenCipher.from_settings(settings),
            gmail_config,
            analysis_service=svc,
        )
        app.state.gmail_email_service = email_service
        app.include_router(create_gmail_router(
            email_service, authenticate,
            pubsub_audience=settings.google_pubsub_audience or "",
            pubsub_service_account=settings.google_pubsub_service_account or "",
            pubsub_subscription=settings.google_pubsub_subscription,
        ))
    else:
        app.include_router(create_gmail_unavailable_router(authenticate))

    app.openapi = lambda: app.openapi_schema or setattr(app, "openapi_schema", build_openapi(app)) or app.openapi_schema  # type: ignore[method-assign]
    email_routes = frozenset({
        "/v1/email/oauth/start", "/v1/email/oauth/callback", "/v1/email/connections",
        "/v1/email/connections/{connection_id}/full-content-consent",
        "/v1/email/connections/{connection_id}/cloud-analysis-consent",
        "/v1/email/connections/{connection_id}/external-url-analysis-consent",
        "/v1/email/connections/{connection_id}/messages",
        "/v1/email/connections/{connection_id}/messages/{message_id}/analyze",
        "/v1/email/webhooks/gmail", "/v1/email/data",
    })
    app.add_middleware(SecurityMiddleware, max_body_bytes=settings.max_request_bytes, known_routes=ROUTES | email_routes)
    return app
