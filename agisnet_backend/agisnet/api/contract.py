"""The Android-to-backend API contract, version 1 (Step 9). One place for everything a client may rely on.

This module holds NO behaviour of the analysis. It defines: the version numbers, the error catalogue, the stable enumerations,
the status-endpoint model, the recommended client retry policy, and the OpenAPI document builder.

Versioning rules (also in docs/API_CONTRACT.md):
  * The URL carries the major version (/v1/...). Every response carries X-AgisNet-Api-Version and X-AgisNet-Contract-Version.
  * Inside v1 the server may ONLY add: optional response fields, new enum values, new endpoints. Clients must ignore unknown
    fields and treat unknown enum values as the most cautious known value.
  * Removing or renaming a field, changing a type or meaning, or tightening a request is a breaking change: it needs /v2.
  * Requests are strict: an unknown request field is rejected (422) so a typo can never be silently ignored.
"""
from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

from .schemas import AnalyzeRequest
from ..contracts import CONTRACT_VERSION, ConfidenceLevel, ProviderVerdict, RiskCategory, RiskLevel, Severity, SignalSource

API_VERSION = "1"                                  # major version, also the /v1 URL prefix
API_PREFIX = "/v1"
API_DOC_VERSION = "1.0.0"                          # version of this API description (the OpenAPI info.version)
HEADER_API_VERSION = "x-agisnet-api-version"
HEADER_CONTRACT_VERSION = "x-agisnet-contract-version"
HEADER_REQUEST_ID = "x-request-id"


# ------------------------------------------------------------------------------------------- error catalogue
class ErrorSpec(BaseModel):
    model_config = ConfigDict(frozen=True)

    code: str
    statuses: List[int]
    retryable: bool
    retry_after_header: bool = False
    client_action: str


ERROR_CATALOGUE: Dict[str, ErrorSpec] = {s.code: s for s in (
    ErrorSpec(code="invalid_request", statuses=[400, 422], retryable=False,
              client_action="Fix the request body. `fields` names the offending fields (text, kind, sender, or body). Do not retry unchanged."),
    ErrorSpec(code="empty_message", statuses=[422], retryable=False, client_action="Nothing readable to analyse. Ask the user for the message."),
    ErrorSpec(code="message_too_long", statuses=[413], retryable=False,
              client_action="Shorten the text to `max_message_chars` (from /v1/status). Do not truncate silently: tell the user."),
    ErrorSpec(code="payload_too_large", statuses=[413], retryable=False, client_action="The whole request exceeds `max_request_bytes`. Send less."),
    ErrorSpec(code="unsupported_media_type", statuses=[415], retryable=False, client_action="Send Content-Type: application/json."),
    ErrorSpec(code="unauthorized", statuses=[401], retryable=False,
              client_action="The token is missing, invalid, expired or revoked (all look the same by design). Obtain a new token; do not loop."),
    ErrorSpec(code="rate_limited", statuses=[429], retryable=True, retry_after_header=True,
              client_action="Wait the number of seconds in Retry-After, then retry. Repeated failed sign-ins also return this."),
    ErrorSpec(code="busy", statuses=[503], retryable=True, retry_after_header=True,
              client_action="The server is at capacity. Wait Retry-After seconds, then retry."),
    ErrorSpec(code="auth_not_configured", statuses=[503], retryable=True,
              client_action="The server is not ready for requests. Retry later with backoff; this is not the user's fault."),
    ErrorSpec(code="gmail_not_configured", statuses=[503], retryable=False,
              client_action="Gmail is unavailable on this server. An operator must complete Gmail configuration; retry only after that is confirmed."),
    ErrorSpec(code="not_found", statuses=[404], retryable=False, client_action="Wrong path. Use the documented /v1 endpoints."),
    ErrorSpec(code="method_not_allowed", statuses=[405], retryable=False, client_action="Wrong HTTP method for this path (see the Allow header)."),
    ErrorSpec(code="internal_error", statuses=[500], retryable=True,
              client_action="Unexpected server error; nothing was stored. Retry at most once after a short backoff, then show a neutral message."),
    ErrorSpec(code="http_error", statuses=[], retryable=False, client_action="Any other HTTP error status. Treat as a failed check, never as safe."),
)}


class ErrorBody(BaseModel):
    code: str = Field(description="Stable machine-readable code. Clients must tolerate unknown codes.")
    message: str = Field(description="Static human-readable text. Never contains user input. Do not parse it.")
    request_id: str = Field(description="Server-generated id, also in the x-request-id header. Quote it when reporting a problem.")
    fields: Optional[List[str]] = Field(default=None, description="Only for 4xx validation errors: names of the offending request fields")


class ErrorEnvelope(BaseModel):
    error: ErrorBody


# ------------------------------------------------------------------------------------------- status endpoint
class UrlMlPublic(BaseModel):
    enabled: Literal[False] = Field(description="Always false in this build: no URL model is verified or loaded.")
    state: Literal["disabled", "unavailable"] = Field(
        description="disabled = switched off in server configuration; unavailable = switched on but no verified model is wired in")


class StatusResponse(BaseModel):
    api_version: str
    contract_version: str
    providers_configured: Dict[str, bool] = Field(description="Which external checks the server has credentials for. No keys, no values.")
    url_ml_enabled: Literal[False] = Field(description="Deprecated alias of url_ml.enabled, kept for compatibility. Always false.")
    url_ml: UrlMlPublic
    max_message_chars: int
    max_urls_per_message: int
    max_request_bytes: int
    rate_limit_per_minute: int


def url_ml_public_state(settings: Any) -> Dict[str, Any]:
    """What a client may be told about URL ML. Never reveals paths or hashes. 'enabled' is always False in this build."""
    return {"enabled": False, "state": "unavailable" if getattr(settings, "url_ml_enabled", False) else "disabled"}


# ------------------------------------------------------------------------------------------- stable enumerations
def _vals(enum_cls) -> List[str]:
    return [m.value for m in enum_cls]


ENUMS: Dict[str, List[str]] = {
    "risk_level": _vals(RiskLevel),
    "confidence_level": _vals(ConfidenceLevel),
    "risk_category": _vals(RiskCategory),
    "severity": _vals(Severity),
    "provider_verdict": _vals(ProviderVerdict),
    "signal_source": _vals(SignalSource),
    "low_risk_assurance": ["none", "limited", "reasonable"],
    "message_kind": ["sms", "email", "text"],
}

UNKNOWN_ENUM_RULE = ("Clients must accept enum values they do not know. Show an unknown risk_level as the most cautious level you know, "
                     "and an unknown provider verdict as 'could not be checked'. Never map an unknown value to safe.")

# Meaning of the failure/answer verdicts, for client display logic.
VERDICT_MEANING = {
    "listed": "answered: flagged by the source", "suspicious": "answered: suspicious",
    "clean": "answered: analysed and nothing found (not a guarantee)", "not_listed": "answered: absent from the source's list (NOT proof of safety)",
    "unknown": "no answer", "error": "no answer", "timeout": "no answer", "rate_limited": "no answer", "unavailable": "no answer",
    "not_configured": "no answer: server has no credentials for this source", "skipped_privacy": "not asked, to protect the user's privacy",
    "disabled": "not checked: provider is disabled by operator configuration",
}


# ------------------------------------------------------------------------------------------- client guidance
CLIENT_GUIDANCE: Dict[str, Any] = {
    "connect_timeout_seconds": 5,
    "read_timeout_seconds": 15,               # must exceed the server's own 8 s analysis deadline
    "max_retries": 2,
    "retry_on": ["rate_limited", "busy", "auth_not_configured", "internal_error", "network error", "timeout"],
    "backoff": {"base_seconds": 1, "cap_seconds": 30, "jitter": True, "honour_retry_after": True},
    "analysis_is_idempotent": True,           # no server state: repeating a request is safe
    "never": ["log or persist the message text", "log the token", "treat a failed or missing check as safe"],
}


# ------------------------------------------------------------------------------------------- endpoints table
ENDPOINTS: List[Dict[str, Any]] = [
    {"method": "GET", "path": "/", "auth": False, "purpose": "public service landing response"},
    {"method": "GET", "path": "/health", "auth": False, "purpose": "liveness; constant body, never calls a provider"},
    {"method": "GET", "path": "/ready", "auth": False, "purpose": "readiness; 503 until authentication is configured"},
    {"method": "GET", "path": "/v1/status", "auth": True, "purpose": "limits, versions, which checks are configured"},
    {"method": "POST", "path": "/v1/analyze", "auth": True, "purpose": "analyse one message; response body is AnalysisResult"},
]

ERROR_RESPONSES: Dict[int | str, Dict[str, Any]] = {
    s: {"model": ErrorEnvelope, "description": d} for s, d in {
        400: "Malformed Content-Length (invalid_request)", 401: "Missing, invalid, expired or revoked token (unauthorized)",
        413: "Body or message too large (payload_too_large, message_too_long)", 415: "Not application/json (unsupported_media_type)",
        422: "Invalid or empty request (invalid_request, empty_message)", 429: "Rate limited; honour Retry-After (rate_limited)",
        500: "Unexpected error (internal_error)", 503: "Busy or not ready; honour Retry-After when present (busy, auth_not_configured)"}.items()
}

_DESCRIPTION = (
    "Message-risk analysis for the AgisNet Android app. The analysis response is the AgisNet AnalysisResult contract. "
    "A risk score is NOT a probability and a LOW result is never a guarantee of safety. A check that failed or did not run is "
    "reported as such and is never treated as clean. Messages and URLs are processed in memory and never stored or logged.")


def build_openapi(app: Any) -> Dict[str, Any]:
    """FastAPI's generated document plus: bearer security, versions, the error catalogue and the stable enumerations."""
    from fastapi.openapi.utils import get_openapi

    schema = get_openapi(title="AgisNet API", version=API_DOC_VERSION, description=_DESCRIPTION, routes=app.routes)
    comps = schema.setdefault("components", {})
    comps.setdefault("securitySchemes", {})["bearerAuth"] = {
        "type": "http", "scheme": "bearer",
        "description": "App token issued by the backend operator (agt1.<install_id>.<expiry>.<signature>). Send as 'Authorization: Bearer <token>'."}
    for path, ops in schema.get("paths", {}).items():
        for op in ops.values():
            if path.startswith(API_PREFIX + "/"):
                op["security"] = [{"bearerAuth": []}]
    # The handler reads the body itself (after authentication and rate limiting), so FastAPI cannot see the request schema.
    # Without it an Android code generator would have no request type. Declare it explicitly.
    req_schema = AnalyzeRequest.model_json_schema(ref_template="#/components/schemas/{model}")
    request_defs = req_schema.get("$defs", {})
    for name, definition in request_defs.items():
        comps.setdefault("schemas", {})[name] = definition
    comps.setdefault("schemas", {})["AnalyzeRequest"] = {k: v for k, v in req_schema.items() if k != "$defs"}
    if "StructuredEmail" in request_defs:
        email_schema = comps["schemas"]["AnalyzeRequest"]["properties"]["email"]
        for alternative in email_schema.get("anyOf", []):
            if alternative.get("$ref") == "#/$defs/StructuredEmail":
                alternative["$ref"] = "#/components/schemas/StructuredEmail"
    post = schema.get("paths", {}).get(API_PREFIX + "/analyze", {}).get("post")
    if post is not None:
        post["requestBody"] = {"required": True, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/AnalyzeRequest"}}}}
    info = schema["info"]
    info["x-api-version"] = API_VERSION
    info["x-contract-version"] = CONTRACT_VERSION
    info["x-versioning"] = ("Major version in the URL. Within v1 only additive changes. Clients ignore unknown response fields and "
                            "tolerate unknown enum values. Requests are strict.")
    schema["x-agisnet-error-codes"] = {c: s.model_dump() for c, s in ERROR_CATALOGUE.items()}
    schema["x-agisnet-enums"] = ENUMS
    schema["x-agisnet-unknown-enum-rule"] = UNKNOWN_ENUM_RULE
    schema["x-agisnet-verdict-meaning"] = VERDICT_MEANING
    schema["x-agisnet-client-guidance"] = CLIENT_GUIDANCE
    return schema
