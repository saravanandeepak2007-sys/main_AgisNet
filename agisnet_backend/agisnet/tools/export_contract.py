"""Export the Android API contract:  python -m agisnet.tools.export_contract [--out contracts] [--check]

Writes (or, with --check, compares) these files, all generated from the real code:
  openapi.v1.json            the OpenAPI document (endpoints, schemas, errors, enums, versions)
  examples/*.json            golden request/response pairs, produced by running the real analysis with a FAKE transport

No network, no real key, no model. The examples contain no message other than the invented samples below.
--check exits 1 if a committed file differs from what the code now produces: that is how an accidental contract change is caught.
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..api.app import create_app
from ..api.contract import API_VERSION, ERROR_CATALOGUE, ERROR_RESPONSES, url_ml_public_state  # noqa: F401
from ..api.errors import MESSAGES
from ..contracts import CONTRACT_VERSION
from ..core.settings import Settings
from ..orchestrator import AnalysisService
from ..providers import HttpResponse, TransportTimeout

PLACEHOLDER_REQUEST_ID = "0" * 32
_FAKE_KEYS = dict(web_risk_api_key="EXAMPLE-NOT-A-REAL-KEY-0001", urlhaus_auth_key="EXAMPLE-NOT-A-REAL-KEY-0002",
                  virustotal_api_key="EXAMPLE-NOT-A-REAL-KEY-0003", urlscan_api_key="EXAMPLE-NOT-A-REAL-KEY-0004")


class _FakeTransport:
    """Scripted answers by provider host. Nothing here can reach a network."""

    def __init__(self, mode: str) -> None:
        self.mode = mode

    def send(self, request):
        host = urllib.parse.urlsplit(request.url).hostname
        if self.mode == "down":
            raise TransportTimeout("t")
        if self.mode == "listed" and host == "webrisk.googleapis.com":
            return HttpResponse(200, {}, b'{"threat":{"threatTypes":["SOCIAL_ENGINEERING"]}}')
        if host == "webrisk.googleapis.com":
            return HttpResponse(200, {}, b"{}")
        if host == "urlhaus-api.abuse.ch":
            return HttpResponse(200, {}, b'{"query_status":"no_results"}')
        return HttpResponse(404, {}, b"{}")


def _settings() -> Settings:
    return Settings(_env_file=None, env="dev", web_risk_enabled=True, urlhaus_enabled=True,
                    virustotal_enabled=True, urlscan_enabled=True, **_FAKE_KEYS)


def _normalise(body: Any) -> Any:
    """Timing is the only non-deterministic field: pin it so the golden files are reproducible."""
    if isinstance(body, dict):
        return {k: (0 if k == "latency_ms" and v is not None else _normalise(v)) for k, v in body.items()}
    if isinstance(body, list):
        return [_normalise(x) for x in body]
    return body


def _analyze_example(name: str, description: str, mode: str, text: str, sender: Optional[str] = None) -> Dict[str, Any]:
    settings = _settings()
    svc = AnalysisService.from_settings(settings, _FakeTransport(mode))
    result = svc.analyze(text, kind="sms", sender=sender)
    request: Dict[str, Any] = {"text": text, "kind": "sms"}
    if sender:
        request["sender"] = sender
    return {"description": description,
            "request": {"method": "POST", "path": "/v1/analyze", "headers": {"Authorization": "Bearer <token>", "Content-Type": "application/json"},
                        "body": request},
            "response": {"status": 200, "body": _normalise(result.model_dump(mode="json"))}}


def _error_example(code: str) -> Dict[str, Any]:
    spec = ERROR_CATALOGUE[code]
    status = spec.statuses[0] if spec.statuses else 400
    headers: Dict[str, str] = {}
    if code == "rate_limited":
        headers["Retry-After"] = "12"
    elif code == "busy":
        headers["Retry-After"] = "2"
    elif code == "unauthorized":
        headers["WWW-Authenticate"] = "Bearer"
    elif code == "method_not_allowed":
        headers["Allow"] = "GET, POST"
    body: Dict[str, Any] = {"code": code, "message": MESSAGES[code], "request_id": PLACEHOLDER_REQUEST_ID}
    if code in ("invalid_request", "empty_message", "message_too_long"):
        body["fields"] = ["text"]
    return {"description": f"Error `{code}`. Client action: {spec.client_action}",
            "response": {"status": status, "headers": headers, "body": {"error": body}}}


def build_files() -> Dict[str, str]:
    settings = _settings()
    app = create_app(settings)
    openapi = app.openapi()
    # Pydantic's generated schema varies across versions for enum-keyed Dict fields. Pin the
    # key restriction so clients validate category_scores consistently with RiskCategory.
    category_scores = openapi.get("components", {}).get("schemas", {}).get("AnalysisResult", {}).get("properties", {}).get("category_scores")
    if isinstance(category_scores, dict):
        category_scores["propertyNames"] = {"$ref": "#/components/schemas/RiskCategory"}
    files: Dict[str, Any] = {"openapi.v1.json": openapi}
    files["examples/analyze_plain_chat_low.json"] = _analyze_example(
        "plain", "A harmless message. Low risk, but note low_risk_assurance: it is never 'safe'.", "down", "Are we still meeting for lunch tomorrow at one?")
    files["examples/analyze_otp_request_no_link.json"] = _analyze_example(
        "otp", "An OTP-sharing request with no link: caught by the local message rules alone.", "down",
        "Dear customer your SBI account will be blocked today. Share the OTP you received to verify KYC immediately")
    files["examples/analyze_link_listed_high.json"] = _analyze_example(
        "listed", "A link that a threat-intelligence source lists: High risk. The link itself is masked in any shared form.", "listed",
        "Your parcel is held. Pay the fee at http://parcel-fee-check.top/pay to release it")
    files["examples/analyze_link_checks_failed_medium.json"] = _analyze_example(
        "down", "A link while every external check failed. Medium (never Low): a failed check is NOT a clean check. See provider_statuses.", "down",
        "Your parcel is held. Pay the fee at http://parcel-fee-check.top/pay to release it")
    files["examples/status.json"] = {
        "description": "GET /v1/status", "response": {"status": 200, "body": {
            "api_version": API_VERSION, "contract_version": CONTRACT_VERSION,
            "providers_configured": {"web_risk": True, "urlhaus": True, "virustotal": True, "urlscan": True},
            "url_ml_enabled": False, "url_ml": url_ml_public_state(settings),
            "max_message_chars": settings.max_message_chars, "max_urls_per_message": settings.max_urls_per_message,
            "max_request_bytes": settings.max_request_bytes, "rate_limit_per_minute": settings.rate_limit_per_minute}}}
    for code in ERROR_CATALOGUE:
        files[f"examples/error_{code}.json"] = _error_example(code)
    return {name: json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n" for name, obj in files.items()}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Export or verify the AgisNet Android API contract files.")
    ap.add_argument("--out", default="contracts", help="output directory (default: contracts)")
    ap.add_argument("--check", action="store_true", help="do not write; exit 1 if the files on disk differ from the code")
    a = ap.parse_args(argv)
    out = Path(a.out)
    files = build_files()
    if a.check:
        drift = [n for n, text in files.items() if not (out / n).is_file() or (out / n).read_text(encoding="utf-8") != text]
        extra = sorted(str(p.relative_to(out)) for p in (out / "examples").glob("*.json") if f"examples/{p.name}" not in files) if (out / "examples").is_dir() else []
        if drift or extra:
            print("contract drift: " + ", ".join(drift + extra), file=sys.stderr)
            return 1
        print(f"contract files match ({len(files)} files)")
        return 0
    for name, text in files.items():
        p = out / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    print(f"wrote {len(files)} files to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
