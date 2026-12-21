"""Step 9: the Android API contract, pinned and tested against the REAL application.

Fake transports only; no real key; no network. Nothing here changes scoring.
"""
import json
import re
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from agisnet.api import contract as C
from agisnet.api.errors import MESSAGES
from agisnet.api.schemas import AnalyzeRequest
from agisnet.contracts import CONTRACT_VERSION, AnalysisResult
from agisnet.core.settings import Settings
from agisnet.orchestrator import AnalysisService, OrchestratorConfig
from agisnet.tools import export_contract as X
from step7_helpers import SECRET, bearer, block_network, make_app, make_settings, token

ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = ROOT / "contracts"
DOCS = ROOT / "docs"
OTP_MSG = "Dear customer your SBI account will be blocked today. Share the OTP you received to verify KYC immediately"
LINK_MSG = "Your parcel is held. Pay the fee at http://parcel-fee-check.top/pay to release it"
JSON_HDR = {"Content-Type": "application/json"}


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    block_network(monkeypatch)


def post(c, body, headers=None, raw=None):
    return c.post("/v1/analyze", content=raw if raw is not None else json.dumps(body), headers={**JSON_HDR, **(headers or bearer())})


def client(**settings):
    app, t, _ = make_app(settings=make_settings(**settings))
    return TestClient(app, raise_server_exceptions=False)


def example(name):
    return json.loads((CONTRACTS / "examples" / f"{name}.json").read_text(encoding="utf-8"))


# ======================================================================== committed contract == code
def test_committed_contract_files_match_what_the_code_generates():
    files = X.build_files()
    assert len(files) >= 19
    for name, text in files.items():
        assert (CONTRACTS / name).read_text(encoding="utf-8") == text, f"{name} is out of date: run python -m agisnet.tools.export_contract"
    on_disk = {f"examples/{p.name}" for p in (CONTRACTS / "examples").glob("*.json")}
    assert on_disk == {n for n in files if n.startswith("examples/")}


def test_generation_is_deterministic_across_runs():
    assert X.build_files() == X.build_files()


def test_check_mode_detects_drift_and_missing_and_extra_files(tmp_path, capsys):
    assert X.main(["--out", str(tmp_path)]) == 0 and X.main(["--out", str(tmp_path), "--check"]) == 0
    (tmp_path / "openapi.v1.json").write_text("{}")
    assert X.main(["--out", str(tmp_path), "--check"]) == 1
    X.main(["--out", str(tmp_path)])
    (tmp_path / "examples" / "status.json").unlink()
    assert X.main(["--out", str(tmp_path), "--check"]) == 1
    X.main(["--out", str(tmp_path)])
    (tmp_path / "examples" / "surprise.json").write_text("{}")
    assert X.main(["--out", str(tmp_path), "--check"]) == 1
    assert "drift" in capsys.readouterr().err


# ======================================================================== versioning
ENDPOINT_CASES = ["/health", "/ready", "/nope"]


@pytest.mark.parametrize("path", ENDPOINT_CASES)
def test_every_response_carries_both_version_headers_and_a_request_id(path):
    r = client().get(path)
    assert r.headers[C.HEADER_API_VERSION] == "1" and r.headers[C.HEADER_CONTRACT_VERSION] == CONTRACT_VERSION
    assert re.fullmatch(r"[0-9a-f]{32}", r.headers[C.HEADER_REQUEST_ID])


def test_error_responses_also_carry_the_version_headers():
    c = client()
    for r in (c.get("/v1/status"), post(c, {"text": "hi", "x": 1}), c.post("/v1/analyze", content=b"{}", headers={"Content-Type": "text/plain", **bearer()})):
        assert r.status_code >= 400 and r.headers[C.HEADER_API_VERSION] == "1" and r.headers[C.HEADER_CONTRACT_VERSION] == CONTRACT_VERSION


def test_version_numbers_agree_everywhere():
    api = json.loads((CONTRACTS / "openapi.v1.json").read_text())
    assert CONTRACT_VERSION == AnalysisResult.model_fields["contract_version"].default == "1.0"
    assert api["info"]["x-api-version"] == C.API_VERSION == "1" and api["info"]["x-contract-version"] == CONTRACT_VERSION
    assert api["info"]["version"] == C.API_DOC_VERSION and C.API_PREFIX == "/v" + C.API_VERSION
    body = client().get("/v1/status", headers=bearer()).json()
    assert body["api_version"] == C.API_VERSION and body["contract_version"] == CONTRACT_VERSION
    assert example("analyze_plain_chat_low")["response"]["body"]["contract_version"] == CONTRACT_VERSION
    assert f"X-AgisNet-Api-Version: {C.API_VERSION}" in (DOCS / "API_CONTRACT.md").read_text()


def test_the_url_carries_the_major_version_and_other_versions_do_not_exist():
    c = client()
    for path in ("/v2/analyze", "/v0/status", "/analyze", "/status"):
        r = c.post(path, content=b"{}", headers={**JSON_HDR, **bearer()}) if "analyze" in path else c.get(path, headers=bearer())
        assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"


def test_every_route_is_a_documented_endpoint():
    app, _, _ = make_app()
    routes = {r.path for r in app.routes if hasattr(r, "methods")} - {"/openapi.json", "/docs", "/redoc", "/docs/oauth2-redirect"}
    assert routes == {e["path"] for e in C.ENDPOINTS}
    assert all(e["path"].startswith(C.API_PREFIX + "/") == e["auth"] for e in C.ENDPOINTS)


# ======================================================================== error catalogue == real behaviour
class _Raises:
    def analyze(self, *a, **k):
        raise RuntimeError("boom 482913")


class _Blocking:
    def __init__(self):
        self.gate, self.entered = threading.Event(), threading.Semaphore(0)

    def analyze(self, text, *, kind="sms", sender=None):
        self.entered.release()
        assert self.gate.wait(10)
        from agisnet.scoring import RiskEngine
        return RiskEngine().analyze([], [])


def trigger(code):
    """Cause the real error and return the response."""
    if code == "unauthorized":
        return client().get("/v1/status")
    if code == "invalid_request":
        return post(client(), {"text": "hello", "unexpected": 1})
    if code == "empty_message":
        return post(client(), {"text": "​ ⁠"})
    if code == "message_too_long":
        return post(client(), {"text": "a" * 5001})
    if code == "payload_too_large":
        return post(client(), None, raw="x" * 70000)
    if code == "unsupported_media_type":
        return client().post("/v1/analyze", content=b'{"text":"hi"}', headers={"Content-Type": "text/plain", **bearer()})
    if code == "rate_limited":
        c, h = client(rate_limit_per_minute=1, rate_limit_burst=1), bearer()
        post(c, {"text": "hello there"}, h)
        return post(c, {"text": "hello there"}, h)
    if code == "busy":
        svc = _Blocking()
        app, _, _ = make_app(settings=make_settings(max_concurrent_analyses=1, rate_limit_per_minute=1000, rate_limit_burst=100), service=svc)
        c = TestClient(app, raise_server_exceptions=False)
        th = threading.Thread(target=lambda: post(c, {"text": "hello"}))
        th.start()
        assert svc.entered.acquire(timeout=5)
        r = post(c, {"text": "hello"})
        svc.gate.set()
        th.join()
        return r
    if code == "auth_not_configured":
        return client(app_token_secret=None).get("/v1/status", headers=bearer())
    if code == "not_found":
        return client().get("/v1/nothing", headers=bearer())
    if code == "method_not_allowed":
        return client().get("/v1/analyze", headers=bearer())
    if code == "internal_error":
        app, _, _ = make_app(service=_Raises())
        return post(TestClient(app, raise_server_exceptions=False), {"text": "hello"})
    raise AssertionError(code)


TRIGGERABLE = [c for c in C.ERROR_CATALOGUE if c != "http_error"]


def test_catalogue_and_server_messages_cover_exactly_the_same_codes():
    assert set(C.ERROR_CATALOGUE) == set(MESSAGES) and all(isinstance(m, str) and m for m in MESSAGES.values())
    assert set(ex.stem[len("error_"):] for ex in (CONTRACTS / "examples").glob("error_*.json")) == set(C.ERROR_CATALOGUE)


@pytest.mark.parametrize("code", TRIGGERABLE)
def test_each_error_code_really_happens_with_the_documented_status_shape_and_headers(code):
    r = trigger(code)
    spec = C.ERROR_CATALOGUE[code]
    body = r.json()
    assert r.status_code in spec.statuses, (code, r.status_code)
    assert set(body) == {"error"} and body["error"]["code"] == code
    assert set(body["error"]) <= {"code", "message", "request_id", "fields"} and {"code", "message", "request_id"} <= set(body["error"])
    assert body["error"]["message"] == MESSAGES[code] and body["error"]["request_id"] == r.headers[C.HEADER_REQUEST_ID]
    assert ("retry-after" in r.headers) == spec.retry_after_header, code
    if code == "unauthorized":
        assert r.headers["www-authenticate"] == "Bearer"
    if code == "method_not_allowed":
        assert "allow" in r.headers
    if "fields" in body["error"]:
        assert set(body["error"]["fields"]) <= {"text", "kind", "sender", "body"} and code in ("invalid_request", "empty_message", "message_too_long")
    assert "482913" not in r.text and "boom" not in r.text


@pytest.mark.parametrize("code", TRIGGERABLE)
def test_golden_error_examples_equal_the_real_responses(code):
    r = trigger(code)
    golden = example(f"error_{code}")["response"]
    assert golden["status"] in C.ERROR_CATALOGUE[code].statuses
    real = r.json()["error"]
    real["request_id"] = X.PLACEHOLDER_REQUEST_ID
    assert real["code"] == golden["body"]["error"]["code"] and real["message"] == golden["body"]["error"]["message"]
    assert real["request_id"] == golden["body"]["error"]["request_id"]
    for h in golden["headers"]:
        assert h.lower() in r.headers, (code, h)


def test_retryable_flags_match_the_codes_that_carry_a_retry_hint_or_are_server_side():
    retryable = {c for c, s in C.ERROR_CATALOGUE.items() if s.retryable}
    assert retryable == {"rate_limited", "busy", "auth_not_configured", "internal_error"}
    assert all(C.ERROR_CATALOGUE[c].retry_after_header for c in ("rate_limited", "busy"))
    assert all(not s.retryable for c, s in C.ERROR_CATALOGUE.items() if 400 <= min(s.statuses or [400]) < 500 and c != "rate_limited")
    assert all(s.client_action for s in C.ERROR_CATALOGUE.values())


@pytest.mark.parametrize("code", TRIGGERABLE)
def test_every_error_response_carries_the_security_and_version_headers(code):
    """Found in Step 9: an unhandled-exception 500 used to leave without any of them."""
    r = trigger(code)
    h = r.headers
    assert h["cache-control"] == "no-store" and h["x-content-type-options"] == "nosniff" and h["referrer-policy"] == "no-referrer"
    assert "default-src 'none'" in h["content-security-policy"] and h["cross-origin-resource-policy"] == "same-origin"
    assert h[C.HEADER_API_VERSION] == "1" and h[C.HEADER_CONTRACT_VERSION] == CONTRACT_VERSION and len(h[C.HEADER_REQUEST_ID]) == 32
    assert "server" not in h


def test_a_failed_request_never_yields_a_verdict_field():
    for code in TRIGGERABLE:
        body = trigger(code).json()
        assert not ({"risk_score", "risk_level", "confidence", "summary"} & set(body))


# ======================================================================== response contract
RESPONSE_FIELDS = {"contract_version", "risk_score", "risk_level", "confidence", "confidence_level", "coverage", "primary_category",
                   "category_scores", "reasons", "summary", "recommended_actions", "provider_statuses", "floors_applied", "caps_applied",
                   "low_risk_assurance"}


def test_analysis_response_field_set_is_pinned():
    assert set(AnalysisResult.model_fields) == RESPONSE_FIELDS, "the response contract changed: this is a versioning decision, not a test fix"
    r = post(client(), {"text": OTP_MSG})
    assert r.status_code == 200 and set(r.json()) == RESPONSE_FIELDS


def test_enumerations_are_pinned_and_in_the_openapi_document():
    assert C.ENUMS == {
        "risk_level": ["low", "medium", "high"], "confidence_level": ["low", "medium", "high"],
        "risk_category": ["phishing", "malicious_url", "otp_scam", "financial_fraud", "impersonation", "spam"],
        "severity": ["info", "warning", "risk"],
        "provider_verdict": ["listed", "suspicious", "clean", "not_listed", "unknown", "error", "timeout", "rate_limited", "unavailable",
                             "not_configured", "skipped_privacy"],
        "signal_source": ["web_risk", "virustotal", "urlhaus", "urlscan", "url_ml", "message_rules", "text_ml"],
        "low_risk_assurance": ["none", "limited", "reasonable"], "message_kind": ["sms", "email", "text"]}, "adding or removing a value is a contract change"
    api = json.loads((CONTRACTS / "openapi.v1.json").read_text())
    assert api["x-agisnet-enums"] == C.ENUMS and set(C.VERDICT_MEANING) == set(C.ENUMS["provider_verdict"])


def test_real_responses_only_use_documented_enum_values_and_are_valid_results():
    c = client()
    for text in (OTP_MSG, LINK_MSG, "Are we still meeting at one?", "Join https://zoom.us/j/123", "Open http://192.168.1.5/admin?token=abc123def456ghi789"):
        r = post(c, {"text": text, "sender": "VM-SBIINB"})
        assert r.status_code == 200, text
        res = AnalysisResult.model_validate(r.json())
        assert res.risk_level.value in C.ENUMS["risk_level"] and res.confidence_level.value in C.ENUMS["confidence_level"]
        assert all(s.verdict.value in C.ENUMS["provider_verdict"] and s.provider.value in C.ENUMS["signal_source"] for s in res.provider_statuses)
        assert res.low_risk_assurance in (None, *C.ENUMS["low_risk_assurance"])
        assert 0 <= res.risk_score <= 100 and 0 <= res.confidence <= 1 and 0 <= res.coverage.value <= 1
        assert res.risk_level.value == ("high" if res.risk_score >= 65 else "medium" if res.risk_score >= 30 else "low")


def test_provider_statuses_come_back_in_a_fixed_order():
    order = {s: i for i, s in enumerate(C.ENUMS["signal_source"])}
    seen = set()
    for _ in range(6):
        body = post(client(), {"text": LINK_MSG}).json()
        names = [s["provider"] for s in body["provider_statuses"]]
        assert names == sorted(names, key=order.get)
        seen.add(tuple(names))
    assert len(seen) == 1


def test_identical_requests_give_identical_answers():
    a = post(client(), {"text": LINK_MSG}).json()
    b = post(client(), {"text": LINK_MSG}).json()
    for body in (a, b):
        for s in body["provider_statuses"]:
            s["latency_ms"] = 0
    assert a == b


def test_golden_analyze_examples_validate_and_equal_the_real_http_response():
    for name in ("analyze_plain_chat_low", "analyze_otp_request_no_link", "analyze_link_listed_high", "analyze_link_checks_failed_medium"):
        ex = example(name)
        req = AnalyzeRequest.model_validate(ex["request"]["body"])
        AnalysisResult.model_validate(ex["response"]["body"])
        mode = {"analyze_link_listed_high": "listed", "analyze_link_checks_failed_medium": "down"}.get(name, "down")
        s = X._settings()
        svc = AnalysisService.from_settings(s, X._FakeTransport(mode))
        app, _, _ = make_app(settings=make_settings(), service=svc)
        r = post(TestClient(app), ex["request"]["body"])
        assert r.status_code == ex["response"]["status"] == 200
        assert X._normalise(r.json()) == ex["response"]["body"], name
        assert req.text and ex["request"]["path"] == "/v1/analyze"


def test_the_example_that_shows_failed_checks_is_never_low():
    body = example("analyze_link_checks_failed_medium")["response"]["body"]
    assert body["risk_level"] == "medium" and "URL_UNVERIFIED" in [r["code"] for r in body["reasons"]]
    verdicts = {s["provider"]: s["verdict"] for s in body["provider_statuses"]}
    assert verdicts["web_risk"] == "timeout" and not {"clean", "not_listed"} & {verdicts[p] for p in ("web_risk", "urlhaus")}
    assert body["low_risk_assurance"] in (None, "none")
    low = example("analyze_plain_chat_low")["response"]["body"]
    assert low["risk_level"] == "low" and low["low_risk_assurance"] == "limited" and "safe" not in low["summary"].lower().replace("not a guarantee of safety", "")


# ======================================================================== request contract
def test_request_contract_defaults_limits_and_strictness():
    c = client()
    assert post(c, {"text": "hello there"}).status_code == 200                                    # kind and sender are optional
    for kind in ("sms", "email", "text"):
        assert post(c, {"text": "hello there", "kind": kind}).status_code == 200
    assert post(c, {"text": "hello", "kind": "fax"}).json()["error"]["fields"] == ["kind"]
    assert post(c, {"text": "hello", "sender": "x" * 65}).json()["error"]["fields"] == ["sender"]
    assert post(c, {"kind": "sms"}).json()["error"]["fields"] == ["text"]
    assert post(c, {"text": "hello", "extra": True}).json()["error"]["code"] == "invalid_request"
    assert post(c, [1, 2]).json()["error"]["code"] == "invalid_request"
    assert post(c, None, raw="not json").json()["error"]["code"] == "invalid_request"
    assert post(c, {"text": "a" * 5000}).status_code == 200 and post(c, {"text": "a" * 5001}).json()["error"]["code"] == "message_too_long"


def test_the_effective_message_limit_in_status_is_the_one_enforced():
    c = client()
    lim = c.get("/v1/status", headers=bearer()).json()["max_message_chars"]
    assert lim == 5000 and post(c, {"text": "a" * lim}).status_code == 200 and post(c, {"text": "a" * (lim + 1)}).status_code == 413


def test_unicode_and_multilingual_text_round_trips_without_error():
    c = client()
    for text in ("நன்றி, நாளை சந்திப்போம்", "आपका खाता बंद हो जाएगा, OTP साझा करें", "🙂 see you", "Ａ café"):
        assert post(c, {"text": text}).status_code == 200


# ======================================================================== OpenAPI document
def test_openapi_describes_every_endpoint_the_request_and_the_errors():
    api = json.loads((CONTRACTS / "openapi.v1.json").read_text())
    assert set(api["paths"]) == {"/v1/analyze", "/v1/status"}
    post_op = api["paths"]["/v1/analyze"]["post"]
    assert post_op["requestBody"]["content"]["application/json"]["schema"]["$ref"].endswith("/AnalyzeRequest")
    assert post_op["responses"]["200"]["content"]["application/json"]["schema"]["$ref"].endswith("/AnalysisResult")
    assert {"400", "401", "413", "415", "422", "429", "500", "503"} <= set(post_op["responses"])
    assert set(api["paths"]["/v1/status"]["get"]["responses"]) >= {"200", "401", "429", "503"}
    assert api["components"]["securitySchemes"]["bearerAuth"]["scheme"] == "bearer"
    assert all(op["security"] == [{"bearerAuth": []}] for ops in api["paths"].values() for op in ops.values())
    assert {"AnalyzeRequest", "AnalysisResult", "ErrorEnvelope", "StatusResponse", "CoverageReport", "ProviderStatus", "Reason"} <= set(api["components"]["schemas"])
    assert api["x-agisnet-error-codes"].keys() == C.ERROR_CATALOGUE.keys()
    assert api["x-agisnet-client-guidance"] == C.CLIENT_GUIDANCE


def test_openapi_and_examples_contain_no_secret_token_or_real_host():
    blob = "".join(p.read_text(encoding="utf-8") for p in [CONTRACTS / "openapi.v1.json", *(CONTRACTS / "examples").glob("*.json")])
    assert not re.search(r"agt1\.[A-Za-z0-9_-]{22}\.\d+\.[A-Za-z0-9_-]{43}", blob), "an actual token"
    for bad in (SECRET, "AIza", "Bearer agt", "virustotal.com/api", "webrisk.googleapis.com", "urlscan.io/api", "@"):
        assert bad not in blob, bad
    for p in (CONTRACTS / "examples").glob("*.json"):
        d = json.loads(p.read_text())
        assert "parcel-fee-check" not in json.dumps(d["response"]), p.name                 # a link may be in a REQUEST sample, never in a response


def test_openapi_is_not_served_in_production_but_can_still_be_exported():
    app, _, _ = make_app(settings=make_settings(env="prod"))
    assert TestClient(app).get("/openapi.json").status_code == 404
    assert "/v1/analyze" in app.openapi()["paths"]


# ======================================================================== status endpoint
def test_status_matches_its_schema_and_never_reveals_secrets_or_paths():
    s = make_settings(url_ml_enabled=True, url_ml_model_dir=Path("/srv/secret-models/rf-2026"), ml_project_root=None)
    r = TestClient(make_app(settings=s)[0]).get("/v1/status", headers=bearer())
    body = C.StatusResponse.model_validate(r.json()).model_dump()
    assert body["url_ml_enabled"] is False and body["url_ml"] == {"enabled": False, "state": "unavailable"}
    assert "secret-models" not in r.text and SECRET not in r.text and "AIza" not in r.text
    assert all(isinstance(v, bool) for v in body["providers_configured"].values())
    off = TestClient(make_app()[0]).get("/v1/status", headers=bearer()).json()
    assert off["url_ml"] == {"enabled": False, "state": "disabled"} and off["url_ml_enabled"] is False


def test_status_requires_authentication_and_is_rate_limited_like_the_rest():
    c = client()
    assert c.get("/v1/status").status_code == 401 and c.get("/v1/status", headers={"Authorization": "Bearer nonsense"}).status_code == 401
    assert c.get("/health").json() == {"status": "ok"} and c.get("/ready").json() == {"status": "ready"}
    nr = client(app_token_secret=None).get("/ready")
    assert nr.status_code == 503 and nr.json()["status"] == "not_ready"


# ======================================================================== client guidance
def test_client_guidance_is_consistent_with_the_server():
    g = C.CLIENT_GUIDANCE
    assert g["read_timeout_seconds"] > OrchestratorConfig().total_deadline_seconds + 4
    assert g["connect_timeout_seconds"] < g["read_timeout_seconds"] and 0 <= g["max_retries"] <= 3
    assert g["backoff"]["cap_seconds"] >= g["backoff"]["base_seconds"] and g["backoff"]["honour_retry_after"] is True
    server_codes = {c for c, s in C.ERROR_CATALOGUE.items() if s.retryable}
    assert server_codes <= set(g["retry_on"]) and set(g["retry_on"]) - server_codes == {"network error", "timeout"}
    assert g["analysis_is_idempotent"] is True and any("text" in n for n in g["never"]) and any("safe" in n for n in g["never"])


# ======================================================================== a reference client built ONLY from the contract
SEVERITY_ORDER = ["low", "medium", "high"]


class ReferenceClient:
    """A tiny client that follows docs/ANDROID_INTEGRATION.md. If the contract could not be implemented, this would not work."""

    def __init__(self, tc, tok):
        self.tc, self.h = tc, {"Authorization": "Bearer " + tok, **JSON_HDR}

    def check(self, text):
        try:
            r = self.tc.post("/v1/analyze", content=json.dumps({"text": text}), headers=self.h)
        except Exception:                                          # noqa: BLE001 - network failure
            return {"verdict": None, "display": "could not check"}
        if r.status_code != 200:
            return {"verdict": None, "display": "could not check", "code": r.json().get("error", {}).get("code", "http_error"),
                    "retry_after": r.headers.get("retry-after")}
        if r.headers.get("x-agisnet-api-version") != "1":
            return {"verdict": None, "display": "update the app"}
        b = r.json()
        level = b.get("risk_level") if b.get("risk_level") in SEVERITY_ORDER else "high"       # unknown level: most cautious
        verdicts = {s["provider"]: (s["verdict"] if s["verdict"] in C.ENUMS["provider_verdict"] else "unknown") for s in b.get("provider_statuses", [])}
        answered = {p for p, v in verdicts.items() if v in ("listed", "suspicious", "clean", "not_listed")}
        display = {"low": "no threat found by the checks we ran" if b.get("low_risk_assurance") == "reasonable" else "could not check this fully",
                   "medium": "be careful", "high": "dangerous"}[level]
        return {"verdict": level, "display": display, "answered": answered, "failed": {p for p in verdicts if p not in answered}}


def test_reference_client_handles_success_failures_and_unknowns_safely():
    tc = client()
    rc = ReferenceClient(tc, token())
    scam, chat = rc.check(OTP_MSG), rc.check("Are we still meeting at one?")
    assert scam["verdict"] == "high" and scam["display"] == "dangerous"
    assert chat["verdict"] == "low" and "safe" not in chat["display"].lower().replace("could not check", "") and chat["display"] != "no threat found by the checks we ran"
    down = AnalysisService.from_settings(X._settings(), X._FakeTransport("down"))                  # every external check fails
    link = ReferenceClient(TestClient(make_app(service=down)[0]), token()).check(LINK_MSG)
    assert link["verdict"] in ("medium", "high") and link["failed"]                         # failed checks are visible, never counted as safe
    bad = ReferenceClient(tc, "agt1.nonsense")
    r = bad.check("hello")
    assert r["verdict"] is None and r["display"] == "could not check" and r["code"] == "unauthorized"


def test_reference_client_never_calls_a_failure_safe_for_any_error_code():
    for code in TRIGGERABLE:
        r = trigger(code)
        body = r.json()
        assert body["error"]["code"] in C.ERROR_CATALOGUE and not ({"risk_level"} & set(body)), code


def test_unknown_fields_values_and_codes_from_a_future_server_do_not_break_the_client_rules():
    future = {"contract_version": "1.7", "risk_level": "catastrophic", "brand_new_field": {"x": 1},
              "provider_statuses": [{"provider": "quantum_scanner", "verdict": "vibes"}, {"provider": "web_risk", "verdict": "clean"}]}
    level = future["risk_level"] if future["risk_level"] in SEVERITY_ORDER else "high"
    assert level == "high"
    verdicts = {s["provider"]: (s["verdict"] if s["verdict"] in C.ENUMS["provider_verdict"] else "unknown") for s in future["provider_statuses"]}
    assert verdicts == {"quantum_scanner": "unknown", "web_risk": "clean"}
    assert C.ERROR_CATALOGUE.get("brand_new_error", C.ERROR_CATALOGUE["http_error"]).retryable is False


# ======================================================================== documents say what the code does
def test_api_contract_document_matches_the_code():
    doc = (DOCS / "API_CONTRACT.md").read_text(encoding="utf-8")
    for code in C.ERROR_CATALOGUE:
        assert f"`{code}`" in doc, code
    for e in C.ENDPOINTS:
        assert e["path"] in doc
    for group in ("risk_level", "provider_verdict", "risk_category"):
        for v in C.ENUMS[group]:
            assert f"`{v}`" in doc or v in doc, (group, v)
    s = Settings(_env_file=None)
    for number in (str(s.max_message_chars), str(s.max_urls_per_message), "64 KB", str(s.rate_limit_per_minute), str(s.max_concurrent_analyses)):
        assert number in doc.replace(",", ""), number
    assert "not a probability" in doc.lower() and "never** treated as clean" in doc and "400 days" in doc
    for word in ("never a guarantee", "Do not retry a 401"):
        assert word.lower() in doc.lower() or word in doc


def test_android_guide_states_the_non_negotiable_rules():
    g = (DOCS / "ANDROID_INTEGRATION.md").read_text(encoding="utf-8").lower()
    for phrase in ("never treat a failure as safe", "never show \"safe\"", "never log or analytics-track", "private local room inbox",
                   "sender remains local", "encrypted with aes-gcm", "android keystore", "cleartext",
                   "no api key", "retry-after", "ignoreunknownkeys", "not decided yet"):
        assert phrase in g, phrase
    assert "kotlin" in g and "unknown" in g


def test_android_guide_tells_the_app_to_read_both_version_headers_and_what_to_do_when_they_are_wrong():
    """Found during final Step 9 verification: the guide covered /v1/status but never mentioned the per-response headers."""
    g = (Path(__file__).resolve().parents[1] / "docs" / "ANDROID_INTEGRATION.md").read_text(encoding="utf-8")
    for needle in ("X-AgisNet-Api-Version", "X-AgisNet-Contract-Version", "could not check this message", "unknown enum values", "no version headers"):
        assert needle in g, needle
