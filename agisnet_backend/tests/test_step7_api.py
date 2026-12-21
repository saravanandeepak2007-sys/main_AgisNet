"""Step 7: HTTP API behaviour via the in-process test client (no sockets, fake provider transport)."""
import asyncio
import json
import logging
import threading
import time

import pytest
from fastapi.testclient import TestClient

from agisnet.api.app import ROUTES, create_app
from agisnet.api.server import resolve_server_host, resolve_server_port
from agisnet.contracts import AnalysisResult
from agisnet.core.settings import Settings
from agisnet.orchestrator import AnalysisInputError
from step7_helpers import (CANARY_MESSAGE, CANARY_OTP, KEYS, RoutedTransport, SECRET, WEB_RISK_LISTED, bearer, block_network, make_app,
                           make_settings, token)

SCAM = "Sir this is bank executive, please share the OTP you received"


def test_server_binds_all_interfaces_in_production():
    assert resolve_server_host("127.0.0.1", "prod") == "0.0.0.0"


def test_render_port_forces_all_interfaces_even_if_environment_is_misconfigured():
    assert resolve_server_host("127.0.0.1", "dev", "10000") == "0.0.0.0"


def test_server_preserves_configured_host_for_local_development():
    assert resolve_server_host("127.0.0.1", "dev") == "127.0.0.1"


def test_server_uses_render_port_when_assigned(monkeypatch):
    monkeypatch.setenv("PORT", "10000")
    assert resolve_server_port(8000) == 10000


def test_server_keeps_configured_port_outside_render(monkeypatch):
    monkeypatch.delenv("PORT", raising=False)
    assert resolve_server_port(8000) == 8000


@pytest.mark.parametrize("value", ["not-a-port", "0", "65536"])
def test_server_rejects_invalid_render_port(monkeypatch, value):
    monkeypatch.setenv("PORT", value)
    with pytest.raises(ValueError, match="PORT must be an integer"):
        resolve_server_port(8000)


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    block_network(monkeypatch)


@pytest.fixture
def api():
    app, transport, settings = make_app()
    return TestClient(app), transport, settings


def post(c, body=None, headers=None, **kw):
    h = {"Content-Type": "application/json", **(headers if headers is not None else bearer())}
    return c.post("/v1/analyze", content=json.dumps(body if body is not None else {"text": SCAM}), headers=h, **kw)


def err(r):
    return r.json()["error"]


# ============================================================================== health / readiness
def test_health_is_public_and_constant(api):
    c, t, _ = api
    r = c.get("/health")
    assert r.status_code == 200 and r.json() == {"status": "ok"} and not t.requests


def test_root_is_public(api):
    c, t, _ = api
    r = c.get("/")
    assert r.status_code == 200
    assert r.json() == {
        "service": "AgisNet",
        "status": "ok",
        "health": "/health",
        "ready": "/ready",
    }
    assert not t.requests


def test_ready_reflects_auth_configuration():
    app, _, _ = make_app(settings=make_settings(app_token_secret=None))
    c = TestClient(app)
    assert c.get("/ready").status_code == 503 and c.get("/ready").json()["reason"] == "auth_not_configured"
    app2, _, _ = make_app()
    assert TestClient(app2).get("/ready").json() == {"status": "ready"}


def test_health_endpoints_never_leak_configuration(api):
    c, _, _ = api
    blob = c.get("/health").text + c.get("/ready").text
    assert not any(k in blob for k in list(KEYS.values()) + [SECRET])


# ============================================================================== analysis: contract
def test_analyze_returns_exactly_the_analysis_result_contract(api):
    c, _, _ = api
    r = post(c)
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/json")
    parsed = AnalysisResult.model_validate(r.json())
    assert set(r.json()) == set(AnalysisResult.model_fields) and parsed.contract_version == "1.0"
    assert parsed.risk_score >= 40 and parsed.low_risk_assurance is None


def test_analyze_with_link_uses_providers_through_the_orchestrator():
    app, t, _ = make_app(transport=RoutedTransport(web_risk=WEB_RISK_LISTED))
    r = post(TestClient(app), {"text": "Open https://login.evil-bank-example.de/verify"})
    assert r.status_code == 200 and r.json()["risk_level"] == "high" and t.requests


def test_kind_and_sender_are_accepted_and_used(api):
    c, _, _ = api
    text = "SBI: your account will be blocked, update KYC at http://sbi-kyc.top now"
    numeric = post(c, {"text": text, "kind": "email", "sender": "+919812345678"})
    header = post(c, {"text": text, "kind": "email", "sender": "VM-SBIINB"})
    assert numeric.status_code == header.status_code == 200
    assert "SENDER_MISMATCH" in [x["code"] for x in numeric.json()["reasons"]]       # the sender WAS used...
    assert "SENDER_MISMATCH" not in [x["code"] for x in header.json()["reasons"]]
    assert "919812345678" not in numeric.text and "SBIINB" not in header.text         # ...and is never echoed


def test_low_risk_message_is_low_and_never_labelled_safe(api):
    c, _, _ = api
    r = post(c, {"text": "Hi, are we meeting for lunch tomorrow at 1?"})
    j = r.json()
    assert j["risk_level"] == "low" and j["low_risk_assurance"] in ("limited", "none", "reasonable")
    assert "safe" not in j["summary"].lower().replace("not a guarantee of safety", "")


def test_response_has_no_input_echo(api):
    c, _, _ = api
    r = post(c, {"text": CANARY_MESSAGE})
    assert r.status_code == 200
    for needle in (CANARY_OTP, "9812345678", "98765432101234", "sbi-kyc-update", "Zq8Wk2Lp9XmN4vB7"):
        assert needle not in r.text


# ============================================================================== authentication
def test_missing_or_bad_credentials_get_the_same_generic_401():
    app, t, _ = make_app(settings=make_settings(auth_fail_limit_per_minute=1000))  # isolate from the failed-auth limiter
    c = TestClient(app)
    bad = [{}, {"Authorization": "Bearer"}, {"Authorization": "Basic abc"}, {"Authorization": "Bearer not-a-token"},
           {"Authorization": "Bearer " + token(secret="z" * 40)},                      # signed with another secret
           {"Authorization": "Bearer " + token(ttl=60, now=time.time() - 3600)},       # expired
           {"Authorization": "Bearer " + "agt1." + "A" * 22 + ".9999999999." + "B" * 43},
           {"Authorization": "Bearer " + "x" * 5000}]
    bodies = set()
    for h in bad:
        r = post(c, headers=h)
        assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"
        e = err(r)
        bodies.add((e["code"], e["message"]))
    assert len(bodies) == 1 and not t.requests  # identical, and no analysis ever started


def test_tampered_token_parts_are_rejected(api):
    c, _, _ = api
    tok = token()
    p = tok.split(".")
    for forged in (".".join([p[0], p[1], str(int(p[2]) + 86400), p[3]]), ".".join([p[0], "A" * 22, p[2], p[3]]),
                   ".".join([p[0], p[1], p[2], p[3][:-1] + ("A" if p[3][-1] != "A" else "B")]), "agt2." + ".".join(p[1:])):
        assert post(c, headers=bearer(forged)).status_code == 401


def test_valid_token_works_and_expiry_is_enforced_by_the_clock():
    clock = {"t": 1_000_000.0}
    app, _, _ = make_app(wall_clock=lambda: clock["t"])
    c = TestClient(app)
    tok = token(now=clock["t"], ttl=3600)
    assert post(c, headers=bearer(tok)).status_code == 200
    clock["t"] += 3601
    assert post(c, headers=bearer(tok)).status_code == 401


def test_revoked_install_is_refused_but_others_still_work():
    from agisnet.api.auth import new_install_id
    bad_id, good_id = new_install_id(), new_install_id()
    app, _, _ = make_app(settings=make_settings(revoked_install_ids=bad_id))
    c = TestClient(app)
    assert post(c, headers=bearer(token(install_id=bad_id))).status_code == 401
    assert post(c, headers=bearer(token(install_id=good_id))).status_code == 200


def test_no_secret_configured_fails_closed_with_503_even_with_a_token():
    app, t, _ = make_app(settings=make_settings(app_token_secret=None))
    r = post(TestClient(app), headers=bearer(token()))
    assert r.status_code == 503 and err(r)["code"] == "auth_not_configured" and not t.requests


def test_short_secret_is_not_enough_to_enable_the_api():
    app, _, _ = make_app(settings=make_settings(app_token_secret="s" * 20))
    assert post(TestClient(app), headers=bearer(token())).status_code == 503


def test_failed_auth_attempts_are_rate_limited_per_address():
    app, _, s = make_app(settings=make_settings(auth_fail_limit_per_minute=8))
    c = TestClient(app)
    codes = [post(c, headers={"Authorization": "Bearer nope"}).status_code for _ in range(12)]
    assert codes[0] == 401 and 429 in codes and codes.index(429) <= 4
    r = post(c, headers={"Authorization": "Bearer nope"})
    assert r.status_code == 429 and int(r.headers["retry-after"]) >= 1
    assert post(c).status_code == 200  # a valid token is never blocked by someone else's failures


def test_status_endpoint_requires_auth_and_exposes_only_booleans_and_limits(api):
    c, _, _ = api
    assert c.get("/v1/status").status_code == 401
    r = c.get("/v1/status", headers=bearer())
    j = r.json()
    assert r.status_code == 200 and j["providers_configured"] == {"web_risk": True, "urlhaus": True, "virustotal": True, "urlscan": True}
    assert j["url_ml_enabled"] is False
    assert not any(k in r.text for k in list(KEYS.values()) + [SECRET])


def test_status_reports_ml_disabled_even_when_enabled_in_settings(tmp_path):
    app, _, _ = make_app(settings=make_settings(url_ml_enabled=True, url_ml_model_dir=str(tmp_path)))
    assert TestClient(app).get("/v1/status", headers=bearer()).json()["url_ml_enabled"] is False


# ============================================================================== request validation
@pytest.mark.parametrize("body", [
    {}, {"text": ""}, {"text": 5}, {"text": None}, {"text": ["a"]}, {"kind": "sms"}, {"text": "x", "kind": "fax"},
    {"text": "x", "extra": 1}, {"text": "x", "sender": "y" * 65}, {"text": "x", "sender": 5}, [], "text", 5, None,
])
def test_invalid_bodies_are_422_with_a_static_message(api, body):
    c, t, _ = api
    r = c.post("/v1/analyze", content=json.dumps(body), headers={"Content-Type": "application/json", **bearer()})
    assert r.status_code == 422 and err(r)["code"] == "invalid_request" and not t.requests


def test_malformed_json_is_422_not_a_traceback(api):
    c, _, _ = api
    for raw in (b"{not json", b"\xff\xfe", b"", b'{"text": "a"', b"\x00"):
        r = c.post("/v1/analyze", content=raw, headers={"Content-Type": "application/json", **bearer()})
        assert r.status_code == 422 and "Traceback" not in r.text and "detail" not in r.json()


def test_blank_text_is_rejected(api):
    c, _, _ = api
    for t in ("   ", "\n\t", "​"):
        r = post(c, {"text": t})
        assert r.status_code in (422,) and err(r)["code"] in ("empty_message", "invalid_request")


def test_message_longer_than_the_configured_limit_is_413():
    app, _, _ = make_app(settings=make_settings(max_message_chars=300))
    r = post(TestClient(app), {"text": "a " * 200})
    assert r.status_code == 413 and err(r)["code"] == "message_too_long"
    assert post(TestClient(app), {"text": "a " * 100}).status_code == 200


def test_wrong_content_type_is_415(api):
    c, _, _ = api
    for ct in ("text/plain", "application/x-www-form-urlencoded", "multipart/form-data", ""):
        r = c.post("/v1/analyze", content=json.dumps({"text": SCAM}), headers={"Content-Type": ct, **bearer()} if ct else bearer())
        assert r.status_code == 415, ct
    assert c.post("/v1/analyze", content=json.dumps({"text": SCAM}), headers={"Content-Type": "application/json; charset=utf-8", **bearer()}).status_code == 200


def test_validation_errors_name_only_known_fields_and_never_echo_input(api):
    c, _, _ = api
    secret_key = "CANARY_FIELD_NAME_482913"
    r = post(c, {"text": 5, secret_key: CANARY_OTP})
    assert r.status_code == 422 and secret_key not in r.text and CANARY_OTP not in r.text
    assert set(err(r).get("fields", [])) <= {"text", "kind", "sender", "body"}
    r = post(c, {"text": CANARY_MESSAGE, "kind": "fax"})
    assert CANARY_OTP not in r.text and "sbi-kyc" not in r.text


def test_unicode_and_emoji_messages_are_handled(api):
    c, _, _ = api
    for text in ("நன்றி, நாளை சந்திப்போம் 😀", "ＯＴＰ share please with our executive", "‮evil", "a" * 10, "🙂" * 500):
        assert post(c, {"text": text}).status_code == 200


# ============================================================================== size limits
def test_declared_oversize_body_is_413_before_parsing():
    app, t, s = make_app(settings=make_settings(max_request_bytes=2048))
    c = TestClient(app)
    r = c.post("/v1/analyze", content=b'{"text":"' + b"a" * 5000 + b'"}', headers={"Content-Type": "application/json", **bearer()})
    assert r.status_code == 413 and err(r)["code"] == "payload_too_large" and not t.requests


def test_oversize_applies_before_authentication_so_junk_is_cheap():
    app, _, _ = make_app(settings=make_settings(max_request_bytes=1024))
    r = TestClient(app).post("/v1/analyze", content=b"a" * 4000, headers={"Content-Type": "application/json"})
    assert r.status_code == 413


def test_chunked_upload_cannot_bypass_the_limit():
    app, t, _ = make_app(settings=make_settings(max_request_bytes=2048))
    def chunks():
        yield b'{"text":"'
        for _ in range(50):
            yield b"a" * 200
        yield b'"}'
    r = TestClient(app).post("/v1/analyze", content=chunks(), headers={"Content-Type": "application/json", **bearer()})
    assert r.status_code == 413 and not t.requests


def _asgi_call(app, headers, body=b"{}"):
    sent = []
    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}
    async def send(m):
        sent.append(m)
    scope = {"type": "http", "method": "POST", "path": "/v1/analyze", "raw_path": b"/v1/analyze", "query_string": b"", "headers": headers,
             "client": ("203.0.113.5", 1234), "server": ("t", 80), "scheme": "http", "http_version": "1.1", "root_path": ""}
    asyncio.run(app(scope, receive, send))
    return sent


def test_malformed_content_length_is_400():
    app, _, _ = make_app()
    for cl in (b"-5", b"abc", b"1e3"):
        sent = _asgi_call(app, [(b"content-length", cl), (b"content-type", b"application/json")])
        assert sent[0]["status"] == 400


# ============================================================================== rate limiting (per install)
def test_per_install_rate_limit_with_retry_after_and_isolation():
    clock = {"t": 0.0}
    app, _, _ = make_app(settings=make_settings(rate_limit_per_minute=6, rate_limit_burst=3), clock=lambda: clock["t"])
    c = TestClient(app)
    a, b = token(), token()
    ok = [post(c, headers=bearer(a)).status_code for _ in range(3)]
    r = post(c, headers=bearer(a))
    assert ok == [200, 200, 200] and r.status_code == 429 and err(r)["code"] == "rate_limited" and int(r.headers["retry-after"]) >= 1
    assert post(c, headers=bearer(b)).status_code == 200          # another install is unaffected
    clock["t"] += 11                                              # 6/min = one token per 10 s
    assert post(c, headers=bearer(a)).status_code == 200


def test_rate_limited_requests_do_not_start_analysis():
    app, t, _ = make_app(settings=make_settings(rate_limit_per_minute=1, rate_limit_burst=1))
    c, h = TestClient(app), bearer(token())
    assert post(c, {"text": "See https://shop.example.de/offer"}, headers=h).status_code == 200
    n = len(t.requests)
    assert n > 0 and post(c, {"text": "See https://shop.example.de/offer"}, headers=h).status_code == 429 and len(t.requests) == n


# ============================================================================== concurrency cap
class BlockingService:
    def __init__(self):
        self.gate, self.entered, self.calls = threading.Event(), threading.Semaphore(0), 0

    def analyze(self, text, *, kind="sms", sender=None):
        self.calls += 1
        self.entered.release()
        assert self.gate.wait(10)
        from agisnet.scoring import RiskEngine
        return RiskEngine().analyze([], [])


def test_concurrency_cap_returns_503_busy_and_recovers():
    svc = BlockingService()
    app, _, _ = make_app(settings=make_settings(max_concurrent_analyses=2, rate_limit_per_minute=1000, rate_limit_burst=100), service=svc)
    c = TestClient(app)
    results = []
    ths = [threading.Thread(target=lambda: results.append(post(c).status_code)) for _ in range(2)]
    [th.start() for th in ths]
    assert svc.entered.acquire(timeout=5) and svc.entered.acquire(timeout=5)
    r = post(c)
    assert r.status_code == 503 and err(r)["code"] == "busy" and r.headers["retry-after"] == "2"
    svc.gate.set()
    [th.join(10) for th in ths]
    assert results == [200, 200] and post(c).status_code == 200  # slots were released


def test_slot_is_released_when_analysis_fails():
    class Boom:
        def analyze(self, *a, **k): raise RuntimeError("x")
    app, _, _ = make_app(settings=make_settings(max_concurrent_analyses=1), service=Boom())
    c = TestClient(app, raise_server_exceptions=False)
    assert [post(c).status_code for _ in range(3)] == [500, 500, 500]


# ============================================================================== error handling
def test_unknown_routes_and_methods_use_the_static_error_shape(api):
    c, _, _ = api
    r = c.get("/nope/CANARY_PATH_482913")
    assert r.status_code == 404 and err(r)["code"] == "not_found" and "CANARY" not in r.text
    r = c.get("/v1/analyze")
    assert r.status_code == 405 and err(r)["code"] == "method_not_allowed"
    assert c.delete("/health").status_code == 405


def test_unhandled_exception_is_a_generic_500_and_logs_only_the_class(caplog):
    class Boom:
        def analyze(self, *a, **k): raise RuntimeError("secret detail " + CANARY_OTP + " http://sbi-kyc-update.top")
    app, _, _ = make_app(service=Boom())
    caplog.set_level(logging.DEBUG)
    r = post(TestClient(app, raise_server_exceptions=False), {"text": CANARY_MESSAGE})
    assert r.status_code == 500 and err(r)["code"] == "internal_error"
    assert CANARY_OTP not in r.text + caplog.text and "sbi-kyc" not in r.text + caplog.text and "RuntimeError" in caplog.text


def test_input_error_from_the_service_maps_cleanly():
    class Picky:
        def analyze(self, *a, **k): raise AnalysisInputError("message_too_long")
    app, _, _ = make_app(service=Picky())
    r = post(TestClient(app))
    assert r.status_code == 413 and err(r)["code"] == "message_too_long"


# ============================================================================== headers / exposure
def test_security_headers_on_every_response_including_errors(api):
    c, _, _ = api
    for r in (c.get("/health"), post(c), post(c, headers={}), c.get("/missing"), c.post("/v1/analyze", content=b"x" * 70000, headers=bearer())):
        assert r.headers["cache-control"] == "no-store" and r.headers["x-content-type-options"] == "nosniff"
        assert "default-src 'none'" in r.headers["content-security-policy"] and r.headers["referrer-policy"] == "no-referrer"
        assert len(r.headers["x-request-id"]) == 32


def test_request_ids_are_server_generated_and_unique(api):
    c, _, _ = api
    ids = {c.get("/health", headers={"X-Request-ID": "forged\r\nline"}).headers["x-request-id"] for _ in range(20)}
    assert len(ids) == 20 and not any("forged" in i for i in ids)


def test_no_cors_headers_are_ever_sent(api):
    c, _, _ = api
    r = c.options("/v1/analyze", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"})
    assert not [h for h in r.headers if h.lower().startswith("access-control-")]
    assert not [h for h in post(c).headers if h.lower().startswith("access-control-")]


def test_docs_are_off_and_openapi_only_outside_prod():
    c = TestClient(make_app()[0])
    assert c.get("/docs").status_code == 404 and c.get("/redoc").status_code == 404
    spec = c.get("/openapi.json").json()
    assert "AnalysisResult" in json.dumps(spec["paths"]["/v1/analyze"]["post"]["responses"]["200"])
    prod = make_settings(env="prod")
    assert TestClient(make_app(settings=prod)[0]).get("/openapi.json").status_code == 404


@pytest.mark.parametrize(("environment", "openapi_status"), [("dev", 200), ("test", 200), ("prod", 404)])
def test_openapi_route_respects_process_environment(monkeypatch, environment, openapi_status):
    monkeypatch.setenv("AGISNET_ENV", environment)
    monkeypatch.setenv("AGISNET_APP_TOKEN_SECRET", "test-only-app-token-secret-000000000000")
    settings = Settings(_env_file=None)
    client = TestClient(make_app(settings=settings)[0])

    assert settings.env == environment
    assert client.get("/openapi.json").status_code == openapi_status
    assert client.get("/docs").status_code == 404
    assert client.get("/redoc").status_code == 404


def test_telemetry_is_disabled_even_if_the_environment_asks_for_it(monkeypatch):
    monkeypatch.setenv("FASTAPI_OTEL_AUTO_CONFIGURE", "true")
    app = make_app()[0]
    assert app._telemetry["auto_configure"] is False and not any(app._telemetry[k] for k in ("tracing", "metrics", "logs", "operation_spans"))
    assert app._native_telemetry.enabled() is False


def test_known_routes_are_the_only_ones():
    app = make_app()[0]
    paths = {r.path for r in app.routes if hasattr(r, "path")}
    assert paths - {"/openapi.json"} == set(ROUTES)
