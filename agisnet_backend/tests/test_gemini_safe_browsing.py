"""Mock-only regression tests for the optional Gemini and Safe Browsing integrations."""
import json
import urllib.parse

from agisnet.analyzers.urls import process_url
from agisnet.contracts import ProviderVerdict as V, SignalSource as S
from agisnet.core.settings import Settings
from agisnet.orchestrator import AnalysisService
from agisnet.providers import ClientConfig, GeminiClient, HttpResponse, SafeBrowsingClient, TransportTimeout, build_clients


class FakeTransport:
    def __init__(self, response):
        self.response = response
        self.requests = []

    def send(self, request):
        self.requests.append(request)
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


def response(obj, status=200):
    return HttpResponse(status, {}, json.dumps(obj).encode())


def gemini_response(level="high", category="phishing"):
    return response({"candidates": [{"content": {"parts": [{"text": json.dumps({"risk_level": level, "category": category})}]}}]})


def test_gemini_success_uses_backend_key_and_returns_only_fixed_advisory():
    t = FakeTransport(gemini_response())
    c = GeminiClient("fake-gemini-key-123456", t, ClientConfig(timeout=1), enabled=True)
    out = c.analyze("synthetic message with fake URL")
    assert out.status.verdict == V.SUSPICIOUS
    assert out.signals[0].source == S.GEMINI and out.signals[0].code == "GEMINI_HIGH_RISK"
    req = t.requests[0]
    assert req.headers["x-goog-api-key"] == "fake-gemini-key-123456"
    assert "fake-gemini-key-123456" not in req.url
    assert b"synthetic message with fake URL" in req.body
    assert "synthetic message" not in repr(out)


def test_gemini_low_risk_is_advisory_and_invalid_response_fails_closed():
    assert GeminiClient("fake-key-123456", FakeTransport(gemini_response("low", "spam")), enabled=True).analyze("sample").status.verdict == V.CLEAN
    malformed = response({"candidates": [{"content": {"parts": [{"text": "not-json"}]}}]})
    assert GeminiClient("fake-key-123456", FakeTransport(malformed), enabled=True).analyze("sample").status.verdict == V.ERROR


def test_gemini_http_failure_and_timeout_do_not_raise():
    assert GeminiClient("fake-key-123456", FakeTransport(response({}, 429)), enabled=True).analyze("sample").status.verdict == V.RATE_LIMITED
    assert GeminiClient("fake-key-123456", FakeTransport(TransportTimeout("timeout")), enabled=True).analyze("sample").status.verdict == V.TIMEOUT


def test_existing_unprefixed_environment_key_names_load_without_echo(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "synthetic-gemini-key-123456")
    monkeypatch.setenv("GOOGLE_SAFE_BROWSING_API_KEY", "synthetic-safe-key-123456")
    settings = Settings(_env_file=None)
    assert settings.gemini_api_key.get_secret_value() == "synthetic-gemini-key-123456"
    assert settings.google_safe_browsing_api_key.get_secret_value() == "synthetic-safe-key-123456"
    assert "synthetic-gemini-key-123456" not in repr(settings)
    assert "synthetic-safe-key-123456" not in settings.model_dump_json()
    clients = build_clients(settings, FakeTransport(response({})))
    assert S.SAFE_BROWSING in {client.source for client in clients}
    assert all(not client.config.enabled for client in clients)


def test_safe_browsing_listed_and_empty_are_distinguished():
    url = process_url("https://synthetic-example.com/path")
    listed = {"matches": [{"threatType": "SOCIAL_ENGINEERING", "threatEntryType": "URL"}]}
    t = FakeTransport(response(listed))
    out = SafeBrowsingClient("fake-sb-key-123456", t, ClientConfig(enabled=True)).check(url)
    assert out.status.verdict == V.LISTED and out.signals[0].code == "SAFE_BROWSING_LISTED"
    req = t.requests[0]
    assert urllib.parse.parse_qs(urllib.parse.urlsplit(req.url).query) == {"key": ["fake-sb-key-123456"]}
    assert b"synthetic-example.com" in req.body
    assert SafeBrowsingClient("fake-sb-key-123456", FakeTransport(response({})), ClientConfig(enabled=True)).check(url).status.verdict == V.NOT_LISTED


def test_safe_browsing_timeout_and_gemini_failure_preserve_local_prediction():
    # Inject clients through the regular service factory's transport. No network is available to this fixture.
    class Router:
        def send(self, request):
            host = urllib.parse.urlsplit(request.url).hostname
            if host == "generativelanguage.googleapis.com":
                raise TransportTimeout("synthetic timeout")
            if host == "safebrowsing.googleapis.com":
                raise TransportTimeout("synthetic timeout")
            if host == "webrisk.googleapis.com":
                return response({})
            if host == "urlhaus-api.abuse.ch":
                return response({"query_status": "no_results"})
            return HttpResponse(404, {}, b"{}")

    settings = Settings(_env_file=None, app_token_secret="s" * 40, gemini_api_key="fake-gemini-key-123456",
                        google_safe_browsing_api_key="fake-sb-key-123456", safe_browsing_enabled=True, gemini_enabled=True, provider_timeout_seconds=0.5,
                        total_deadline_seconds=1.0)
    result = AnalysisService.from_settings(settings, Router()).analyze(
        "Your account will be blocked immediately. Share OTP 123456 now. Visit https://synthetic-example.com/x", kind="sms")
    statuses = {item.provider: item.verdict for item in result.provider_statuses}
    assert statuses[S.GEMINI] in (V.TIMEOUT, V.UNAVAILABLE)
    assert statuses[S.SAFE_BROWSING] in (V.TIMEOUT, V.UNAVAILABLE)
    assert S.MESSAGE_RULES in statuses and result.risk_score > 0


def test_successful_external_results_contribute_without_replacing_rules():
    class Router:
        def send(self, request):
            host = urllib.parse.urlsplit(request.url).hostname
            if host == "generativelanguage.googleapis.com":
                return gemini_response("high", "financial_fraud")
            if host == "safebrowsing.googleapis.com":
                return response({"matches": [{"threatType": "SOCIAL_ENGINEERING", "threatEntryType": "URL"}]})
            if host == "webrisk.googleapis.com":
                return response({})
            if host == "urlhaus-api.abuse.ch":
                return response({"query_status": "no_results"})
            return HttpResponse(404, {}, b"{}")

    settings = Settings(_env_file=None, app_token_secret="s" * 40, gemini_api_key="synthetic-gemini-key-123456",
                        google_safe_browsing_api_key="synthetic-safe-key-123456", safe_browsing_enabled=True, gemini_enabled=True, provider_timeout_seconds=0.5,
                        total_deadline_seconds=1.5)
    text = "Synthetic account alert: https://synthetic-example.com/x"
    result = AnalysisService.from_settings(settings, Router()).analyze(text)
    statuses = {item.provider: item.verdict for item in result.provider_statuses}
    codes = {reason.code for reason in result.reasons}
    assert statuses[S.GEMINI] == V.SUSPICIOUS and statuses[S.SAFE_BROWSING] == V.LISTED
    assert {"GEMINI_HIGH_RISK", "SAFE_BROWSING_LISTED"} <= codes
    assert result.risk_score > 0
    rendered = result.model_dump_json()
    assert text not in rendered and "synthetic-gemini-key" not in rendered and "synthetic-safe-key" not in rendered


def test_all_external_providers_are_off_by_default_even_with_keys_and_do_not_send_requests():
    transport = FakeTransport(response({}))
    settings = Settings(_env_file=None, app_token_secret="s" * 40,
                        web_risk_api_key="synthetic-web-risk-key-123", urlhaus_auth_key="synthetic-urlhaus-key-123",
                        virustotal_api_key="synthetic-vt-key-123456", urlscan_api_key="synthetic-urlscan-key-123",
                        gemini_api_key="synthetic-gemini-key-123456", google_safe_browsing_api_key="synthetic-safe-key-123456")
    result = AnalysisService.from_settings(settings, transport).analyze(
        "Your OTP 123456 is needed. Visit https://synthetic-example.com/a?token=abc", kind="sms")
    assert transport.requests == []
    statuses = {item.provider: item.verdict for item in result.provider_statuses}
    for source in (S.WEB_RISK, S.URLHAUS, S.VIRUSTOTAL, S.SAFE_BROWSING, S.GEMINI):
        assert statuses[source] == V.DISABLED
    assert statuses[S.URLSCAN] == V.DISABLED  # disabled submission cannot be mistaken for a provider failure
    assert result.risk_score > 0  # local rules still operate independently
    assert all(source.value not in result.coverage.failed for source in
               (S.WEB_RISK, S.URLHAUS, S.VIRUSTOTAL, S.URLSCAN, S.SAFE_BROWSING))


def test_gemini_payload_redacts_otp_email_phone_and_card_data():
    transport = FakeTransport(gemini_response())
    sample = "OTP 123456 sent to alice@example.test, call +919876543210. Card 4111 1111 1111 1111"
    out = GeminiClient("fake-gemini-key-123456", transport, enabled=True).analyze(sample)
    assert out.status.verdict == V.SUSPICIOUS
    payload = transport.requests[0].body.decode()
    assert "123456" not in payload and "alice@example.test" not in payload
    assert "+919876543210" not in payload and "4111 1111 1111 1111" not in payload

