"""Step 5 tests: threat-intel clients, resilience, runner, merge, engine integration. FAKE transport only; sockets are blocked."""
import ast
import hashlib
import json
import logging
import socket
import time
import urllib.parse
from pathlib import Path

import pytest

from agisnet.analyzers.urls import process_url
from agisnet.contracts import AnalysisRequestContext as Ctx, ProviderVerdict as V, RiskLevel as L, SignalSource as S
from agisnet.core.settings import Settings
from agisnet.providers import (
    ClientConfig, HttpResponse, ThreatIntelRunner, TransportError, TransportTimeout, UrlhausClient, UrllibTransport,
    UrlscanClient, UrlscanConfig, VirusTotalClient, WebRiskClient, build_clients, merge_outcomes,
)
from agisnet.providers.transport import HttpRequest
from agisnet.resilience import RetryPolicy
from agisnet.scoring import RiskEngine

ROOT = Path(__file__).resolve().parents[1]
KEY = "SECRETKEY-do-not-leak-12345"
UUID = "0e6f7c1a-3b2d-4c5e-8f90-123456789abc"


@pytest.fixture(autouse=True)
def _no_sockets(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("network access attempted in a unit test")
    monkeypatch.setattr(socket, "socket", boom)
    monkeypatch.setattr(socket, "create_connection", boom)


class Clock:
    def __init__(self): self.t = 1000.0
    def __call__(self): return self.t
    def sleep(self, s): self.t += s


class FakeTransport:
    """Scripted responses/exceptions, consumed in order (the last one repeats). Records every request."""
    def __init__(self, *script):
        self.script, self.requests = list(script), []

    def send(self, request):
        self.requests.append(request)
        item = self.script.pop(0) if len(self.script) > 1 else self.script[0]
        if isinstance(item, Exception):
            raise item
        return item


def J(obj, status=200, headers=None):
    return HttpResponse(status, headers or {}, json.dumps(obj).encode())


def mk(cls, *script, key=KEY, cfg=None, **kw):
    clk = Clock()
    t = FakeTransport(*script)
    c = cls(key, t, cfg or ClientConfig(retry=RetryPolicy(max_attempts=2, base_delay=0.01, max_delay=0.02, jitter=0)),
            clock=clk, sleep=clk.sleep, **kw)
    return c, t, clk


ALLOWED = process_url("https://login.evil-bank-example.de/verify")
REDACTED = process_url("https://shop.example.de/reset?token=Zq8Wk2Lp9XmN4vB7cR1tY6uE3oA5sD0f&page=2")
SHORT = process_url("https://bit.ly/3AbCdEf")
PRIVATE = process_url("http://192.168.1.10/admin?otp=123456")
ALL_CLIENTS = [WebRiskClient, VirusTotalClient, UrlhausClient, UrlscanClient]


def all_text(o):
    return repr(o) + repr(o.status) + o.status.detail + "".join(repr(s) for s in o.signals)


# ------------------------------------------------------------------ fixture sanity
def test_fixture_urls_have_expected_privacy_states():
    assert ALLOWED.result.share.status.value == "allowed" and ALLOWED.result.share.submit_allowed
    assert REDACTED.result.share.status.value == "redacted_only" and not REDACTED.result.share.submit_allowed
    assert not SHORT.result.share.submit_allowed
    assert PRIVATE.result.share.status.value == "skipped"


# ------------------------------------------------------------------ privacy gate (all providers)
@pytest.mark.parametrize("cls", ALL_CLIENTS)
@pytest.mark.parametrize("bad", [PRIVATE], ids=["skipped"])
def test_skipped_url_never_reaches_transport(cls, bad):
    kw = {"urlscan": UrlscanConfig(submit_enabled=True)} if cls is UrlscanClient else {}
    c, t, _ = mk(cls, J({}), **kw)
    o = c.check(bad)
    assert o.status.verdict == V.SKIPPED_PRIVACY and not t.requests and not o.signals


@pytest.mark.parametrize("cls", ALL_CLIENTS)
def test_missing_key_is_not_configured_and_makes_no_call(cls):
    for key in (None, "", "   "):
        c, t, _ = mk(cls, J({}), key=key)
        o = c.check(ALLOWED)
        assert o.status.verdict == V.NOT_CONFIGURED and not t.requests


def test_redacted_url_sends_only_masked_form_to_lookup_providers():
    for cls, resp in ((WebRiskClient, J({})), (VirusTotalClient, J({}, 404)), (UrlhausClient, J({"query_status": "no_results"}))):
        c, t, _ = mk(cls, resp)
        c.check(REDACTED)
        wire = t.requests[0].url + (t.requests[0].body or b"").decode() + repr(dict(t.requests[0].headers).get("x", ""))
        assert "Zq8Wk2Lp9XmN4vB7cR1tY6uE3oA5sD0f" not in urllib.parse.unquote(wire)
        assert "REDACTED" in urllib.parse.unquote(wire) or cls is VirusTotalClient  # VT sends only a hash


def test_submit_provider_refused_for_redacted_and_shortener():
    for u in (REDACTED, SHORT):
        c, t, _ = mk(UrlscanClient, J({"uuid": UUID}), urlscan=UrlscanConfig(submit_enabled=True))
        assert c.check(u).status.verdict == V.SKIPPED_PRIVACY and not t.requests


def test_shortener_is_looked_up_never_submitted_to_lookup_providers():
    c, t, _ = mk(UrlhausClient, J({"query_status": "no_results"}))
    assert c.check(SHORT).status.verdict == V.NOT_LISTED and len(t.requests) == 1


# ------------------------------------------------------------------ Web Risk
def test_web_risk_request_shape():
    c, t, _ = mk(WebRiskClient, J({}))
    c.check(ALLOWED)
    r = t.requests[0]
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(r.url).query)
    assert r.method == "GET" and urllib.parse.urlsplit(r.url).hostname == "webrisk.googleapis.com"
    assert q["threatTypes"] == ["MALWARE", "SOCIAL_ENGINEERING"] and q["key"] == [KEY]
    assert q["uri"] == [ALLOWED.result.share.scan_url]


def test_web_risk_no_match_is_not_listed_never_clean():
    o = mk(WebRiskClient, J({}))[0].check(ALLOWED)
    assert o.status.verdict == V.NOT_LISTED and not o.signals


def test_web_risk_social_engineering_is_phishing_listed():
    o = mk(WebRiskClient, J({"threat": {"threatTypes": ["SOCIAL_ENGINEERING"], "expireTime": "x"}}))[0].check(ALLOWED)
    assert o.status.verdict == V.LISTED and o.signals[0].code == "WEB_RISK_LISTED" and o.signals[0].category.value == "phishing"


def test_web_risk_malware_is_malicious_url():
    o = mk(WebRiskClient, J({"threat": {"threatTypes": ["MALWARE"]}}))[0].check(ALLOWED)
    assert o.signals[0].category.value == "malicious_url" and o.signals[0].strength == 1.0


@pytest.mark.parametrize("body", [b"<html>", b"[]", b"null", b'{"threat": "x"}', b'{"threat": {"threatTypes": []}}',
                                  b'{"threat": {"threatTypes": ["<script>"]}}', b""])
def test_web_risk_garbage_is_error_not_clean(body):
    o = mk(WebRiskClient, HttpResponse(200, {}, body))[0].check(ALLOWED)
    assert o.status.verdict == V.ERROR and not o.signals


def test_web_risk_rejects_bad_threat_types():
    with pytest.raises(ValueError):
        WebRiskClient(KEY, FakeTransport(J({})), threat_types=("MALWARE&key=x",))


# ------------------------------------------------------------------ VirusTotal
def test_virustotal_sends_hash_not_url_and_key_in_header():
    c, t, _ = mk(VirusTotalClient, J({}, 404))
    c.check(ALLOWED)
    r = t.requests[0]
    expect = hashlib.sha256(ALLOWED.result.share.scan_url.encode()).hexdigest()
    assert r.url == f"https://www.virustotal.com/api/v3/urls/{expect}"
    assert r.headers["x-apikey"] == KEY and KEY not in r.url
    assert "evil-bank" not in r.url


def vt(mal=0, sus=0, harmless=60, undetected=10):
    return J({"data": {"attributes": {"last_analysis_stats": {"malicious": mal, "suspicious": sus, "harmless": harmless,
                                                               "undetected": undetected, "timeout": 0}}}})


@pytest.mark.parametrize("mal,sus,verdict,code,strength", [
    (10, 0, V.LISTED, "VT_MULTI_ENGINE_FLAGGED", 1.0),
    (5, 0, V.LISTED, "VT_MULTI_ENGINE_FLAGGED", 0.5),
    (1, 0, V.SUSPICIOUS, "VT_FEW_ENGINES_FLAGGED", 0.1),
    (0, 2, V.SUSPICIOUS, "VT_FEW_ENGINES_FLAGGED", 0.1),
    (0, 10, V.LISTED, "VT_MULTI_ENGINE_FLAGGED", 0.5),
])
def test_virustotal_flag_mapping(mal, sus, verdict, code, strength):
    o = mk(VirusTotalClient, vt(mal, sus))[0].check(ALLOWED)
    assert o.status.verdict == verdict and o.signals[0].code == code and o.signals[0].strength == pytest.approx(strength)


def test_virustotal_zero_detections_clean_only_with_enough_engines():
    assert mk(VirusTotalClient, vt())[0].check(ALLOWED).status.verdict == V.CLEAN
    assert mk(VirusTotalClient, vt(harmless=2, undetected=1))[0].check(ALLOWED).status.verdict == V.UNKNOWN
    assert mk(VirusTotalClient, vt(harmless=0, undetected=0))[0].check(ALLOWED).status.verdict == V.UNKNOWN


def test_virustotal_404_is_unknown_never_clean_and_never_submitted():
    c, t, _ = mk(VirusTotalClient, J({"error": {"code": "NotFoundError"}}, 404))
    o = c.check(ALLOWED)
    assert o.status.verdict == V.UNKNOWN and len(t.requests) == 1 and t.requests[0].method == "GET"


@pytest.mark.parametrize("body", [{}, {"data": {}}, {"data": {"attributes": {"last_analysis_stats": "x"}}}])
def test_virustotal_missing_stats_is_error(body):
    assert mk(VirusTotalClient, J(body))[0].check(ALLOWED).status.verdict == V.ERROR


def test_virustotal_ignores_bool_and_negative_counts():
    body = J({"data": {"attributes": {"last_analysis_stats": {"malicious": True, "suspicious": -5, "harmless": 5, "undetected": 1}}}})
    o = mk(VirusTotalClient, body)[0].check(ALLOWED)
    assert not o.signals and o.status.verdict != V.CLEAN  # too few engines -> UNKNOWN


# ------------------------------------------------------------------ URLhaus
def test_urlhaus_request_shape():
    c, t, _ = mk(UrlhausClient, J({"query_status": "no_results"}))
    c.check(ALLOWED)
    r = t.requests[0]
    assert r.method == "POST" and r.url == "https://urlhaus-api.abuse.ch/v1/url/" and r.headers["Auth-Key"] == KEY
    assert urllib.parse.parse_qs(r.body.decode())["url"] == [ALLOWED.result.share.scan_url] and KEY not in r.body.decode()


def test_urlhaus_statuses():
    assert mk(UrlhausClient, J({"query_status": "no_results"}))[0].check(ALLOWED).status.verdict == V.NOT_LISTED
    on = mk(UrlhausClient, J({"query_status": "ok", "url_status": "online", "threat": "malware_download"}))[0].check(ALLOWED)
    off = mk(UrlhausClient, J({"query_status": "ok", "url_status": "offline"}))[0].check(ALLOWED)
    assert on.status.verdict == V.LISTED and on.signals[0].code == "URLHAUS_LISTED" and on.signals[0].strength == 1.0
    assert off.signals[0].strength == 0.8
    assert mk(UrlhausClient, J({"query_status": "invalid_url"}))[0].check(ALLOWED).status.verdict == V.UNKNOWN


@pytest.mark.parametrize("body", [{"query_status": "weird"}, {}, {"query_status": None}])
def test_urlhaus_unrecognised_is_error(body):
    assert mk(UrlhausClient, J(body))[0].check(ALLOWED).status.verdict == V.ERROR


# ------------------------------------------------------------------ urlscan
def scan(score, cats=()):
    return J({"verdicts": {"urlscan": {"score": score, "categories": list(cats)}}})


def us(*script, **cfg):
    return mk(UrlscanClient, *script, urlscan=UrlscanConfig(submit_enabled=True, **cfg))


def test_urlscan_disabled_by_default_makes_no_call():
    c, t, _ = mk(UrlscanClient, J({"uuid": UUID}))
    o = c.check(ALLOWED)
    assert o.status.verdict == V.NOT_CONFIGURED and o.status.detail == "urlscan_submit_disabled" and not t.requests


def test_urlscan_submit_then_poll_with_pending_404s():
    c, t, clk = us(J({"uuid": UUID}), J({}, 404), J({}, 404), scan(90, ["phishing"]))
    o = c.check(ALLOWED)
    assert o.status.verdict == V.LISTED and o.signals[0].code == "URLSCAN_MALICIOUS" and o.signals[0].strength >= 0.8
    first, *polls = t.requests
    assert first.method == "POST" and json.loads(first.body) == {"url": ALLOWED.result.share.scan_url, "visibility": "unlisted"}
    assert first.headers["api-key"] == KEY
    assert len(polls) == 3 and all(p.url == f"https://urlscan.io/api/v1/result/{UUID}/" for p in polls)
    assert clk.t - 1000.0 >= 10.0  # waited before polling, as urlscan asks


@pytest.mark.parametrize("score,cats,verdict", [
    (-30, [], V.CLEAN), (0, [], V.NOT_LISTED), (20, [], V.SUSPICIOUS), (50, [], V.LISTED), (5, ["phishing"], V.LISTED),
    (0, ["malware"], V.LISTED),
])
def test_urlscan_verdict_mapping(score, cats, verdict):
    assert us(J({"uuid": UUID}), scan(score, cats))[0].check(ALLOWED).status.verdict == verdict


def test_urlscan_no_verdict_block_is_unknown():
    assert us(J({"uuid": UUID}), J({"page": {}}))[0].check(ALLOWED).status.verdict == V.UNKNOWN


def test_urlscan_bad_uuid_or_score_is_error():
    assert us(J({"uuid": "../../etc"}))[0].check(ALLOWED).status.verdict == V.ERROR
    assert us(J({}))[0].check(ALLOWED).status.verdict == V.ERROR
    assert us(J({"uuid": UUID}), scan("high"))[0].check(ALLOWED).status.verdict == V.ERROR
    assert us(J({"uuid": UUID}), scan(True))[0].check(ALLOWED).status.verdict == V.ERROR


def test_urlscan_still_pending_at_deadline_is_timeout():
    c, t, clk = us(J({"uuid": UUID}), J({}, 404))
    o = c.check(ALLOWED, deadline=clk.t + 15)
    assert o.status.verdict == V.TIMEOUT and not o.signals


def test_urlscan_submit_is_not_retried():
    c, t, _ = us(J({}, 500))
    o = c.check(ALLOWED)
    assert o.status.verdict == V.UNAVAILABLE and len(t.requests) == 1


def test_urlscan_rejects_bad_visibility():
    with pytest.raises(ValueError):
        UrlscanConfig(visibility="everyone")


# ------------------------------------------------------------------ HTTP failures / resilience (all lookups)
LOOKUPS = [WebRiskClient, VirusTotalClient, UrlhausClient]


@pytest.mark.parametrize("cls", LOOKUPS)
@pytest.mark.parametrize("status,verdict,detail", [(401, V.ERROR, "auth_failed"), (403, V.ERROR, "auth_failed"),
                                                   (400, V.ERROR, "bad_request"), (429, V.RATE_LIMITED, "rate_limited"),
                                                   (302, V.ERROR, "unexpected_redirect"), (418, V.ERROR, "http_418")])
def test_http_failures_map_to_failure_statuses(cls, status, verdict, detail):
    o = mk(cls, J({}, status))[0].check(ALLOWED)
    assert (o.status.verdict, o.status.detail) == (verdict, detail) and not o.signals and o.status.verdict.is_failure


@pytest.mark.parametrize("cls", LOOKUPS)
def test_transport_failures_are_failures_never_clean(cls):
    assert mk(cls, TransportTimeout("timeout"))[0].check(ALLOWED).status.verdict == V.TIMEOUT
    assert mk(cls, TransportError("connection_error"))[0].check(ALLOWED).status.verdict == V.UNAVAILABLE
    assert mk(cls, J({}, 503))[0].check(ALLOWED).status.verdict == V.UNAVAILABLE


def test_retry_recovers_from_one_transient_failure():
    c, t, _ = mk(WebRiskClient, J({}, 503), J({}))
    assert c.check(ALLOWED).status.verdict == V.NOT_LISTED and len(t.requests) == 2


def test_retry_is_bounded():
    c, t, _ = mk(WebRiskClient, TransportError("connection_error"))
    c.check(ALLOWED)
    assert len(t.requests) == 2  # max_attempts=2


def test_429_sets_cooldown_so_next_call_does_not_hit_provider():
    c, t, clk = mk(WebRiskClient, J({}, 429, {"Retry-After": "120"}), J({}))
    assert c.check(ALLOWED).status.verdict == V.RATE_LIMITED
    o2 = c.check(ALLOWED)
    assert o2.status.verdict == V.RATE_LIMITED and o2.status.detail == "local_quota" and len(t.requests) == 1
    clk.t += 121
    assert c.check(ALLOWED).status.verdict == V.NOT_LISTED


def test_bad_retry_after_header_falls_back():
    c, t, _ = mk(WebRiskClient, J({}, 429, {"Retry-After": "soon"}))
    assert c.check(ALLOWED).status.verdict == V.RATE_LIMITED


def test_circuit_breaker_opens_then_half_opens():
    cfg = ClientConfig(retry=RetryPolicy(max_attempts=1), breaker_failures=3, breaker_reset_seconds=30)
    c, t, clk = mk(WebRiskClient, TransportError("connection_error"), cfg=cfg)
    for _ in range(3):
        c.check(ALLOWED)
    n = len(t.requests)
    o = c.check(ALLOWED)
    assert o.status.verdict == V.UNAVAILABLE and o.status.detail == "circuit_open" and len(t.requests) == n
    clk.t += 31
    c.check(ALLOWED)
    assert len(t.requests) == n + 1  # a single trial request


def test_local_quota_blocks_without_calling_provider():
    cfg = ClientConfig(retry=RetryPolicy(max_attempts=1), quota_per_minute=2)
    c, t, _ = mk(VirusTotalClient, J({}, 404), cfg=cfg)
    verdicts = [c.check(ALLOWED).status.verdict for _ in range(3)]
    assert verdicts == [V.UNKNOWN, V.UNKNOWN, V.RATE_LIMITED] and len(t.requests) == 2


def test_expired_deadline_is_timeout_without_calling():
    c, t, clk = mk(WebRiskClient, J({}))
    o = c.check(ALLOWED, deadline=clk.t - 1)
    assert o.status.verdict == V.TIMEOUT and not t.requests


def test_per_request_timeout_never_exceeds_remaining_deadline():
    c, t, clk = mk(WebRiskClient, J({}))
    c.check(ALLOWED, deadline=clk.t + 1.5)
    assert t.requests[0].timeout == pytest.approx(1.5)


# ------------------------------------------------------------------ secrets never leak
@pytest.mark.parametrize("cls", ALL_CLIENTS)
def test_key_never_appears_in_logs_reprs_or_statuses(cls, caplog):
    caplog.set_level(logging.DEBUG)
    kw = {"urlscan": UrlscanConfig(submit_enabled=True)} if cls is UrlscanClient else {}
    for script in ([J({}, 401)], [TransportError("connection_error")], [J({"uuid": UUID}), scan(80, ["phishing"])],
                   [J({"threat": {"threatTypes": ["MALWARE"]}})], [HttpResponse(200, {}, b"\xff\xfe garbage")]):
        c, t, _ = mk(cls, *script, **kw)
        o = c.check(ALLOWED)
        blob = all_text(o) + repr(c) + "".join(repr(r) for r in t.requests)
        assert KEY not in blob
    assert KEY not in caplog.text and "evil-bank" not in caplog.text and "login" not in caplog.text


def test_secretstr_keys_from_settings_are_supported_and_hidden():
    s = Settings(_env_file=None, web_risk_api_key=KEY)
    c = WebRiskClient(s.web_risk_api_key, FakeTransport(J({})))
    assert KEY not in repr(c) and c.check(ALLOWED).status.verdict == V.NOT_LISTED


# ------------------------------------------------------------------ transport guards (no network)
@pytest.mark.parametrize("url", ["http://urlscan.io/api", "https://evil.example.com/x", "https://urlscan.io:8443/x",
                                 "https://user:pw@urlscan.io/x", "ftp://urlscan.io/x", "file:///etc/passwd"])
def test_real_transport_blocks_bad_destinations_before_any_network(url):
    with pytest.raises(TransportError, match="blocked_destination"):
        UrllibTransport().send(HttpRequest("GET", url))


@pytest.mark.parametrize("url", [
    "https://@webrisk.googleapis.com/v1/uris:search",
    "https://:x@webrisk.googleapis.com/v1/uris:search",
    "https://user:@webrisk.googleapis.com/v1/uris:search",
    "https://user:pass@webrisk.googleapis.com/v1/uris:search",
    "https://webrisk.googleapis.com:bad/v1/uris:search",
])
def test_real_transport_blocks_userinfo_edge_cases_without_leaking_url(url):
    with pytest.raises(TransportError, match="blocked_destination") as exc:
        UrllibTransport().send(HttpRequest("GET", url))
    assert "webrisk.googleapis.com" not in str(exc.value)
    assert "bad" not in str(exc.value)


def test_http_request_repr_hides_url_headers_and_body():
    r = repr(HttpRequest("GET", "https://webrisk.googleapis.com/v1?key=" + KEY, {"x-apikey": KEY}, KEY.encode()))
    assert KEY not in r and "key=" not in r


# ------------------------------------------------------------------ runner + merge
class Slow:
    source = S.WEB_RISK
    def now(self): return time.monotonic()
    def check(self, url, deadline=None):
        time.sleep(0.6)
        raise AssertionError("should have been abandoned")


class Crash:
    source = S.URLHAUS
    def now(self): return time.monotonic()
    def check(self, url, deadline=None):
        raise RuntimeError("secret boom " + KEY)


def test_runner_collects_all_providers():
    cl = [mk(WebRiskClient, J({"threat": {"threatTypes": ["MALWARE"]}}))[0], mk(VirusTotalClient, vt())[0],
          mk(UrlhausClient, J({"query_status": "no_results"}))[0]]
    out = ThreatIntelRunner(cl).check_url(ALLOWED)
    assert {s: o.status.verdict for s, o in out.by_source.items()} == {S.WEB_RISK: V.LISTED, S.VIRUSTOTAL: V.CLEAN, S.URLHAUS: V.NOT_LISTED}
    assert out.url_id == ALLOWED.result.url_id


def test_runner_deadline_gives_timeout_and_crash_gives_error_without_leaking(caplog):
    caplog.set_level(logging.DEBUG)
    t0 = time.monotonic()
    out = ThreatIntelRunner([Slow(), Crash()]).check_url(ALLOWED, total_deadline_seconds=0.2)
    assert time.monotonic() - t0 < 0.55
    assert out.by_source[S.WEB_RISK].status.verdict == V.TIMEOUT
    assert out.by_source[S.URLHAUS].status.verdict == V.ERROR
    assert KEY not in caplog.text and KEY not in repr(out)


def test_runner_with_no_clients_is_empty():
    assert ThreatIntelRunner([]).check_url(ALLOWED).by_source == {}


def test_merge_worst_wins_and_failure_beats_clean():
    ok = ThreatIntelRunner([mk(VirusTotalClient, vt())[0]]).check_url(ALLOWED)
    bad = ThreatIntelRunner([mk(VirusTotalClient, TransportTimeout("timeout"))[0]]).check_url(ALLOWED)
    flag = ThreatIntelRunner([mk(VirusTotalClient, vt(8))[0]]).check_url(ALLOWED)
    sig, st = merge_outcomes([ok, bad])
    assert [s.verdict for s in st] == [V.TIMEOUT] and not sig  # one unchecked link is not hidden by a clean sibling
    sig, st = merge_outcomes([ok, bad, flag])
    assert st[0].verdict == V.LISTED and len(sig) == 1


def test_merge_keeps_strongest_signal_per_provider_and_empty_is_empty():
    a = ThreatIntelRunner([mk(VirusTotalClient, vt(1))[0]]).check_url(ALLOWED)
    b = ThreatIntelRunner([mk(VirusTotalClient, vt(6))[0]]).check_url(ALLOWED)
    sig, st = merge_outcomes([a, b])
    assert len(sig) == 1 and sig[0].code == "VT_MULTI_ENGINE_FLAGGED"
    assert merge_outcomes([]) == ([], [])


def test_build_clients_from_settings_makes_four_with_urlscan_off():
    s = Settings(_env_file=None, web_risk_api_key=KEY, virustotal_api_key=KEY, urlhaus_auth_key=KEY, urlscan_api_key=KEY)
    cl = build_clients(s, FakeTransport(J({})))
    assert {c.source for c in cl} == {S.WEB_RISK, S.VIRUSTOTAL, S.URLHAUS, S.URLSCAN} and KEY not in repr(cl)
    assert next(c for c in cl if c.source == S.URLSCAN).check(ALLOWED).status.detail == "urlscan_submit_disabled"
    assert next(c for c in cl if c.source == S.VIRUSTOTAL).config.quota_per_minute == 4


# ------------------------------------------------------------------ engine integration
E = RiskEngine()
CTX = Ctx(has_url=True)


def full(responses):
    cl = [mk(WebRiskClient, responses[0])[0], mk(VirusTotalClient, responses[1])[0], mk(UrlhausClient, responses[2])[0]]
    sig, st = merge_outcomes([ThreatIntelRunner(cl).check_url(ALLOWED)])
    return E.analyze(sig, st, CTX)


def test_engine_web_risk_listing_is_high():
    r = full([J({"threat": {"threatTypes": ["SOCIAL_ENGINEERING"]}}), vt(), J({"query_status": "no_results"})])
    assert r.risk_level == L.HIGH and r.risk_score >= 65


def test_engine_everything_not_listed_or_clean_is_low():
    r = full([J({}), vt(), J({"query_status": "no_results"})])
    assert r.risk_level == L.LOW and r.low_risk_assurance != "none"


def test_engine_total_outage_is_never_safe():
    r = full([TransportTimeout("timeout"), J({}, 503), TransportError("connection_error")])
    codes = [x.code for x in r.reasons]
    assert (r.risk_score, r.risk_level) == (30, L.MEDIUM)  # unverified-link floor (configurable, uncalibrated)
    assert r.low_risk_assurance in (None, "none") and "URL_UNVERIFIED" in codes
    assert "NO_THREAT_FOUND_LIMITED" not in codes and "PROVIDER_TIMEOUT" in codes and "PROVIDER_UNAVAILABLE" in codes


def test_engine_multi_engine_virustotal_is_high_with_the_provided_defaults():
    r = full([J({}), vt(10), J({"query_status": "no_results"})])
    assert r.risk_level == L.HIGH and [x.code for x in r.reasons] == ["VT_MULTI_ENGINE_FLAGGED"]


def test_engine_correlated_providers_are_discounted_and_capped():
    one = full([J({}), vt(10), J({"query_status": "no_results"})])
    all3 = full([J({"threat": {"threatTypes": ["MALWARE"]}}), vt(10), J({"query_status": "ok", "url_status": "online"})])
    assert one.risk_score < all3.risk_score <= 100
    assert all3.risk_score < one.risk_score + 2 * 80  # 3 listings are not 3x one listing


def test_engine_conflict_virustotal_flags_but_web_risk_says_clean_is_reported():
    sig, st = merge_outcomes([ThreatIntelRunner([mk(VirusTotalClient, vt(10))[0]]).check_url(ALLOWED)])
    from agisnet.contracts import ProviderStatus
    st.append(ProviderStatus(provider=S.WEB_RISK, verdict=V.CLEAN, detail="fake_clean"))
    r = E.analyze(sig, st, CTX)
    assert "CONFLICTING_EVIDENCE" in [x.code for x in r.reasons] and r.risk_level == L.HIGH


# ------------------------------------------------------------------ static hygiene
def _imports(path):
    tree = ast.parse(path.read_text(encoding='utf-8'))
    names = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            names |= {a.name for a in n.names}
        elif isinstance(n, ast.ImportFrom) and n.module and n.level == 0:
            names.add(n.module)
    return names


def test_only_transport_module_touches_the_network_stack():
    banned = {"urllib.request", "http.client", "socket", "requests", "httpx", "aiohttp", "urllib3", "ssl", "ftplib", "smtplib"}
    offenders = {}
    for p in (ROOT / "agisnet").rglob("*.py"):
        hit = _imports(p) & banned
        if hit and p.name != "transport.py":
            offenders[str(p.relative_to(ROOT))] = hit
    assert not offenders
    assert "urllib.request" in _imports(ROOT / "agisnet/providers/transport.py")


def test_no_ml_or_model_imports_in_step5_modules():
    for name in ("base", "clients", "runner", "transport"):
        assert not ({"joblib", "pickle", "sklearn", "numpy", "pandas", "torch"} & _imports(ROOT / f"agisnet/providers/{name}.py"))


def test_no_endpoints_created():
    assert sorted(p.name for p in (ROOT / "agisnet/api").glob("*.py")) in (["__init__.py"], ["__init__.py", "app.py", "auth.py", "contract.py", "errors.py", "middleware.py", "ratelimit.py", "schemas.py", "server.py"])
    banned = {"fastapi", "starlette", "flask", "uvicorn"}
    for p in (ROOT / "agisnet").rglob("*.py"):
        if "agisnet/api/" in p.as_posix():
            continue  # Step 7: the web framework is allowed ONLY inside agisnet/api
        assert not ({m.split(".")[0] for m in _imports(p)} & banned), p
