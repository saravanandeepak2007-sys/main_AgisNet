"""Step 7: orchestrator integration. Fake transport only; outbound connects are blocked."""
import builtins
import json
import logging
import sys
import threading
from pathlib import Path
import time

import pytest

from agisnet.contracts import AnalysisResult, ProviderVerdict as V, RiskLevel as L, SignalSource as S
from agisnet.orchestrator import AnalysisInputError, AnalysisService, LINKS_NOT_CHECKED, OrchestratorConfig
from agisnet.providers import HttpResponse, TransportError, TransportTimeout
from step7_helpers import (CANARY_ACCT, CANARY_HOST, CANARY_MESSAGE, CANARY_OTP, CANARY_PHONE, CANARY_TOKEN, KEYS, URLHAUS_LISTED,
                           WEB_RISK_LISTED, RoutedTransport, block_network, clean_vt, make_service, make_settings, vt_flagged)


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    block_network(monkeypatch)


def statuses(r):
    return {p.provider: p.verdict for p in r.provider_statuses}


def codes(r):
    return [x.code for x in r.reasons]


# ============================================================================== no link: rules only, no provider traffic
def test_plain_chat_is_low_and_makes_no_provider_request():
    svc, t = make_service()
    r = svc.analyze("Hi, are we meeting for lunch tomorrow at 1?")
    assert isinstance(r, AnalysisResult) and r.risk_level == L.LOW and r.risk_score == 0 and not t.requests
    assert statuses(r) == {S.MESSAGE_RULES: V.NOT_LISTED} and r.low_risk_assurance in ("limited", "none")


def test_scam_text_without_link_scores_from_rules_alone():
    svc, t = make_service()
    r = svc.analyze("Sir this is bank executive, please share the OTP you received")
    assert r.risk_score >= 40 and r.risk_level in (L.MEDIUM, L.HIGH) and not t.requests
    assert "OTP_SHARING_REQUEST" in codes(r) and r.confidence <= 0.6  # rules-only confidence cap (Step 2)


def test_genuine_otp_notice_stays_low():
    svc, _ = make_service()
    r = svc.analyze("482913 is your OTP for login. Never share your OTP with anyone.")
    assert r.risk_level == L.LOW and not [c for c in codes(r) if c in ("OTP_SHARING_REQUEST", "URGENCY_PRESSURE")]


# ============================================================================== links: providers + rules + engine
def test_listed_link_is_high_and_uses_provider_evidence():
    svc, t = make_service(transport=RoutedTransport(web_risk=WEB_RISK_LISTED))
    r = svc.analyze("Please check https://login.evil-bank-example.de/verify")
    assert r.risk_level == L.HIGH and "WEB_RISK_LISTED" in codes(r)
    assert statuses(r)[S.WEB_RISK] == V.LISTED


def test_all_providers_answering_not_listed_is_low_and_never_called_safe():
    svc, _ = make_service(transport=RoutedTransport(virustotal=clean_vt()))
    r = svc.analyze("Our menu is at https://cafe.example.de/menu")
    assert r.risk_level == L.LOW and r.low_risk_assurance in ("limited", "reasonable")  # graded by Step 2; never "safe"
    assert "safe" not in r.summary.lower().replace("not a guarantee of safety", "")
    assert statuses(r)[S.WEB_RISK] == V.NOT_LISTED and statuses(r)[S.VIRUSTOTAL] == V.CLEAN


def test_total_provider_outage_is_never_low_or_clean():
    t = RoutedTransport(web_risk=TransportTimeout("timeout"), virustotal=HttpResponse(503, {}, b""),
                        urlhaus=TransportError("connection_error"))
    svc, _ = make_service(transport=t)
    r = svc.analyze("See https://shop.example.de/offer")
    assert (r.risk_score, r.risk_level) == (30, L.MEDIUM) and "URL_UNVERIFIED" in codes(r)
    assert r.low_risk_assurance in (None, "none")
    assert {statuses(r)[S.WEB_RISK], statuses(r)[S.VIRUSTOTAL], statuses(r)[S.URLHAUS]} <= {V.TIMEOUT, V.UNAVAILABLE}


def test_missing_provider_keys_are_not_configured_not_clean():
    svc, t = make_service(settings=make_settings(web_risk_api_key=None, virustotal_api_key=None, urlhaus_auth_key=None, urlscan_api_key=None))
    r = svc.analyze("See https://shop.example.de/offer")
    assert not t.requests and r.risk_level == L.MEDIUM and "URL_UNVERIFIED" in codes(r)
    assert statuses(r)[S.WEB_RISK] == V.NOT_CONFIGURED


def test_conflicting_providers_are_reported():
    svc, _ = make_service(transport=RoutedTransport(virustotal=clean_vt(), urlhaus=URLHAUS_LISTED))
    r = svc.analyze("See https://shop.example.de/offer")
    assert "CONFLICTING_EVIDENCE" in codes(r) and r.risk_level != L.LOW


def test_provider_auth_failure_is_an_error_status_not_clean():
    svc, _ = make_service(transport=RoutedTransport(web_risk=HttpResponse(403, {}, b"{}"), virustotal=HttpResponse(401, {}, b"{}"),
                                                    urlhaus=HttpResponse(401, {}, b"{}")))
    r = svc.analyze("See https://shop.example.de/offer")
    assert statuses(r)[S.WEB_RISK] == V.ERROR and r.risk_level == L.MEDIUM


def test_rules_and_providers_combine_without_exceeding_100():
    svc, _ = make_service(transport=RoutedTransport(web_risk=WEB_RISK_LISTED, virustotal=vt_flagged(), urlhaus=URLHAUS_LISTED))
    r = svc.analyze("SBI executive: your KYC expired, account will be blocked. Share OTP now or update at http://sbi-kyc-update.top/x")
    assert r.risk_level == L.HIGH and r.risk_score <= 100 and r.confidence_level.value == "high"
    assert {"WEB_RISK_LISTED", "OTP_SHARING_REQUEST", "KYC_ACCOUNT_THREAT"} <= set(codes(r))


# ============================================================================== privacy decisions are honoured
def test_redacted_url_is_masked_before_any_provider_and_urlscan_never_submits():
    svc, t = make_service()
    svc.analyze(f"Reset here https://shop.example.de/reset?token={CANARY_TOKEN}&page=2")
    wire = " ".join(r.url + (r.body or b"").decode() for r in t.requests)
    assert t.requests and CANARY_TOKEN not in wire and "urlscan.io" not in t.hosts()


def test_private_url_never_reaches_any_provider_and_is_reported_skipped():
    svc, t = make_service()
    r = svc.analyze("Open http://192.168.1.10/admin?otp=123456 now")
    assert not t.requests
    assert {statuses(r)[S.WEB_RISK], statuses(r)[S.VIRUSTOTAL], statuses(r)[S.URLHAUS]} == {V.SKIPPED_PRIVACY}
    assert r.risk_level != L.LOW or r.low_risk_assurance in (None, "none")


def test_one_private_url_is_not_hidden_by_a_clean_public_one():
    svc, t = make_service(transport=RoutedTransport(virustotal=clean_vt()))
    r = svc.analyze("Docs https://docs.example.de/a and http://10.0.0.5/internal")
    assert statuses(r)[S.WEB_RISK] == V.SKIPPED_PRIVACY and r.risk_level != L.LOW  # worst outcome per provider wins


def test_shortener_is_looked_up_but_never_submitted():
    svc, t = make_service()
    svc.analyze("Click https://bit.ly/3AbCdEf")
    assert t.requests and all(r.method in ("GET", "POST") for r in t.requests) and "urlscan.io" not in t.hosts()


def test_provider_keys_only_appear_in_the_documented_places():
    svc, t = make_service()
    svc.analyze("See https://shop.example.de/offer")
    for r in t.requests:
        blob = r.url + (r.body or b"").decode()
        assert not any(v in blob for k, v in KEYS.items() if k != "web_risk_api_key")  # others are in headers only
    assert KEYS["web_risk_api_key"] in next(r.url for r in t.requests if "webrisk" in r.url)


def test_result_json_logs_and_requests_hold_no_canaries(caplog):
    caplog.set_level(logging.DEBUG)
    svc, t = make_service(transport=RoutedTransport(web_risk=WEB_RISK_LISTED))
    r = svc.analyze(CANARY_MESSAGE, sender="+919812345678")
    blob = r.model_dump_json() + caplog.text
    for c in (CANARY_OTP, CANARY_PHONE, CANARY_ACCT, CANARY_TOKEN, CANARY_HOST, "919812345678", *KEYS.values()):
        assert c not in blob, c
    wire = " ".join(x.url + (x.body or b"").decode() for x in t.requests)
    for c in (CANARY_OTP, CANARY_PHONE, CANARY_ACCT, CANARY_TOKEN):
        assert c not in wire, c


# ============================================================================== URL ML stays disabled / unloaded
def test_url_ml_enabled_in_settings_still_loads_nothing(tmp_path, monkeypatch):
    """With ML switched on in settings and a model-looking file present: the file is never opened and no agisnet code even tries
    to import an ML library while serving. (Import-time imports are covered by the subprocess tests; see ml_isolation.)"""
    from ml_isolation import in_process_tripwire
    model_dir = tmp_path / "models"
    model_dir.mkdir()
    (model_dir / "model.joblib").write_bytes(b"not a real model")
    opened = []
    real_open = builtins.open
    monkeypatch.setattr(builtins, "open", lambda f, *a, **k: (opened.append(str(f)), real_open(f, *a, **k))[1])
    with in_process_tripwire(Path(__file__).resolve().parents[1] / "agisnet") as tw:
        svc, _ = make_service(settings=make_settings(url_ml_enabled=True, url_ml_model_dir=str(model_dir)))
        r = svc.analyze("See https://shop.example.de/offer")
    assert not [o for o in opened if "joblib" in o or "models" in o]
    assert statuses(r)[S.URL_ML] in (V.UNAVAILABLE, V.NOT_CONFIGURED) and not [x for x in r.reasons if "ML" in x.code]
    assert tw.violations == [], "agisnet code tried to import an ML library while serving: %s" % tw.violations


def test_url_ml_disabled_is_reported_not_clean_and_adds_no_risk():
    svc, _ = make_service()
    r = svc.analyze("See https://shop.example.de/offer")
    assert statuses(r)[S.URL_ML] == V.NOT_CONFIGURED


# ============================================================================== limits and resilience
def test_more_links_than_checked_is_flagged_and_not_low():
    svc, t = make_service(settings=make_settings(max_urls_per_message=2))
    r = svc.analyze("a https://a.example.de/1 b https://b.example.de/2 c https://c.example.de/3 d https://d.example.de/4")
    assert LINKS_NOT_CHECKED in codes(r) and r.risk_level != L.LOW
    assert len({x.url.split("uri=")[-1][:40] for x in t.requests if "webrisk" in x.url}) <= 2


def test_input_validation_errors_never_contain_the_text():
    svc, _ = make_service(settings=make_settings(max_message_chars=100))
    for bad, code in (("   ", "empty_message"), ("x" * 101, "message_too_long")):
        with pytest.raises(AnalysisInputError) as e:
            svc.analyze(bad)
        assert e.value.code == code and str(e.value) == code  # only the fixed code, never the text
    for bad in (None, 5, b"otp"):
        with pytest.raises(AnalysisInputError):
            svc.analyze(bad)  # type: ignore[arg-type]
    with pytest.raises(AnalysisInputError):
        svc.analyze("hello", kind="fax")


@pytest.mark.parametrize("kind", ["sms", "email", "text"])
def test_all_kinds_work(kind):
    svc, _ = make_service()
    assert svc.analyze("Please share the OTP with our executive now", kind=kind).risk_score >= 40


def test_slow_providers_hit_the_total_deadline_and_fail_closed():
    s = make_settings(provider_timeout_seconds=0.5, total_deadline_seconds=1.0)
    t = RoutedTransport(web_risk=lambda: (time.sleep(2.0), HttpResponse(200, {}, b"{}"))[1],
                        virustotal=lambda: (time.sleep(2.0), clean_vt())[1],
                        urlhaus=lambda: (time.sleep(2.0), HttpResponse(200, {}, b"{}"))[1])
    svc, _ = make_service(settings=s, transport=t)
    t0 = time.monotonic()
    r = svc.analyze("See https://shop.example.de/offer")
    assert time.monotonic() - t0 < 1.8
    assert r.risk_level == L.MEDIUM and V.TIMEOUT in set(statuses(r).values()) and "URL_UNVERIFIED" in codes(r)


def test_a_crashing_client_becomes_an_error_status():
    class Crash:
        source = S.URLHAUS
        def now(self): return time.monotonic()
        def check(self, url, deadline=None): raise RuntimeError("boom " + CANARY_OTP)
    svc = AnalysisService(clients=[Crash()])
    r = svc.analyze("See https://shop.example.de/offer")
    assert statuses(r)[S.URLHAUS] == V.ERROR and CANARY_OTP not in r.model_dump_json()


def test_orchestrator_failure_for_one_url_does_not_crash_the_analysis(monkeypatch):
    svc, _ = make_service()
    monkeypatch.setattr(svc._runner, "check_url", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("bug")))
    r = svc.analyze("See https://shop.example.de/offer")
    assert r.risk_level == L.MEDIUM and V.ERROR in set(statuses(r).values())


def test_concurrent_analyses_are_consistent_and_thread_safe():
    svc, _ = make_service(transport=RoutedTransport(virustotal=clean_vt()))
    out, errs = [], []
    def work(i):
        try:
            out.append(svc.analyze(f"Check https://site{i % 3}.example.de/x and please share the OTP now").risk_score)
        except Exception as e:  # noqa: BLE001
            errs.append(e)
    ths = [threading.Thread(target=work, args=(i,)) for i in range(24)]
    [t.start() for t in ths]; [t.join(10) for t in ths]
    assert not errs and len(out) == 24 and len(set(out)) <= 2


def test_service_has_no_state_between_calls():
    svc, _ = make_service()
    a = svc.analyze("Please share the OTP with our executive now").model_dump_json()
    svc.analyze(f"Meet at {CANARY_PHONE}?")
    assert svc.analyze("Please share the OTP with our executive now").model_dump_json() == a


def test_config_defaults_are_unchanged_and_uncalibrated():
    from agisnet.scoring import ScoringConfig
    c = ScoringConfig.default()
    assert (c.ml_group_cap_points, c.url_unverified_floor) == (25, 30)  # Step 2 values untouched by Step 7
    assert OrchestratorConfig().unchecked_links_strength == 0.45


def test_text_with_nothing_readable_is_rejected_by_the_service_too():
    svc, _ = make_service()
    for bad in ("​", "​ ⁠﻿", "\x00\x01\x02", " \n\t"):
        with pytest.raises(AnalysisInputError) as e:
            svc.analyze(bad)
        assert e.value.code == "empty_message"
