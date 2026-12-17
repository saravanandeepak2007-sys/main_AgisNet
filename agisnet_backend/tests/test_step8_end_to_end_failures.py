"""Step 8: whole-system failure behaviour through the real orchestrator and the real API, with a FAULT transport.

The API must always answer (never a 5xx because a provider misbehaved), never report a link as safe because checks failed,
and never leak the message, the link, the keys or the exception text of a broken provider.
"""
import json
import logging

import pytest
from fastapi.testclient import TestClient

from agisnet.contracts import ProviderVerdict as V
from harness_faults import FAULTS, FAILURE_VERDICTS, PROVIDERS, FaultTransport
from agisnet.providers import HttpResponse
from step7_helpers import (clean_vt, CANARY_HOST, CANARY_MESSAGE, CANARY_OTP, KEYS, SECRET, bearer, block_network, make_app, make_service, make_settings, token)

LINK_MSG = "Your parcel is held. Pay the fee at http://parcel-fee-check.top/pay to release it"
PLAIN_MSG = "Hi, are we still meeting for lunch tomorrow at one?"
TI = {"web_risk", "urlhaus", "virustotal", "urlscan"}


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    block_network(monkeypatch)


def post(c, text, tok=None, **extra):
    return c.post("/v1/analyze", content=json.dumps({"text": text, **extra}), headers={"Content-Type": "application/json", **bearer(tok or token())})


def client(plan=None, default=None, **settings):
    svc, t = make_service(make_settings(**settings), FaultTransport(plan, default))
    app, _, _ = make_app(make_settings(**settings), service=svc)
    return TestClient(app, raise_server_exceptions=False), t


def ids(body):
    return {s["provider"]: s["verdict"] for s in body["provider_statuses"]}


# ---- every fault, all providers down at once -------------------------------------------------------
@pytest.mark.parametrize("fault", sorted(FAULTS))
def test_every_fault_on_every_provider_still_gives_a_cautious_answer_never_an_error(fault, caplog):
    caplog.set_level(logging.DEBUG)
    c, t = client(default=fault)
    r = post(c, LINK_MSG)
    assert r.status_code == 200, (fault, r.text[:200])
    body = r.json()
    if fault != "huge_numbers":                                    # (VirusTotal reads absurd counts as flagged: also cautious)
        assert body["risk_level"] in ("medium", "high"), fault
        assert "URL_UNVERIFIED" in [x["code"] for x in body["reasons"]] or body["risk_level"] == "high"
        assert body["low_risk_assurance"] in (None, "none")
    assert body["risk_score"] >= 30
    blob = r.text + "".join(m.getMessage() for m in caplog.records if m.name.startswith("agisnet"))
    for secret in (*KEYS.values(), SECRET, "parcel-fee-check", "/pay"):
        assert secret not in blob, (fault, secret)


def test_all_providers_down_with_a_link_is_medium_with_failure_verdicts_reported():
    c, t = client(default="timeout")
    body = post(c, LINK_MSG).json()
    v = ids(body)
    assert body["risk_level"] == "medium" and body["risk_score"] == 30 and body["confidence"] < 0.5
    assert all(v[p] in {x.value for x in FAILURE_VERDICTS} for p in v if p in TI)
    assert not any(x in {"clean", "not_listed"} for p, x in v.items() if p in TI)


def test_all_providers_down_without_a_link_is_low_but_not_assured():
    c, t = client(default="timeout")
    body = post(c, PLAIN_MSG).json()
    assert body["risk_level"] == "low" and body["low_risk_assurance"] in ("limited", "none", None) and t.count() == 0


def test_listing_survives_a_partial_outage():
    c, t = client({"web_risk": HttpResponse(200, {}, b'{"threat":{"threatTypes":["SOCIAL_ENGINEERING"]}}'), "urlhaus": "timeout",
                   "virustotal": "http_503", "urlscan": "http_429"})
    body = post(c, LINK_MSG).json()
    assert body["risk_level"] == "high" and "WEB_RISK_LISTED" in [x["code"] for x in body["reasons"]]


def test_one_provider_up_and_clean_while_others_fail_is_still_not_assured():
    c, t = client({"web_risk": HttpResponse(200, {}, b"{}"), "urlhaus": "timeout", "virustotal": "http_503", "urlscan": "connection_error"})
    body = post(c, LINK_MSG).json()
    assert body["low_risk_assurance"] in (None, "none", "limited") and body["low_risk_assurance"] != "reasonable"
    assert body["coverage"]["value"] < 0.75


def test_listed_by_one_provider_and_clean_at_another_is_reported_as_conflict():
    """CONFLICT needs a real CLEAN answer: 'not listed' is deliberately not treated as evidence of safety."""
    c, t = client({"web_risk": HttpResponse(200, {}, b'{"threat":{"threatTypes":["MALWARE"]}}'), "virustotal": clean_vt()})
    body = post(c, "Have a look at http://holiday-photos-share.top/album").json()
    assert body["risk_level"] == "high" and "CONFLICTING_EVIDENCE" in [x["code"] for x in body["reasons"]]
    assert body["low_risk_assurance"] is None


def test_not_listed_alone_never_creates_a_conflict_or_a_clean_claim():
    c, t = client({"web_risk": HttpResponse(200, {}, b"{}"), "urlhaus": HttpResponse(200, {}, b'{"query_status":"no_results"}')})
    body = post(c, "Have a look at http://holiday-photos-share.top/album").json()
    assert "CONFLICTING_EVIDENCE" not in [x["code"] for x in body["reasons"]] and body["low_risk_assurance"] != "reasonable"


# ---- missing keys, end to end -----------------------------------------------------------------------
def test_no_keys_configured_means_no_provider_traffic_and_a_cautious_link_verdict():
    c, t = client(web_risk_api_key=None, urlhaus_auth_key=None, virustotal_api_key=None, urlscan_api_key=None)
    body = post(c, LINK_MSG).json()
    assert t.count() == 0 and body["risk_level"] == "medium"
    assert {v for p, v in ids(body).items() if p in TI} == {"not_configured"}
    s = c.get("/v1/status", headers=bearer()).json()
    assert "virustotal_api_key" not in json.dumps(s) and not any(KEYS[k] in json.dumps(s) for k in KEYS)


def test_some_keys_missing_only_those_providers_are_not_configured():
    c, t = client({"web_risk": HttpResponse(200, {}, b"{}")}, virustotal_api_key=None, urlscan_api_key=None)
    v = ids(post(c, LINK_MSG).json())
    assert v["virustotal"] == "not_configured" and v["urlscan"] == "not_configured" and v["web_risk"] == "not_listed"


# ---- a provider that blows up in an unexpected way ---------------------------------------------------
@pytest.mark.parametrize("exc", [RuntimeError("boom " + CANARY_OTP), ValueError("bad " + SECRET), KeyError(KEYS["web_risk_api_key"]),
                                 UnicodeDecodeError("utf-8", b"\xff", 0, 1, "x"), RecursionError("deep")])
def test_unexpected_exceptions_from_a_provider_become_error_statuses_without_leaking(exc, caplog):
    caplog.set_level(logging.DEBUG)
    c, t = client(default=exc)
    r = post(c, LINK_MSG)
    assert r.status_code == 200
    body = r.json()
    assert body["risk_level"] in ("medium", "high")
    blob = r.text + "".join(m.getMessage() for m in caplog.records if m.name.startswith("agisnet"))
    for secret in (CANARY_OTP, SECRET, KEYS["web_risk_api_key"], "boom", "parcel-fee-check"):
        assert secret not in blob


# ---- unchecked URLs ----------------------------------------------------------------------------------
def test_more_links_than_the_limit_are_flagged_unchecked_never_clean():
    links = " ".join(f"http://site{i}-update.top/x" for i in range(9))
    c, t = client(default=HttpResponse(200, {}, b"{}"))
    body = post(c, "Please see " + links).json()
    assert "LINKS_NOT_CHECKED" in [x["code"] for x in body["reasons"]] and body["risk_level"] != "low"
    assert t.count("web_risk") <= 5 and body["low_risk_assurance"] in (None, "none", "limited")


def test_private_or_sensitive_links_are_skipped_not_scanned_and_not_called_safe():
    c, t = client(default=HttpResponse(200, {}, b"{}"))
    body = post(c, "Open http://192.168.1.5/admin?token=abc123def456ghi789 now").json()
    assert t.count() == 0
    assert body["risk_level"] != "low" or body["low_risk_assurance"] in (None, "none", "limited")
    assert not any(v in ("clean",) for v in ids(body).values())


# ---- the API's own failure handling is intact under provider failure ---------------------------------------
def test_error_envelope_and_headers_unchanged_when_providers_fail():
    c, t = client(default="timeout")
    r = post(c, LINK_MSG)
    assert r.headers["cache-control"] == "no-store" and r.headers["x-content-type-options"] == "nosniff" and "x-request-id" in r.headers
    bad = c.post("/v1/analyze", content=b"{}", headers={"Content-Type": "application/json", **bearer()})
    assert bad.status_code == 422 and set(bad.json()["error"]) >= {"code", "message", "request_id"}


def test_repeated_outage_opens_breakers_and_stops_hammering_providers():
    c, t = client(default="timeout")
    tok = token()
    for _ in range(12):
        assert post(c, LINK_MSG, tok).status_code in (200, 429)
    assert t.count("web_risk") <= 10                       # 5 failures x (1 try + 1 retry), then the breaker stops further calls
