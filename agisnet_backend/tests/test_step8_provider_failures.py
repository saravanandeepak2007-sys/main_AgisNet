"""Step 8: every provider x every fault. The one safety property: a failed check is never read as clean.

FAKE transport and a fake clock only. No network, no real key, no real sleeping.
"""
import logging
import threading

import pytest

from agisnet.analyzers.urls import process_url
from agisnet.contracts import ProviderVerdict as V
from agisnet.providers import HttpResponse, build_clients
from agisnet.providers.clients import UrlscanConfig
from harness_faults import (ANSWERED_NEGATIVE, FAILURE_VERDICTS, FAULTS, PROVIDERS, PUBLIC_URL, FakeClock, FaultTransport)
from step7_helpers import KEYS, SECRET, block_network, make_settings

URL = process_url(PUBLIC_URL)
SRC = {"web_risk": "web_risk", "urlhaus": "urlhaus", "virustotal": "virustotal", "urlscan": "urlscan"}


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    block_network(monkeypatch)


def make(plan=None, settings=None, **kw):
    clk = FakeClock()
    t = FaultTransport(plan)
    cl = build_clients(settings or make_settings(), t, urlscan=UrlscanConfig(submit_enabled=True, initial_wait=0.5, poll_interval=0.5, max_wait=5),
                       clock=clk.now, sleep=clk.sleep)
    by = {c.source.value.lower(): c for c in cl}
    return by, t, clk


def check(by, name, clk, budget=8.0):
    return by[SRC[name]].check(URL, deadline=clk.now() + budget)


# ---- the matrix ----------------------------------------------------------------------------------
@pytest.mark.parametrize("fault", sorted(FAULTS))
@pytest.mark.parametrize("provider", PROVIDERS)
def test_no_fault_is_ever_read_as_clean(provider, fault):
    by, t, clk = make({provider: fault})
    o = check(by, provider, clk)
    if provider == "virustotal" and fault == "huge_numbers":
        # absurd counts are read as "flagged" (fail closed); the strength must still be bounded
        assert o.status.verdict == V.LISTED and all(0.0 <= s.strength <= 1.0 for s in o.signals)
        return
    assert o.status.verdict in FAILURE_VERDICTS, (provider, fault, o.status.verdict)
    assert o.status.verdict not in ANSWERED_NEGATIVE
    assert o.signals == [] or all(s.strength == 0 for s in o.signals)
    assert t.count(provider) <= 2                      # bounded: one retry at most, never a loop


@pytest.mark.parametrize("fault", sorted(FAULTS))
@pytest.mark.parametrize("provider", PROVIDERS)
def test_failures_never_leak_keys_urls_or_hosts(provider, fault, caplog):
    caplog.set_level(logging.DEBUG)
    by, t, clk = make({provider: fault})
    o = check(by, provider, clk)
    blob = repr(o) + o.status.detail + repr(by[provider]) + caplog.text
    for secret in (*KEYS.values(), SECRET, "sbi-kyc-update", "/login"):
        assert secret not in blob, (provider, fault, secret)


EXPECTED = {
    "timeout": V.TIMEOUT, "connection_error": V.UNAVAILABLE, "http_429": V.RATE_LIMITED, "http_500": V.UNAVAILABLE,
    "http_502": V.UNAVAILABLE, "http_503": V.UNAVAILABLE, "http_401": V.ERROR, "http_403": V.ERROR, "http_400": V.ERROR,
    "redirect_302": V.ERROR, "empty_body": V.ERROR, "html_instead_of_json": V.ERROR, "truncated_json": V.ERROR,
    "json_array": V.ERROR, "json_null": V.ERROR, "unknown_status_418": V.ERROR, "bad_utf8": V.ERROR, "deeply_nested": V.ERROR,
}


@pytest.mark.parametrize("fault,verdict", sorted(EXPECTED.items()))
@pytest.mark.parametrize("provider", PROVIDERS)
def test_failures_map_to_the_documented_verdict(provider, fault, verdict):
    by, _, clk = make({provider: fault})
    assert check(by, provider, clk).status.verdict == verdict


def test_web_risk_200_without_a_threat_field_is_not_an_answer():
    """Regression found by this harness: a 200 body other than {} used to read as NOT_LISTED."""
    for body in (b'{"error":{"code":403}}', b'{"unexpected":true}', b'{"threats":[]}'):
        by, _, clk = make({"web_risk": HttpResponse(200, {}, body)})
        assert check(by, "web_risk", clk).status.verdict == V.ERROR, body
    by, _, clk = make({"web_risk": HttpResponse(200, {}, b"{}")})
    assert check(by, "web_risk", clk).status.verdict == V.NOT_LISTED          # the documented no-match answer still works
    by, _, clk = make({"web_risk": HttpResponse(200, {}, b'{"threat":{}}')})
    assert check(by, "web_risk", clk).status.verdict == V.NOT_LISTED


def test_not_listed_is_not_clean():
    by, _, clk = make({"web_risk": HttpResponse(200, {}, b"{}")})
    assert check(by, "web_risk", clk).status.verdict == V.NOT_LISTED != V.CLEAN


def test_checks_are_not_vacuous_a_real_listing_produces_a_signal():
    by, _, clk = make({"web_risk": HttpResponse(200, {}, b'{"threat":{"threatTypes":["SOCIAL_ENGINEERING"]}}'),
                       "urlhaus": HttpResponse(200, {}, b'{"query_status":"ok","url_status":"online","threat":"malware_download"}')})
    for p in ("web_risk", "urlhaus"):
        o = check(by, p, clk)
        assert o.status.verdict == V.LISTED and o.signals and o.signals[0].strength > 0


# ---- missing / blank keys ------------------------------------------------------------------------
@pytest.mark.parametrize("provider,field", [("web_risk", "web_risk_api_key"), ("urlhaus", "urlhaus_auth_key"),
                                            ("virustotal", "virustotal_api_key"), ("urlscan", "urlscan_api_key")])
@pytest.mark.parametrize("blank", [None, "", "   "])
def test_missing_or_blank_key_means_not_configured_and_no_request(provider, field, blank):
    s = make_settings(**{field: blank})
    by, t, clk = make(settings=s)
    o = check(by, provider, clk)
    assert o.status.verdict == V.NOT_CONFIGURED and not o.signals and t.count() == 0


def test_no_keys_at_all_is_every_provider_not_configured_and_zero_traffic():
    s = make_settings(web_risk_api_key=None, urlhaus_auth_key=None, virustotal_api_key=None, urlscan_api_key=None)
    by, t, clk = make(settings=s)
    assert {check(by, p, clk).status.verdict for p in PROVIDERS} == {V.NOT_CONFIGURED} and t.count() == 0


def test_urlscan_submission_is_off_by_default_even_with_a_key():
    clk, t = FakeClock(), FaultTransport()
    by = {c.source.value.lower(): c for c in build_clients(make_settings(), t, clock=clk.now, sleep=clk.sleep)}
    o = by["urlscan"].check(URL, deadline=clk.now() + 8)
    assert o.status.verdict == V.NOT_CONFIGURED and t.count("urlscan") == 0


# ---- retries, rate limits, quotas -----------------------------------------------------------------
def test_one_retry_for_transient_failures_then_give_up_and_the_second_try_can_succeed():
    by, t, clk = make({"web_risk": ["http_503", HttpResponse(200, {}, b"{}")]})
    assert check(by, "web_risk", clk).status.verdict == V.NOT_LISTED and t.count("web_risk") == 2
    by, t, clk = make({"web_risk": "http_503"})
    assert check(by, "web_risk", clk).status.verdict == V.UNAVAILABLE and t.count("web_risk") == 2 and clk.slept


def test_429_is_never_retried_and_starts_a_cooldown():
    by, t, clk = make({"web_risk": "http_429_retry_after"})
    assert check(by, "web_risk", clk).status.verdict == V.RATE_LIMITED and t.count() == 1
    assert check(by, "web_risk", clk).status.detail == "local_quota" and t.count() == 1     # no second call while cooling down
    clk.advance(2)
    assert check(by, "web_risk", clk).status.verdict == V.RATE_LIMITED and t.count() == 2   # cooldown over: tried again


@pytest.mark.parametrize("fault", ["http_429_retry_after_nan", "http_429_retry_after_negative", "http_429_retry_after_junk"])
def test_unusable_retry_after_falls_back_to_a_default_cooldown(fault):
    """Regression found by this harness: NaN or negative Retry-After disabled the cooldown and the client hammered the provider."""
    by, t, clk = make({"web_risk": fault})
    check(by, "web_risk", clk)
    for _ in range(5):
        check(by, "web_risk", clk)
    assert t.count() == 1
    clk.advance(61)
    check(by, "web_risk", clk)
    assert t.count() == 2


def test_hostile_retry_after_is_capped():
    by, t, clk = make({"web_risk": "http_429_retry_after_huge"})
    check(by, "web_risk", clk)
    clk.advance(301)
    check(by, "web_risk", clk)
    assert t.count() == 2


def test_virustotal_local_quota_stops_requests_before_the_provider_does():
    by, t, clk = make({"virustotal": HttpResponse(404, {}, b"{}")})
    verdicts = [check(by, "virustotal", clk).status for _ in range(6)]
    assert t.count("virustotal") == 4                                    # public-API limit: 4 per minute
    assert [v.verdict for v in verdicts[4:]] == [V.RATE_LIMITED, V.RATE_LIMITED] and verdicts[4].detail == "local_quota"
    clk.advance(61)
    check(by, "virustotal", clk)
    assert t.count("virustotal") == 5


# ---- circuit breaker ------------------------------------------------------------------------------
def test_breaker_opens_after_repeated_failures_and_stops_calling_the_provider():
    by, t, clk = make({"web_risk": "timeout"})
    for _ in range(5):
        check(by, "web_risk", clk)
    n = t.count("web_risk")
    for _ in range(10):
        o = check(by, "web_risk", clk)
        assert o.status.verdict == V.UNAVAILABLE and o.status.detail == "circuit_open"
    assert t.count("web_risk") == n


def test_breaker_isolates_providers():
    by, t, clk = make({"web_risk": "timeout", "urlhaus": HttpResponse(200, {}, b'{"query_status":"no_results"}')})
    for _ in range(6):
        check(by, "web_risk", clk)
    assert check(by, "urlhaus", clk).status.verdict == V.NOT_LISTED


def test_breaker_allows_one_trial_after_the_reset_time_and_closes_on_success():
    by, t, clk = make({"web_risk": "timeout"})
    for _ in range(5):
        check(by, "web_risk", clk)
    t.plan["web_risk"] = HttpResponse(200, {}, b"{}")
    clk.advance(59)
    assert check(by, "web_risk", clk).status.detail == "circuit_open"
    clk.advance(2)
    assert check(by, "web_risk", clk).status.verdict == V.NOT_LISTED
    assert check(by, "web_risk", clk).status.verdict == V.NOT_LISTED
    assert not by["web_risk"].breaker.is_open


def test_failed_trial_reopens_the_breaker():
    by, t, clk = make({"web_risk": "timeout"})
    for _ in range(5):
        check(by, "web_risk", clk)
    clk.advance(61)
    assert check(by, "web_risk", clk).status.verdict == V.TIMEOUT          # the one trial, and it fails
    assert check(by, "web_risk", clk).status.detail == "circuit_open"


def test_only_one_trial_runs_at_a_time():
    by, t, clk = make({"web_risk": "timeout"})
    for _ in range(5):
        check(by, "web_risk", clk)
    br = by["web_risk"].breaker
    clk.advance(61)
    assert br.allow() is True and br.allow() is False and br.allow() is False


def test_breaker_recovers_when_the_trial_is_refused_locally_by_a_spent_deadline():
    """Regression found by this harness: the half-open trial was left 'in flight' forever, disabling the provider until restart."""
    by, t, clk = make({"web_risk": "timeout"})
    for _ in range(5):
        check(by, "web_risk", clk)
    clk.advance(61)
    o = by["web_risk"].check(URL, deadline=clk.now() - 1)
    assert o.status.detail == "deadline_exceeded"
    t.plan["web_risk"] = HttpResponse(200, {}, b"{}")
    clk.advance(61)
    assert check(by, "web_risk", clk).status.verdict == V.NOT_LISTED


def test_breaker_recovers_when_the_trial_is_refused_locally_by_a_quota_cooldown():
    by, t, clk = make({"web_risk": "timeout"})
    for _ in range(5):
        check(by, "web_risk", clk)
    by["web_risk"].limiter.cool_down(30)
    clk.advance(61)
    clk.advance(0)
    by["web_risk"].limiter.cool_down(10)                                    # quota refuses the trial
    assert check(by, "web_risk", clk).status.detail == "local_quota"
    t.plan["web_risk"] = HttpResponse(200, {}, b"{}")
    clk.advance(61)
    assert check(by, "web_risk", clk).status.verdict == V.NOT_LISTED


# ---- deadlines -------------------------------------------------------------------------------------
def test_a_spent_deadline_means_timeout_and_no_request():
    by, t, clk = make()
    o = by["web_risk"].check(URL, deadline=clk.now() - 0.1)
    assert o.status.verdict == V.TIMEOUT and t.count() == 0


def test_a_slow_provider_cannot_exceed_the_budget():
    clk = FakeClock()
    by, t, _ = make({"web_risk": "timeout"})
    by["web_risk"]._clock = clk.now
    o = by["web_risk"].check(URL, deadline=clk.now() + 0.0001)
    assert o.status.verdict in (V.TIMEOUT,) and t.count() <= 1


# ---- threads ---------------------------------------------------------------------------------------
def test_concurrent_checks_during_an_outage_never_crash_or_return_clean():
    by, t, clk = make({"web_risk": "timeout"})
    results, errors = [], []

    def run():
        try:
            results.append(check(by, "web_risk", clk).status.verdict)
        except Exception as exc:                                            # noqa: BLE001
            errors.append(type(exc).__name__)

    ths = [threading.Thread(target=run) for _ in range(40)]
    [x.start() for x in ths]; [x.join() for x in ths]
    assert not errors and len(results) == 40 and set(results) <= FAILURE_VERDICTS


def test_parser_turns_hostile_nesting_into_a_bad_response_on_every_python():
    """Regression found by running the harness on Python 3.11: deep nesting raised RecursionError out of the urlscan submit path."""
    from agisnet.providers.base import BadResponse, parse_json_object
    for body in (b"[" * 5000 + b"]" * 5000, b"[" * 100000):
        with pytest.raises(BadResponse):
            parse_json_object(HttpResponse(200, {}, body))


def test_no_provider_client_ever_raises_whatever_the_body():
    for provider in PROVIDERS:
        for fault in ("deeply_nested", "bad_utf8", "huge_numbers", "wrong_types", "json_array"):
            by, _, clk = make({provider: fault})
            check(by, provider, clk)                                   # must return an outcome, never raise
