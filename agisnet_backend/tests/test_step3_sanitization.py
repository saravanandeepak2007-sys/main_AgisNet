import json
import logging
import socket

import pytest

from agisnet.analyzers.urls import UrlConfig, extract_urls, process_url, skipped_provider_statuses
from agisnet.analyzers.urls.models import RedactionKind as K, ShareStatus as S, UrlFlag as F
from agisnet.contracts import AnalysisRequestContext, ProviderVerdict as V, SignalSource as Src
from agisnet.scoring import RiskEngine

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
SECRETS = ["123456", "john@example.com", "9876543210", "hunter2pass", "4111111111111111", "AbCd1234EfGh5678IjKl9012", JWT,
           "550e8400-e29b-41d4-a716-446655440000", "deadbeefdeadbeefdeadbeefdeadbeef", "ABCDE1234F"]


def r(url, **kw):
    return process_url(url, UrlConfig(**kw)).result


def san(url):
    return r(url).sanitized_url


@pytest.mark.parametrize("url,expected", [
    ("https://a.com/x?otp=123456", "https://a.com/x?otp=REDACTED"),
    ("https://a.com/x?OTP=123456&page=2", "https://a.com/x?OTP=REDACTED&page=2"),
    ("https://a.com/x?email=john@example.com", "https://a.com/x?email=REDACTED"),
    ("https://a.com/x?email=john%40example.com", "https://a.com/x?email=REDACTED"),
    ("https://a.com/x?e=john%2540example.com", "https://a.com/x?e=REDACTED"),          # double-encoded
    ("https://a.com/x?e=john%40example.com&z=1", "https://a.com/x?e=REDACTED&z=1"),
    ("https://a.com/x?phone=9876543210", "https://a.com/x?phone=REDACTED"),
    ("https://a.com/x?m=%2B919876543210", "https://a.com/x?m=REDACTED"),
    ("https://a.com/x?m=98765-43210", "https://a.com/x?m=REDACTED"),
    ("https://a.com/x?password=hunter2pass", "https://a.com/x?password=REDACTED"),
    ("https://a.com/x?access_token=abc", "https://a.com/x?access_token=REDACTED"),
    ("https://a.com/x?accessToken=abc", "https://a.com/x?accessToken=REDACTED"),
    ("https://a.com/x?session-id=abc", "https://a.com/x?session-id=REDACTED"),
    ("https://a.com/x?c=4111111111111111", "https://a.com/x?c=REDACTED"),
    ("https://a.com/x?c=AbCd1234EfGh5678IjKl9012", "https://a.com/x?c=REDACTED"),
    ("https://a.com/x?c=550e8400-e29b-41d4-a716-446655440000", "https://a.com/x?c=REDACTED"),
    ("https://a.com/x?c=deadbeefdeadbeefdeadbeefdeadbeef", "https://a.com/x?c=REDACTED"),
    ("https://a.com/x?c=ABCDE1234F", "https://a.com/x?c=REDACTED"),
    ("https://a.com/x?user@example.com", "https://a.com/x?REDACTED"),
    ("https://a.com/x?9876543210", "https://a.com/x?REDACTED"),
])
def test_sensitive_values_masked(url, expected):
    x = r(url)
    assert x.sanitized_url == expected
    assert x.share.status == S.REDACTED_ONLY and not x.share.submit_allowed and x.share.scan_url == expected


def test_jwt_masked_under_any_name():
    assert san(f"https://a.com/x?foo={JWT}") == "https://a.com/x?foo=REDACTED"


@pytest.mark.parametrize("url", [
    "https://a.com/x?author=bob", "https://a.com/x?keyword=shoes", "https://a.com/x?page=2&sort=asc&q=hello+world",
    "https://a.com/x?lang=en&country=in", "https://a.com/x?id=12345", "https://a.com/x?year=2024-12-06",
    "https://a.com/x?ref=how-to-reset-your-password-now", "https://a.com/x?n=1234", "https://a.com/x?empty=&flag",
    "https://a.com/search?q=login+bank&utm=1",
])
def test_ordinary_parameters_are_left_alone(url):
    x = r(url)
    assert x.sanitized_url == url.replace("+", "+") and x.share.status == S.ALLOWED and x.share.submit_allowed and not x.redactions


def test_empty_sensitive_value_not_a_redaction():
    assert r("https://a.com/x?token=").redactions == []


def test_tracking_params_dropped_silently_and_status_stays_allowed():
    x = r("https://a.com/x?utm_source=sms&fbclid=abc&gclid=xyz&q=1&_ga=2.3")
    assert x.sanitized_url == "https://a.com/x?q=1" and F.TRACKING_REMOVED in x.flags and x.share.status == S.ALLOWED
    assert r("https://a.com/x?utm_source=sms").sanitized_url == "https://a.com/x"


def test_secrets_never_appear_anywhere_in_safe_output():
    for s in SECRETS:
        for tpl in ["https://a.com/x?v={}", "https://a.com/x?token={}&b=1", "https://a.com/{}/y", "https://a.com/x?redirect=https%3A%2F%2Fb.com%2F%3Fq%3D{}",
                    "https://u:{}@a.com/x", "https://a.com/x#access_token={}"]:
            if tpl == "https://a.com/{}/y" and s == "123456":
                continue  # short numbers in PATHS are deliberately kept (article ids); see limitations
            if s == "hunter2pass" and "token=" not in tpl and "u:{}@" not in tpl:
                continue  # a plain word under a neutral name is undetectable by design; see limitations
            url = tpl.format(s)
            x = process_url(url).result
            assert s not in x.model_dump_json(), (s, tpl)
            assert s not in (x.sanitized_url or "")


def test_param_name_that_is_itself_a_secret_is_not_recorded():
    x = r("https://a.com/x?john@example.com=1&tok=2")
    assert "john@example.com" not in x.model_dump_json()
    y = r("https://a.com/x?password=abc")
    assert [(d.kind, d.name) for d in y.redactions] == [(K.SECRET, "password")]


def test_redaction_records_names_and_kinds_only():
    x = r("https://a.com/x?otp=123456&email=a@b.co&phone=9876543210&sid=zzz")
    assert {(d.kind, d.name) for d in x.redactions} == {(K.OTP, "otp"), (K.EMAIL, "email"), (K.PHONE, "phone"), (K.TOKEN, "sid")}


# -------------------------------------------------------------- nested redirect parameters
def test_nested_url_sanitised_recursively():
    x = r("https://a.com/go?next=https%3A%2F%2Fb.com%2Fp%3Fotp%3D123456%26q%3D1")
    assert F.REDIRECT_PARAM in x.flags and "123456" not in x.sanitized_url
    assert x.sanitized_url == "https://a.com/go?next=https%3A%2F%2Fb.com%2Fp%3Fotp%3DREDACTED%26q%3D1"
    assert x.share.status == S.REDACTED_ONLY


def test_clean_nested_url_keeps_status_allowed():
    x = r("https://a.com/go?url=https%3A%2F%2Fb.com%2Fp")
    assert F.REDIRECT_PARAM in x.flags and x.share.status == S.ALLOWED


def test_nested_depth_limit_masks_deep_values():
    deep = "https://c.com/?t=1"
    from urllib.parse import quote
    for _ in range(4):
        deep = "https://a.com/?u=" + quote(deep, safe="")
    x = r(deep)
    assert "c.com" not in x.sanitized_url and x.share.status == S.REDACTED_ONLY


def test_nested_private_target_origin_only():
    x = r("https://a.com/go?u=http%3A%2F%2F10.0.0.1%2Fadmin%3Fk%3D1")
    assert "admin" not in x.sanitized_url


# -------------------------------------------------------------- path
@pytest.mark.parametrize("url,expected", [
    ("https://a.com/reset/AbCd1234EfGh5678IjKl9012/confirm", "https://a.com/reset/REDACTED/confirm"),
    ("https://a.com/u/john@example.com/profile", "https://a.com/u/REDACTED/profile"),
    ("https://a.com/u/john%40example.com", "https://a.com/u/REDACTED"),
    ("https://a.com/call/9876543210", "https://a.com/call/REDACTED"),
    ("https://a.com/v/550e8400-e29b-41d4-a716-446655440000", "https://a.com/v/REDACTED"),
])
def test_path_secrets_masked(url, expected):
    x = r(url)
    assert x.sanitized_url == expected and x.share.status == S.REDACTED_ONLY and "SENSITIVE_PATH_REDACTED" in x.share.reasons


@pytest.mark.parametrize("url", [
    "https://a.com/2024/12/06/news-article", "https://a.com/products/iphone-15-pro-max-256gb-black", "https://a.com/post/123456",
    "https://a.com/app-release-1.2.3.apk", "https://a.com/login", "https://a.com/en-in/help/account-security",
])
def test_ordinary_paths_untouched(url):
    assert san(url) == url and r(url).share.status == S.ALLOWED


# -------------------------------------------------------------- shorteners (never expanded)
def test_shortener_flagged_code_preserved_lookup_only():
    x = r("https://bit.ly/3xYz9Ab12CdEfGh34Ij")
    assert x.is_shortener and x.shortener_domain == "bit.ly" and F.SHORTENER in x.flags
    assert x.sanitized_url == "https://bit.ly/3xYz9Ab12CdEfGh34Ij"          # code must survive for lookups
    assert x.share.status == S.ALLOWED and not x.share.submit_allowed and "SHORTENER_LOOKUP_ONLY" in x.share.reasons
    assert r("https://bit.ly/abc", share_shorteners_for_submit=True).share.submit_allowed
    assert r("https://go.example.org/x", extra_shortener_domains=frozenset({"example.org"})).is_shortener
    assert r("https://sub.tinyurl.com/x").is_shortener and not r("https://notbit.ly.evil.com/x").is_shortener
    assert not r("https://xbit.ly/x").is_shortener


def test_shortener_query_secrets_still_masked():
    x = r("https://bit.ly/abc?email=a@b.co")
    assert x.sanitized_url == "https://bit.ly/abc?email=REDACTED" and x.share.status == S.REDACTED_ONLY


def test_shorteners_never_resolved_network_forbidden(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("network access attempted")
    for name in ("socket", "create_connection", "getaddrinfo", "gethostbyname"):
        monkeypatch.setattr(socket, name, boom, raising=True)
    out = extract_urls("bit.ly/abc tinyurl.com/x https://t.co/y http://127.0.0.1/ https://evil[.]com/p?otp=123456 " * 20, "sms")
    assert out.urls


# -------------------------------------------------------------- sharing policy / bridge to Step 2
def test_policy_levels():
    assert r("https://a.com/").share.status == S.ALLOWED
    assert r("https://a.com/?otp=1").share.status == S.REDACTED_ONLY
    assert r("http://localhost/").share.status == S.SKIPPED
    assert r("https://a.com/?otp=1", skip_if_redacted=True).share.status == S.SKIPPED
    assert "REDACTED_BY_POLICY" in r("https://a.com/?otp=1", skip_if_redacted=True).share.reasons


def test_scan_url_is_always_exactly_the_sanitised_url_or_none():
    for u in ["https://a.com/p?otp=1&x=2", "http://10.0.0.1/a?t=1", "https://a.com/", "bit.ly/zz", "javascript:alert(1)", "https://a.com:99999"]:
        x = r(u)
        assert x.share.scan_url in (None, x.sanitized_url)
        assert (x.share.scan_url is None) == (x.share.status == S.SKIPPED)


def test_skipped_statuses_bridge():
    skipped = r("http://192.168.0.1/")
    assert {s.provider for s in skipped_provider_statuses(skipped)} == {Src.WEB_RISK, Src.URLHAUS, Src.VIRUSTOTAL, Src.URLSCAN}
    assert all(s.verdict == V.SKIPPED_PRIVACY for s in skipped_provider_statuses(skipped))
    assert [s.provider for s in skipped_provider_statuses(r("https://a.com/?otp=1"))] == [Src.URLSCAN]
    assert skipped_provider_statuses(r("https://a.com/")) == []


def test_skipped_private_url_is_never_treated_as_clean_by_risk_engine():
    sts = skipped_provider_statuses(r("http://192.168.0.1/login"))
    res = RiskEngine().analyze([], sts, AnalysisRequestContext(has_url=True))
    assert res.risk_score >= 30 and "URL_UNVERIFIED" in [x.code for x in res.reasons] and res.low_risk_assurance is None


# -------------------------------------------------------------- originals stay in memory only
def test_original_only_in_memory_and_hidden_from_repr_str_json_and_logs(caplog):
    url = "https://a.com/x?otp=123456&email=john@example.com"
    pu = process_url(url)
    assert pu.original_in_memory_only() == url
    outcome = extract_urls(f"hi {url}", "sms")
    blobs = [repr(pu), str(pu), repr(outcome), repr(outcome.urls), pu.result.model_dump_json(), json.dumps(pu.result.model_dump(mode="json"))]
    logging.getLogger("agisnet.test").warning("url=%s outcome=%r", pu, outcome)
    blobs.append(caplog.text)
    for b in blobs:
        assert "123456" not in b and "john@example.com" not in b and "otp=123456" not in b


def test_step1_redactor_also_scrubs_url_secrets_as_second_line_of_defence():
    from agisnet.core.redaction import default_redactor
    out = default_redactor.redact_text("opened https://user:pw123@a.com/x")
    assert "pw123" not in out


def test_url_id_is_keyed_and_stable_within_process():
    a, b = r("https://a.com/x"), r("https://A.com/x#f")
    assert a.url_id == b.url_id and len(a.url_id) == 16 and "a.com" not in a.url_id


def test_results_are_frozen_models():
    from pydantic import ValidationError
    with pytest.raises(ValidationError):
        r("https://a.com/").share = None
