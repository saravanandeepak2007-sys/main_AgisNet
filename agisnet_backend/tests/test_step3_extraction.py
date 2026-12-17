import time

import pytest

from agisnet.analyzers.urls import UrlConfig, extract_urls
from agisnet.analyzers.urls.models import UrlFlag as F


def sanitized(text, kind="sms", **kw):
    return [u.result.sanitized_url for u in extract_urls(text, kind, UrlConfig(**kw)).urls]


def test_multiple_urls_mixed_forms():
    t = "Pay at https://pay.example.com/x and www.example.org/a, or bit.ly/3xYz then sbi.co.in/login!"
    assert sanitized(t) == [
        "https://pay.example.com/x", "http://www.example.org/a", "http://bit.ly/3xYz", "http://sbi.co.in/login"]


@pytest.mark.parametrize("text,expected", [
    ("see (https://example.com/a_(b)) ok", "https://example.com/a_(b)"),
    ("see (https://example.com/a) ok", "https://example.com/a"),
    ("go to https://example.com/path.", "https://example.com/path"),
    ("go to https://example.com/path?x=1!!!", "https://example.com/path?x=1"),
    ("<https://example.com/x>", "https://example.com/x"),
    ('href="https://example.com/x"', "https://example.com/x"),
    ("click 'https://example.com/x'", "https://example.com/x"),
    ("リンク https://example.com/x。次へ", "https://example.com/x"),
    ("https://example.com/x，请点击", "https://example.com/x"),
    ("[link](https://example.com/x)", "https://example.com/x"),
])
def test_boundaries_and_trailing_punctuation(text, expected):
    assert sanitized(text) == [expected]


@pytest.mark.parametrize("text", [
    "email john@example.com now", "write to a.b@mail.example.co.in", "e.g. this", "version 3.5 is out", "open report.pdf",
    "run script.py", "U.S. and U.K.", "Rs.500 only", "<URL>", "no links here", "", "a.b", "hello.there", "photo.jpg and notes.txt",
    "5.5.5", "foo@bar.com/path",
])
def test_non_urls_are_not_extracted(text):
    assert extract_urls(text, "sms").urls == []


def test_email_address_domain_not_taken_as_url_but_real_link_next_to_it_is():
    out = sanitized("mail help@bank.com or visit bank.com/help")
    assert out == ["http://bank.com/help"]


def test_userinfo_url_is_still_a_url_not_an_email():
    r = extract_urls("https://google.com@evil.com/login", "sms").urls[0].result
    assert r.host == "evil.com" and F.HAS_USERINFO in r.flags


def test_dangerous_and_non_web_schemes_are_reported_not_shared():
    for t in ["javascript:alert(1)", "data:text/html;base64,PHNjcmlwdD4=", "file:///etc/passwd", "vbscript:x"]:
        u = extract_urls("tap " + t, "sms").urls[0].result
        assert F.UNSUPPORTED_SCHEME in u.flags and u.share.status.value == "skipped" and u.sanitized_url is None


def test_ftp_and_uppercase_scheme():
    assert sanitized("HTTPS://EXAMPLE.COM/Path") == ["https://example.com/Path"]  # path case is preserved
    assert sanitized("ftp://files.example.com/a.zip") == ["ftp://files.example.com/a.zip"]


def test_defanged_links():
    for t in ["hxxp://evil[.]com/login", "hxxps://evil(.)com/login", "evil[.]com/login"]:
        r = extract_urls(t, "text").urls[0].result
        assert r.host == "evil.com" and F.DEFANGED in r.flags


def test_hidden_zero_width_chars_removed_and_flagged():
    r = extract_urls("https://exa​mple.com/lo‍gin", "sms").urls[0].result
    assert r.sanitized_url == "https://example.com/login" and F.HIDDEN_CHARS in r.flags


def test_duplicates_merged_with_count_and_first_span():
    t = "a https://example.com/x b https://EXAMPLE.com:443/x#top c"
    out = extract_urls(t, "sms")
    assert len(out.urls) == 1 and out.urls[0].result.occurrences == 2 and out.total_found == 2
    assert t[slice(*out.urls[0].result.span)] == "https://example.com/x"


def test_max_urls_and_text_truncation():
    text = " ".join(f"https://h{i}.example.com/" for i in range(40))
    out = extract_urls(text, "sms", UrlConfig(max_urls=5))
    assert len(out.urls) == 5 and out.truncated
    out = extract_urls("x " * 100 + "https://late.example.com", "sms", UrlConfig(max_text_chars=100))
    assert out.text_truncated and out.urls == []


def test_bare_domain_detection_can_be_disabled():
    assert sanitized("bit.ly/abc and https://a.example.com", detect_bare_domains=False) == ["https://a.example.com/"]


def test_email_kind_quoted_printable_and_entities_and_html():
    body = ('<a href="https://example.com/a?x=1&amp;y=2">Click</a>\n'
            "Or copy https://example.com/very/long/pa=\nth?token=3Dabc")
    s = [u.result.sanitized_url for u in extract_urls(body, "email").urls]
    assert s[0] == "https://example.com/a?x=1&y=2"
    assert s[1].startswith("https://example.com/very/long/path?token=REDACTED")


def test_plain_text_kind_does_not_unescape_entities():
    assert sanitized("https://example.com/a?x=1&amp;y=2", kind="text") == ["https://example.com/a?x=1&amp;y=2"]


def test_bad_kind_rejected():
    with pytest.raises(ValueError):
        extract_urls("x", "fax")


def test_large_hostile_inputs_are_fast():
    for text in ["a." * 25_000, "http://" + "a" * 49_000, ("x.y" * 10_000), "https://" + "a.b." * 10_000 + "com", "(" * 40_000 + "http://a.com"]:
        t0 = time.perf_counter()
        extract_urls(text, "sms")
        assert time.perf_counter() - t0 < 2.0


def test_unicode_text_around_urls():
    assert sanitized("आपका खाता बंद होगा। https://bank-verify.example.com/kyc अभी क्लिक करें") == ["https://bank-verify.example.com/kyc"]
    assert sanitized("வங்கி: bit.ly/abc123 உடனே") == ["http://bit.ly/abc123"]
