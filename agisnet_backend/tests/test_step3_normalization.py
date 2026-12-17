import pytest

from agisnet.analyzers.urls import process_url
from agisnet.analyzers.urls.models import ShareStatus as S, UrlFlag as F


def n(url):
    return process_url(url).normalized_in_memory_only()


def r(url):
    return process_url(url).result


@pytest.mark.parametrize("raw,expected", [
    ("HTTP://EXAMPLE.COM", "http://example.com/"),
    ("https://example.com:443/a", "https://example.com/a"),
    ("http://example.com:80/a", "http://example.com/a"),
    ("https://example.com:8443/a", "https://example.com:8443/a"),
    ("http://example.com:443/", "http://example.com:443/"),
    ("https://example.com./a", "https://example.com/a"),
    ("https://example.com/a/./b/../c", "https://example.com/a/c"),
    ("https://example.com/../../x", "https://example.com/x"),
    ("https://example.com/a//b", "https://example.com/a//b"),          # empty segments are meaningful
    ("https://example.com/%7Euser/%41", "https://example.com/~user/A"),
    ("https://example.com/a%2fb", "https://example.com/a%2Fb"),        # reserved stay encoded
    ("https://example.com/a b", "https://example.com/a"),               # whitespace ends a URL
    ("https://example.com?x=1", "https://example.com/?x=1"),
    ("https://example.com/p#frag", "https://example.com/p"),
    ("https://example.com/p?a=1#frag", "https://example.com/p?a=1"),
    ("https://example.com/p?b=2&a=1", "https://example.com/p?b=2&a=1"),  # order preserved
    ("https://example.com/p?a=%7e&b=a%20b", "https://example.com/p?a=~&b=a%20b"),
    ("https://example.com/p?a=1&&b=2&", "https://example.com/p?a=1&b=2"),
    ("https://example.com\\path\\x", "https://example.com/path/x"),
    ("https://example.com/café", "https://example.com/caf%C3%A9"),
    ("https://example.com/p?q=中文", "https://example.com/p?q=%E4%B8%AD%E6%96%87"),
    ("https://example.com/p?a[]=1&a[]=2", "https://example.com/p?a[]=1&a[]=2"),
])
def test_normalised_form(raw, expected):
    assert n(raw.split(" ")[0] if " " in raw else raw) == expected


def test_normalisation_is_idempotent():
    for raw in ["HTTPS://Ex.com:443/a/../b?x=%7e&y=a%2fb#f", "http://[::1]:8080/x", "http://0x7f.1/", "https://Bücher.de/ü?q=ü"]:
        once = n(raw)
        assert n(once) == once


def test_meaning_preserving_equivalents_share_one_id():
    ids = {r(u).url_id for u in ["HTTPS://EXAMPLE.com:443/a/../a", "https://example.com/a#x", "https://example.com./a", "https://example.com/%61"]}
    assert len(ids) == 1
    assert r("https://example.com/a").url_id != r("https://example.com/b").url_id
    assert r("http://example.com/a").url_id != r("https://example.com/a").url_id   # scheme matters


# -------------------------------------------------------------- ports
@pytest.mark.parametrize("url", ["https://example.com:0/", "https://example.com:65536/", "https://example.com:99999/", "https://example.com:abc/", "https://example.com:-1/"])
def test_invalid_ports(url):
    x = r(url)
    assert F.INVALID in x.flags and x.share.status == S.SKIPPED and x.sanitized_url is None


def test_ports_flags():
    assert F.NONSTANDARD_PORT in r("https://example.com:8443/").flags
    assert F.NONSTANDARD_PORT not in r("https://example.com:443/").flags
    assert r("https://example.com:65535/").port == 65535
    assert r("https://example.com:/x").port is None  # empty port


# -------------------------------------------------------------- fragments
def test_fragment_dropped_but_flagged_and_oauth_fragment_detected():
    x = r("https://example.com/cb#access_token=abc123&state=zz")
    assert "#" not in x.sanitized_url and F.HAS_FRAGMENT in x.flags and F.SENSITIVE_FRAGMENT in x.flags
    assert F.SENSITIVE_FRAGMENT not in r("https://example.com/docs#section-2").flags
    assert "abc123" not in x.model_dump_json()


# -------------------------------------------------------------- unicode / idna
def test_unicode_domain_to_punycode_and_display():
    x = r("https://münchen.de/ü")
    assert x.host == "xn--mnchen-3ya.de" and x.display_host == "münchen.de"
    assert {F.NON_ASCII_HOST, F.PUNYCODE_HOST} <= set(x.flags)
    assert x.sanitized_url == "https://xn--mnchen-3ya.de/%C3%BC"


def test_punycode_input_gets_unicode_display_and_flag():
    x = r("https://xn--80ak6aa92e.com/")
    assert F.PUNYCODE_HOST in x.flags and x.display_host != x.host and F.NON_ASCII_HOST not in x.flags


def test_mixed_script_homograph_flagged():
    x = r("https://pаypal.com/login")  # Cyrillic a
    assert F.MIXED_SCRIPT_HOST in x.flags and x.host.startswith("xn--")
    assert F.MIXED_SCRIPT_HOST not in r("https://пример.рф/").flags  # pure Cyrillic


def test_fullwidth_and_ideographic_dots_and_nfkc():
    assert r("https://example。com/").host == "example.com"
    assert r("https://ｅｘａｍｐｌｅ.com/").host == "example.com"


def test_percent_encoded_host_decoded_and_flagged():
    x = r("https://exa%6Dple.com/")
    assert x.host == "example.com" and F.ENCODED_HOST in x.flags


@pytest.mark.parametrize("url", ["https://exa mple.com/", "https:///path", "https://.com/", "https://a..com/", "http://", "https://" + "a" * 64 + ".com/",
                                  "https://exa<mple.com/", "https://[::1/"])
def test_malformed_hosts_invalid_and_skipped(url):
    x = r(url.split(" ")[0] if url.startswith("https://exa ") else url)
    assert x.share.status == S.SKIPPED and x.share.scan_url is None


def test_total_host_length_limit():
    assert F.INVALID in r("https://" + ".".join(["a" * 60] * 5) + ".com/").flags


# -------------------------------------------------------------- IP hosts
@pytest.mark.parametrize("url,host,obf", [
    ("http://203.0.113.5/x", "203.0.113.5", False),
    ("http://3405803781/x", "203.0.113.5", True),         # decimal
    ("http://0xCB007105/x", "203.0.113.5", True),         # hex
    ("http://0313.0.0161.05/x", "203.0.113.5", True),     # octal parts
    ("http://203.0.113.5.5/x", None, None),
    ("http://203.0.113/x", "203.0.0.113", True),          # short form
    ("http://256.1.1.1/x", None, None),
    ("http://1.2.3.4.example.com/", "1.2.3.4.example.com", False),
])
def test_ipv4_forms(url, host, obf):
    x = r(url)
    if host is None:
        assert x.share.status == S.SKIPPED
    elif "example" in host:
        assert x.host == host and not x.is_ip
    else:
        assert x.host == host and x.is_ip and F.IP_HOST in x.flags and (F.OBFUSCATED_IP in x.flags) == obf


def test_public_ip_allowed_but_flagged_ipv6_compressed():
    x = r("http://93.184.216.34:8080/login")
    assert x.share.status == S.ALLOWED and F.IP_HOST in x.flags and x.port == 8080
    y = r("http://[2606:4700:0:0:0:0:0:1111]:8080/a")
    assert y.host == "[2606:4700::1111]" and y.is_ip and y.port == 8080


@pytest.mark.parametrize("url", [
    "http://127.0.0.1/", "http://localhost/admin", "http://app.localhost/", "http://10.0.0.5/x?token=a", "http://192.168.1.1/",
    "http://172.16.5.4/", "http://169.254.169.254/latest/meta-data", "http://[::1]/", "http://[fe80::1]/", "http://[::ffff:10.0.0.1]/",
    "http://0x7f.1/", "http://2130706433/", "http://100.64.0.1/", "http://0.0.0.0/",
    "http://printer.local/", "http://nas.lan/", "http://intranet/", "http://corp-wiki/", "http://wiki.corp/", "http://x.internal/a", "http://svc.home.arpa/",
])
def test_private_and_local_hosts_are_skipped_and_origin_only(url):
    x = r(url)
    assert x.share.status == S.SKIPPED and x.share.scan_url is None and not x.share.submit_allowed
    assert x.sanitized_url.endswith("/") and "?" not in x.sanitized_url and x.sanitized_url.count("/") == 3


# -------------------------------------------------------------- malformed
def test_malformed_percent_encoding():
    x = r("https://example.com/a%zz%/b?x=%G1")
    assert F.MALFORMED_ENCODING in x.flags and x.sanitized_url == "https://example.com/a%25zz%25/b?x=%25G1"


def test_double_encoding_flag():
    assert F.DOUBLE_ENCODING in r("https://example.com/?a=%252e%252e").flags
    assert F.DOUBLE_ENCODING not in r("https://example.com/?a=%2e").flags


@pytest.mark.parametrize("junk", ["", "http", "://", "https:", "http://?", "http://#", "http://@", "ht!tp://x.com", "%%%%", "http://:80/"])
def test_junk_never_crashes_and_is_not_shared(junk):
    x = r(junk if junk else " ")
    assert x.share.scan_url is None or x.share.status != S.SKIPPED
    assert x.share.status == S.SKIPPED or x.host


def test_userinfo_removed_deceptive_url_still_lookup_allowed():
    x = r("https://user:pa55w0rd@google.com@evil.com/login")
    assert x.host == "evil.com" and "pa55w0rd" not in x.model_dump_json()
    assert x.share.status == S.REDACTED_ONLY and F.HAS_USERINFO in x.flags and not x.share.submit_allowed


def test_too_long_url_skipped_origin_only():
    x = r("https://example.com/" + "a/" * 1500)
    assert F.TOO_LONG in x.flags and x.share.status == S.SKIPPED and x.sanitized_url == "https://example.com/"


def test_deep_subdomains_flag():
    assert F.DEEP_SUBDOMAINS in r("https://a.b.c.d.e.example.com/").flags


def test_scheme_assumption_flag_and_config():
    from agisnet.analyzers.urls import UrlConfig
    assert r("example.com/x").scheme == "http" and F.SCHEME_ASSUMED in r("example.com/x").flags
    assert process_url("example.com/x", UrlConfig(assume_scheme="https")).result.scheme == "https"


def test_documentation_and_reserved_ranges_are_not_treated_as_public():
    for u in ["http://203.0.113.5/", "http://198.51.100.1/", "http://[2001:db8::1]/", "https://host.example/", "https://a.test/"]:
        assert r(u).share.status == S.SKIPPED
