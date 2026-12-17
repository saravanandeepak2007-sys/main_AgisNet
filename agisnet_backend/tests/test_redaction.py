import pytest
from pydantic import SecretStr

from agisnet.core.fingerprint import fingerprint
from agisnet.core.redaction import REDACTED, REDACTED_MESSAGE, Redactor

R = Redactor()
GKEY = "AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"  # fake, shape of a Google key


@pytest.mark.parametrize("text,leaked", [
    (f"https://webrisk.googleapis.com/v1/uris:search?key={GKEY}&uri=http://a.b", GKEY),
    ("GET /x?api_key=ABCDEF123456&x=1", "ABCDEF123456"),
    ("GET /x?access_token=tok_abcdef123456", "tok_abcdef123456"),
    ('{"api_key": "SuperSecretValue99"}', "SuperSecretValue99"),
    ("{'token': 'abc123def456'}", "abc123def456"),
    ("x-apikey: 0123456789abcdef", "0123456789abcdef"),
    ("Auth-Key: myAbuseChKey12345", "myAbuseChKey12345"),
    ("API-Key: urlscanKey-9999", "urlscanKey-9999"),
    ("Authorization: Bearer abcdefghijklmnop12345", "abcdefghijklmnop12345"),
    ("Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA=="),
    ("curl -H 'Authorization: token ghp_abcdefghijklmnop'", "ghp_abcdefghijklmnop"),
    ("Cookie: sid=abc123; theme=dark", "sid=abc123"),
    ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.SflKxwRJSMeKKF2QT4fwpM", "eyJhbGciOiJIUzI1NiJ9"),
    ("postgres://admin:hunter2pass@db.internal:5432/x", "hunter2pass"),
    ("password=Sup3rS3cret!", "Sup3rS3cret"),
])
def test_credentials_are_removed(text, leaked):
    out = R.redact_text(text)
    assert leaked not in out, out
    assert "REDACTED" in out


def test_registered_literal_secret_is_removed_everywhere_and_url_encoded():
    r = Redactor()
    r.register_secret("pa$$w0rd/with+chars&more")
    for text in ["pa$$w0rd/with+chars&more", "q=pa%24%24w0rd%2Fwith%2Bchars%26more", "q=pa%24%24w0rd%2Fwith%2Bchars%26more".upper()[:0] + "x"]:
        assert "w0rd" not in r.redact_text(text) or text == "x"
    assert r.redact_text("literal pa$$w0rd/with+chars&more here") == f"literal {REDACTED} here"


def test_secretstr_registration_and_values():
    r = Redactor()
    r.register_secret(SecretStr("another-long-secret-value"))
    assert "another-long" not in r.redact_text("boom another-long-secret-value boom")
    assert r.redact_value(SecretStr("whatever-it-is")) == REDACTED


@pytest.mark.parametrize("text,leaked", [
    ("Your OTP is 482913, do not share", "482913"),
    ("482913 is your one time password", "482913"),
    ("verification code: 7731", "7731"),
    ("OTP=123456", "123456"),
    ("use one-time passcode 99887766 now", "99887766"),
    ("CVV 123 and PIN is 4821", "4821"),
])
def test_otp_codes_are_masked(text, leaked):
    assert leaked not in R.redact_text(text)


@pytest.mark.parametrize("text,leaked", [
    ("call +91 98765 43210 now", "98765 43210"),
    ("call 9876543210 now", "9876543210"),
    ("call +91-9876543210 now", "9876543210"),
    ("intl +14155552671 ok", "14155552671"),
    ("mail jane.doe+x@example.co.in please", "jane.doe"),
    ("card 4111 1111 1111 1111", "4111 1111 1111 1111"),
    ("card 5500-0000-0000-0004", "5500-0000-0000-0004"),
    ("aadhaar 2345 6789 0123", "2345 6789 0123"),
])
def test_personal_data_is_masked(text, leaked):
    assert leaked not in R.redact_text(text)


def test_invalid_luhn_number_is_not_treated_as_card():
    assert "4111 1111 1111 1112" in R.redact_text("order 4111 1111 1111 1112 shipped")


@pytest.mark.parametrize("text", [
    "Scan finished in 120 ms for 3 urls",
    "provider=virustotal key_configured=True token_count=5",
    "sha256=" + "ab12" * 16,
    "fingerprint=" + fingerprint("hello world"),
    "monkey=banana turkey: dinner",
    "2026-12-06T10:15:30.123Z request_id=7f3a9c",
    "status=429 retry_after=15 quota_remaining=0",
])
def test_benign_text_is_untouched(text):
    assert R.redact_text(text) == text


def test_redaction_is_idempotent():
    messy = f"key={GKEY} Authorization: Bearer abcdefgh12345678 OTP is 482913 +91 9876543210 a@b.com"
    once = R.redact_text(messy)
    assert R.redact_text(once) == once


def test_redact_value_handles_nested_structures_and_message_fields():
    data = {
        "headers": {"Authorization": "Bearer abcdefghijklmnop", "X-ApiKey": "k" * 20, "Accept": "json"},
        "message": "Dear customer your OTP is 123456",
        "body": "anything",
        "urls": ["http://a.example/?token=abc12345"],
        "count": 3, "ok": True, "none": None,
        "nested": {"deep": {"password": "pw"}},
    }
    out = R.redact_value(data)
    assert out["headers"]["Authorization"] == REDACTED and out["headers"]["X-ApiKey"] == REDACTED
    assert out["headers"]["Accept"] == "json"
    assert out["message"] == REDACTED_MESSAGE and out["body"] == REDACTED_MESSAGE
    assert "abc12345" not in out["urls"][0]
    assert out["count"] == 3 and out["ok"] is True and out["none"] is None
    assert out["nested"]["deep"]["password"] == REDACTED


def test_redact_value_stringifies_unknown_objects_safely():
    class Boom:
        def __str__(self):
            return "obj with key=SECRETVALUE123"
    assert "SECRETVALUE123" not in str(R.redact_value(Boom()))
    assert R.redact_value(b"\x00\x01") == "[BYTES len=2]"


def test_deeply_nested_values_do_not_recurse_forever():
    d = cur = {}
    for _ in range(50):
        cur["x"] = {}
        cur = cur["x"]
    R.redact_value(d)  # must terminate
