"""Central redaction engine.

Everything that can reach a log, an error message or a debug dump must pass through a
:class:`Redactor`. It is deliberately conservative: over-redacting a log line is acceptable,
leaking a credential, an OTP or a message body is not.

Layers (applied in this order by :meth:`Redactor.redact_text`):
  1. Literal secrets registered at start-up (exact match, plus URL-encoded variants).
  2. Structured credentials: URL user-info, Authorization / Cookie headers, Bearer tokens,
     ``key=...`` / ``"api_key": "..."`` pairs, Google-style API keys, JWTs.
  3. Personal data that can appear inside SMS/e-mail text: OTP codes, e-mail addresses,
     payment-card numbers (Luhn-validated), Aadhaar-style 12-digit IDs, phone numbers.

Design notes
  * Redaction is idempotent: ``redact(redact(x)) == redact(x)``.
  * Bare 64-hex strings are NOT redacted on purpose - URL/message fingerprints are SHA-256/HMAC
    values that we want to keep in logs. Real keys are caught by the literal registry or by the
    ``key=`` / header patterns.
  * Message bodies must never be logged at all; field-name based redaction in
    :meth:`Redactor.redact_value` is a safety net, not a licence to log them.
"""
from __future__ import annotations

import re
import threading
from typing import Any, Iterable, Optional
from urllib.parse import quote, quote_plus

from pydantic import SecretStr

REDACTED = "[REDACTED]"
REDACTED_MESSAGE = "[REDACTED_MESSAGE]"

# Field names (normalised: lower-case, '-' -> '_') whose VALUE is always replaced.
SECRET_FIELD_NAMES = frozenset({
    "api_key", "apikey", "x_apikey", "x_api_key", "auth_key", "key", "token", "access_token",
    "refresh_token", "id_token", "secret", "client_secret", "password", "passwd", "pwd",
    "authorization", "proxy_authorization", "cookie", "set_cookie", "otp", "pin", "cvv", "cvc",
    "app_token_secret", "session", "session_id", "signature",
})
MESSAGE_FIELD_NAMES = frozenset({
    "message", "message_text", "msg_body", "body", "text", "sms", "sms_text", "content",
    "email_body", "raw_message", "raw", "subject", "snippet",
})

_KEYS = (
    r"(?:x[-_]?api[-_]?key|api[-_]?key|apikey|auth[-_]?key|access[-_]?token|refresh[-_]?token|"
    r"id[-_]?token|client[-_]?secret|secret|token|password|passwd|pwd|key|signature|sig|"
    r"session[-_]?id|sessionid|otp|pin|cvv|cvc)"
)
_NOT_REDACTED_YET = r"(?!\[REDACTED)"

_RE_USERINFO = re.compile(r"(?P<scheme>[a-zA-Z][a-zA-Z0-9+.\-]*://)(?P<user>[^/\s:@]+):(?P<pw>[^/\s@]+)@")
_RE_AUTH = re.compile(
    rf"(?i)(?<![A-Za-z0-9])(?P<k>proxy-authorization|authorization)(?P<sep>[\"']?\s*[=:]\s*[\"']?)"
    rf"(?!(?:(?:bearer|basic|token|apikey)\s+)?\[REDACTED)"
    rf"(?P<scheme>(?:bearer|basic|token|apikey)\s+)?[^\s\"',;]+"
)
_RE_COOKIE = re.compile(rf"(?i)(?<![A-Za-z0-9])(?P<k>set-cookie|cookie)(?P<sep>[\"']?\s*[=:]\s*){_NOT_REDACTED_YET}[^\r\n]+")
_RE_BEARER = re.compile(rf"(?i)\bbearer\s+{_NOT_REDACTED_YET}[A-Za-z0-9._~+/=\-]{{8,}}")
_RE_KV = re.compile(
    rf"(?i)(?<![A-Za-z0-9])(?P<k>{_KEYS})(?P<kq>[\"']?)(?P<sep>\s*[=:]\s*)(?P<q>[\"']?)"
    rf"{_NOT_REDACTED_YET}(?P<v>[^\s&\"',;}}\])]+)"
)
_RE_GOOGLE_KEY = re.compile(r"AIza[0-9A-Za-z_\-]{35}")
_RE_JWT = re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")

_OTP_WORDS = r"(?:otp|one[- ]?time[- ]?(?:password|passcode|code|pin)|verification code|security code|passcode|cvv|cvc|pin)"
_RE_OTP_FWD = re.compile(rf"(?i)\b(?P<w>{_OTP_WORDS})\b(?P<mid>[^\d\n]{{0,25}}?)(?<![A-Za-z0-9])(?P<d>\d{{4,8}})(?![A-Za-z0-9])")
_RE_OTP_REV = re.compile(
    rf"(?i)(?<![A-Za-z0-9])\d{{4,8}}(?![A-Za-z0-9])(?=[^\n]{{0,30}}\b(?:otp|one[- ]?time|verification code|passcode|security code)\b)"
)
_RE_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_RE_CARD = re.compile(r"(?<![A-Za-z0-9])(?:\d[ \-]?){13,19}(?![A-Za-z0-9])")
_RE_AADHAAR = re.compile(r"(?<![A-Za-z0-9])(?<!\d[ \-])\d{4}[ \-]?\d{4}[ \-]?\d{4}(?![A-Za-z0-9])(?![ \-]\d)")
_RE_PHONE_IN = re.compile(r"(?<![A-Za-z0-9])(?:\+?91[\s\-]?)?[6-9]\d{4}[\s\-]?\d{5}(?![A-Za-z0-9])")
_RE_PHONE_INTL = re.compile(r"(?<![A-Za-z0-9])\+\d{1,3}[\s\-]?\d{6,12}(?![A-Za-z0-9])")


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _card_repl(match: "re.Match[str]") -> str:
    digits = re.sub(r"\D", "", match.group(0))
    if 13 <= len(digits) <= 19 and _luhn_ok(digits):
        return "[REDACTED_CARD]"
    return match.group(0)


def _norm_key(key: Any) -> str:
    return str(key).strip().lower().replace("-", "_")


class Redactor:
    """Thread-safe redactor with a registry of literal secrets."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._secrets: set[str] = set()
        self._literal_re: Optional["re.Pattern[str]"] = None

    # -- secret registry -------------------------------------------------------------
    def register_secret(self, value: "str | SecretStr | None") -> None:
        if value is None:
            return
        raw = value.get_secret_value() if isinstance(value, SecretStr) else str(value)
        if len(raw) < 6:  # too short to match safely; settings enforce >= 8 anyway
            return
        with self._lock:
            self._secrets.add(raw)
            self._rebuild()

    def register_secrets(self, values: Iterable["str | SecretStr | None"]) -> None:
        for v in values:
            self.register_secret(v)

    def clear_secrets(self) -> None:
        with self._lock:
            self._secrets.clear()
            self._literal_re = None

    def _rebuild(self) -> None:
        variants: set[str] = set()
        for s in self._secrets:
            variants.update({s, quote(s, safe=""), quote_plus(s)})
        ordered = sorted(variants, key=len, reverse=True)
        self._literal_re = re.compile("|".join(re.escape(v) for v in ordered)) if ordered else None

    def scrub_literals(self, text: str) -> str:
        rx = self._literal_re
        return rx.sub(REDACTED, text) if rx else text

    # -- text ---------------------------------------------------------------------------
    def redact_text(self, text: Any) -> str:
        if not isinstance(text, str):
            text = str(text)
        if not text:
            return text
        out = self.scrub_literals(text)
        out = _RE_USERINFO.sub(lambda m: f"{m['scheme']}{m['user']}:{REDACTED}@", out)
        out = _RE_AUTH.sub(lambda m: f"{m['k']}{m['sep']}{m['scheme'] or ''}{REDACTED}", out)
        out = _RE_COOKIE.sub(lambda m: f"{m['k']}{m['sep']}{REDACTED}", out)
        out = _RE_BEARER.sub(f"Bearer {REDACTED}", out)
        out = _RE_KV.sub(lambda m: f"{m['k']}{m['kq']}{m['sep']}{m['q']}{REDACTED}", out)
        out = _RE_GOOGLE_KEY.sub("[REDACTED_API_KEY]", out)
        out = _RE_JWT.sub("[REDACTED_JWT]", out)
        out = _RE_OTP_FWD.sub(lambda m: f"{m['w']}{m['mid']}[REDACTED_OTP]", out)
        out = _RE_OTP_REV.sub("[REDACTED_OTP]", out)
        out = _RE_EMAIL.sub("[REDACTED_EMAIL]", out)
        out = _RE_CARD.sub(_card_repl, out)
        out = _RE_AADHAAR.sub("[REDACTED_ID]", out)
        out = _RE_PHONE_IN.sub("[REDACTED_PHONE]", out)
        out = _RE_PHONE_INTL.sub("[REDACTED_PHONE]", out)
        return out

    # -- structured values ------------------------------------------------------------------
    def redact_value(self, value: Any, key: Any = None, _depth: int = 0) -> Any:
        """Redact any value destined for a log field. Keeps numbers/bools/None as they are."""
        if key is not None:
            nk = _norm_key(key)
            if nk in SECRET_FIELD_NAMES:
                return REDACTED
            if nk in MESSAGE_FIELD_NAMES:
                return REDACTED_MESSAGE
        if isinstance(value, SecretStr):
            return REDACTED
        if value is None or isinstance(value, (bool, int, float)):
            return value
        if _depth >= 6:
            return REDACTED
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, dict):
            return {str(k): self.redact_value(v, key=k, _depth=_depth + 1) for k, v in value.items()}
        if isinstance(value, (list, tuple, set, frozenset)):
            return [self.redact_value(v, _depth=_depth + 1) for v in value]
        if isinstance(value, (bytes, bytearray)):
            return f"[BYTES len={len(value)}]"
        return self.redact_text(str(value))


# Process-wide instance used by the logging setup and by Settings.
default_redactor = Redactor()
