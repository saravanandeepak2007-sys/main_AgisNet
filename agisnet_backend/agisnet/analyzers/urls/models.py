"""Safe, serialisable URL analysis results.

``UrlResult`` is the ONLY url-related object meant to cross module boundaries, be logged or be shown.
It never holds the original URL, the unredacted normalised URL, or any sensitive value.
The original lives only inside ``ProcessedUrl`` (in memory) and is hidden from repr/str/pickle-friendly dumps.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field


class UrlFlag(str, Enum):
    # how it was written
    DEFANGED = "defanged"
    HIDDEN_CHARS = "hidden_chars"
    SCHEME_ASSUMED = "scheme_assumed"
    BACKSLASH_USED = "backslash_used"
    # host
    IP_HOST = "ip_host"
    OBFUSCATED_IP = "obfuscated_ip"
    NON_ASCII_HOST = "non_ascii_host"
    PUNYCODE_HOST = "punycode_host"
    MIXED_SCRIPT_HOST = "mixed_script_host"
    ENCODED_HOST = "encoded_host"
    DEEP_SUBDOMAINS = "deep_subdomains"
    SHORTENER = "shortener"
    PRIVATE_HOST = "private_host"
    LOCAL_HOSTNAME = "local_hostname"
    SINGLE_LABEL_HOST = "single_label_host"
    # structure
    HAS_USERINFO = "has_userinfo"
    NONSTANDARD_PORT = "nonstandard_port"
    HAS_FRAGMENT = "has_fragment"
    SENSITIVE_FRAGMENT = "sensitive_fragment"
    MALFORMED_ENCODING = "malformed_encoding"
    DOUBLE_ENCODING = "double_encoding"
    REDIRECT_PARAM = "redirect_param"
    TRACKING_REMOVED = "tracking_removed"
    TOO_LONG = "too_long"
    UNSUPPORTED_SCHEME = "unsupported_scheme"
    INVALID = "invalid"


class ShareStatus(str, Enum):
    ALLOWED = "allowed"  # nothing sensitive found: the sanitised URL may be sent to external lookups
    REDACTED_ONLY = "redacted_only"  # sensitive parts were masked: only the masked URL may be sent, lookups only
    SKIPPED = "skipped"  # must not be sent to any external service


class RedactionKind(str, Enum):
    EMAIL = "email"
    PHONE = "phone"
    OTP = "otp"
    CARD = "card"
    NUMERIC_ID = "numeric_id"
    TOKEN = "token"
    SECRET = "secret"
    IDENTIFIER = "identifier"
    USERINFO = "userinfo"
    NESTED_URL = "nested_url"


class Redaction(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    location: str  # query | path | fragment | userinfo
    kind: RedactionKind
    name: Optional[str] = Field(default=None, max_length=40, description="Parameter NAME only, never a value")


class ExternalShare(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    status: ShareStatus
    reasons: List[str] = Field(default_factory=list)
    scan_url: Optional[str] = Field(default=None, description="The only form that may leave the server; None when SKIPPED")
    submit_allowed: bool = Field(
        default=False, description="May a service that FETCHES/PUBLISHES the URL (e.g. urlscan) receive it?"
    )


class UrlResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    url_id: str = Field(description="Keyed HMAC fingerprint of the normalised URL; safe to log")
    sanitized_url: Optional[str] = Field(default=None, description="Masked, fragment-free, userinfo-free; None if invalid")
    scheme: Optional[str] = None
    host: Optional[str] = Field(default=None, description="ASCII (punycode) host")
    display_host: Optional[str] = Field(default=None, description="Unicode form of the host for display")
    port: Optional[int] = None
    is_ip: bool = False
    is_shortener: bool = False
    shortener_domain: Optional[str] = None
    flags: List[UrlFlag] = Field(default_factory=list)
    redactions: List[Redaction] = Field(default_factory=list)
    share: ExternalShare
    occurrences: int = 1
    span: Tuple[int, int] = (0, 0)


@dataclass(frozen=True)
class ProcessedUrl:
    """A UrlResult plus the in-memory-only original. Never log or serialise this object."""

    result: UrlResult
    _original: str = field(repr=False, default="")
    _normalized: str = field(repr=False, default="")

    def original_in_memory_only(self) -> str:
        """Returns the URL exactly as found. Caller must not log, store or transmit it."""
        return self._original

    def normalized_in_memory_only(self) -> str:
        """Normalised but UNREDACTED URL (may contain tokens). Never log, store or transmit it."""
        return self._normalized

    def __repr__(self) -> str:
        return f"ProcessedUrl(url_id={self.result.url_id}, host={self.result.host!r}, share={self.result.share.status.value})"

    __str__ = __repr__


@dataclass(frozen=True)
class ExtractionOutcome:
    urls: List[ProcessedUrl]
    total_found: int
    truncated: bool  # more unique URLs than max_urls
    text_truncated: bool  # input longer than max_text_chars

    def results(self) -> List[UrlResult]:
        return [u.result for u in self.urls]
