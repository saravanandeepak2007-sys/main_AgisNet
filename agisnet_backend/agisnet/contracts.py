"""Unified data contracts shared by every AgisNet component (Step 2).

Nothing in here performs I/O. Contracts never carry raw message text, URLs, phone numbers or
secrets: a ``Signal`` holds only a reason *code*, a strength and a short, length-limited note.
"""
from __future__ import annotations

import re
from enum import Enum
from typing import Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

CONTRACT_VERSION = "1.0"
_CODE_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,63}$")


class RiskCategory(str, Enum):
    PHISHING = "phishing"
    MALICIOUS_URL = "malicious_url"
    OTP_SCAM = "otp_scam"
    FINANCIAL_FRAUD = "financial_fraud"
    IMPERSONATION = "impersonation"
    SPAM = "spam"


# Order used to break ties when choosing the primary category (most serious first).
CATEGORY_PRIORITY: List[RiskCategory] = [
    RiskCategory.MALICIOUS_URL,
    RiskCategory.OTP_SCAM,
    RiskCategory.FINANCIAL_FRAUD,
    RiskCategory.PHISHING,
    RiskCategory.IMPERSONATION,
    RiskCategory.SPAM,
]


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ConfidenceLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class SignalSource(str, Enum):
    WEB_RISK = "web_risk"
    SAFE_BROWSING = "safe_browsing"
    VIRUSTOTAL = "virustotal"
    URLHAUS = "urlhaus"
    URLSCAN = "urlscan"
    URL_ML = "url_ml"
    MESSAGE_RULES = "message_rules"
    TEXT_ML = "text_ml"  # reserved: no SMS/text model exists yet
    GEMINI = "gemini"


class SourceGroup(str, Enum):
    THREAT_INTEL = "threat_intel"  # correlated external reputation providers
    ML = "ml"  # statistical models (always capped)
    RULES = "rules"  # deterministic message rules


SOURCE_GROUP: Dict[SignalSource, SourceGroup] = {
    SignalSource.WEB_RISK: SourceGroup.THREAT_INTEL,
    SignalSource.SAFE_BROWSING: SourceGroup.THREAT_INTEL,
    SignalSource.VIRUSTOTAL: SourceGroup.THREAT_INTEL,
    SignalSource.URLHAUS: SourceGroup.THREAT_INTEL,
    SignalSource.URLSCAN: SourceGroup.THREAT_INTEL,
    SignalSource.URL_ML: SourceGroup.ML,
    SignalSource.TEXT_ML: SourceGroup.ML,
    SignalSource.GEMINI: SourceGroup.ML,
    SignalSource.MESSAGE_RULES: SourceGroup.RULES,
}


class ProviderVerdict(str, Enum):
    """What a check source actually told us. Only the first four are real answers.

    CLEAN       the source actively analysed the item and found nothing harmful
    NOT_LISTED  the item is simply absent from a blocklist (weak negative evidence, NOT proof of safety)
    LISTED      the source flags the item as harmful        (always paired with a Signal)
    SUSPICIOUS  the source flags the item as possibly harmful (always paired with a Signal)
    everything else is a FAILURE to answer and is never treated as CLEAN.
    """

    LISTED = "listed"
    SUSPICIOUS = "suspicious"
    CLEAN = "clean"
    NOT_LISTED = "not_listed"
    UNKNOWN = "unknown"
    ERROR = "error"
    TIMEOUT = "timeout"
    RATE_LIMITED = "rate_limited"
    UNAVAILABLE = "unavailable"
    NOT_CONFIGURED = "not_configured"
    SKIPPED_PRIVACY = "skipped_privacy"  # deliberately not sent to a public scanner
    DISABLED = "disabled"  # operator opted out; not a check failure and not evidence of safety

    @property
    def answered(self) -> bool:
        return self in _ANSWERED

    @property
    def is_failure(self) -> bool:
        return not self.answered and self is not ProviderVerdict.DISABLED

    @property
    def is_negative(self) -> bool:
        return self in (ProviderVerdict.CLEAN, ProviderVerdict.NOT_LISTED)

    @property
    def is_positive(self) -> bool:
        return self in (ProviderVerdict.LISTED, ProviderVerdict.SUSPICIOUS)


_ANSWERED = frozenset(
    {ProviderVerdict.LISTED, ProviderVerdict.SUSPICIOUS, ProviderVerdict.CLEAN, ProviderVerdict.NOT_LISTED}
)


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Signal(_Frozen):
    """One piece of risk evidence from one source. Signals only ever *add* risk."""

    source: SignalSource
    category: RiskCategory
    code: str = Field(description="Stable reason code, e.g. WEB_RISK_LISTED")
    strength: float = Field(ge=0.0, le=1.0, description="How strong this evidence is, 0..1")
    note: str = Field(default="", max_length=200, description="Short non-sensitive technical note")

    @field_validator("code")
    @classmethod
    def _code_shape(cls, v: str) -> str:
        if not _CODE_RE.match(v):
            raise ValueError("reason code must be UPPER_SNAKE_CASE, 3-64 chars")
        return v

    @property
    def group(self) -> SourceGroup:
        return SOURCE_GROUP[self.source]


class ProviderStatus(_Frozen):
    """Outcome of asking one source. Failure statuses are *missing information*, never 'clean'."""

    provider: SignalSource
    verdict: ProviderVerdict
    latency_ms: Optional[int] = Field(default=None, ge=0, le=3_600_000)
    detail: str = Field(default="", max_length=120, description="Non-sensitive status note, e.g. http_503")

    @property
    def answered(self) -> bool:
        return self.verdict.answered


class AnalysisRequestContext(_Frozen):
    """What the engine needs to know about the item being scored (no content, only facts)."""

    has_url: bool = False


class Severity(str, Enum):
    INFO = "info"
    WARNING = "warning"
    RISK = "risk"


class Reason(_Frozen):
    code: str
    severity: Severity
    title: str
    message: str
    source: Optional[SignalSource] = None
    category: Optional[RiskCategory] = None


class CoverageReport(_Frozen):
    value: float = Field(ge=0.0, le=1.0, description="Weighted share of applicable checks that answered")
    answered: List[SignalSource] = Field(default_factory=list)
    failed: Dict[str, str] = Field(default_factory=dict, description="source -> failure verdict")
    missing: List[SignalSource] = Field(default_factory=list, description="expected but no status supplied")
    not_applicable: List[SignalSource] = Field(default_factory=list)
    by_group: Dict[str, float] = Field(default_factory=dict)


class AnalysisResult(_Frozen):
    """The single object every later layer (API, Android) will consume."""

    contract_version: str = CONTRACT_VERSION
    risk_score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    confidence: float = Field(ge=0.0, le=1.0)
    confidence_level: ConfidenceLevel
    coverage: CoverageReport
    primary_category: Optional[RiskCategory] = None
    category_scores: Dict[RiskCategory, int] = Field(default_factory=dict)
    reasons: List[Reason] = Field(default_factory=list)
    summary: str
    recommended_actions: List[str] = Field(default_factory=list)
    provider_statuses: List[ProviderStatus] = Field(default_factory=list)
    floors_applied: List[str] = Field(default_factory=list)
    caps_applied: List[str] = Field(default_factory=list)
    low_risk_assurance: Optional[str] = Field(
        default=None, description="Only for LOW results: none | limited | reasonable. Never 'safe'."
    )

    @model_validator(mode="after")
    def _level_matches_assurance(self) -> "AnalysisResult":
        if self.risk_level != RiskLevel.LOW and self.low_risk_assurance is not None:
            raise ValueError("low_risk_assurance is only valid for LOW results")
        return self
