"""Safe result types for the message-rule analyzer. They hold reason codes and numbers only, never message text."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Mapping, Tuple

from ...contracts import ProviderStatus, Signal


@dataclass(frozen=True)
class RuleConfig:
    """All knobs for the analyzer. Defaults are reasoned, NOT calibrated on real data."""

    max_chars: int = 5000                      # longer input is truncated (bounded work, bounded memory)
    max_hits_per_concept: int = 40
    enabled_rules: Tuple[str, ...] = ("otp", "credential", "kyc", "upi", "payment", "prize", "delivery", "government",
                                      "bank_impersonation", "sender", "urgency", "spam", "links")
    strength_scale: Mapping[str, float] = field(default_factory=dict)   # reason code -> multiplier 0..1
    extra_official_domains: Mapping[str, Tuple[str, ...]] = field(default_factory=dict)  # brand key -> extra official domains
    # strengths (0..1)
    otp_request: float = 0.82
    otp_weak_request: float = 0.55
    credential_secret: float = 0.85
    credential_id_number: float = 0.55
    kyc_base: float = 0.3           # cap when the only link is on the claimed bank's own domain (real banks send KYC reminders)
    kyc_cta_only: float = 0.4       # threat + account + call-to-action but no link/phone: stays Low (28 points)
    kyc_with_channel: float = 0.75  # + call-to-action + link/phone: above the 0.5 floor
    upi_with_bait: float = 0.88
    upi_without_bait: float = 0.0   # 0 = not emitted
    payment_fee: float = 0.4
    prize_claim: float = 0.55
    prize_with_fee: float = 0.7
    delivery_link_only: float = 0.4
    delivery_fee: float = 0.65
    gov_threat: float = 0.7
    gov_with_bad_link: float = 0.85
    bank_imp_lookalike: float = 0.9
    bank_imp_mismatch: float = 0.75
    bank_imp_no_link: float = 0.4
    urgency_alone_cap: float = 0.3  # urgency by itself can never reach Medium

    def __post_init__(self) -> None:
        if not 100 <= self.max_chars <= 100_000:
            raise ValueError("max_chars must be within 100..100000")
        for k, v in self.__dict__.items():
            if isinstance(v, float) and not 0.0 <= v <= 1.0:
                raise ValueError(f"{k} must be within 0..1")
        for code, mult in self.strength_scale.items():
            if not 0.0 <= mult <= 1.0:
                raise ValueError(f"strength_scale for {code} must be within 0..1")


@dataclass(frozen=True)
class MessageAnalysis:
    """What the engine needs: signals + one ProviderStatus for MESSAGE_RULES. ``facets`` names the evidence found (no text)."""

    signals: Tuple[Signal, ...]
    status: ProviderStatus
    facets: Tuple[str, ...] = ()
    truncated: bool = False
    obfuscated: bool = False

    def engine_inputs(self) -> Tuple[List[Signal], List[ProviderStatus]]:
        return list(self.signals), [self.status]

    def __repr__(self) -> str:  # never anything but codes
        return f"MessageAnalysis(verdict={self.status.verdict.value}, codes={[s.code for s in self.signals]})"

    __str__ = __repr__
