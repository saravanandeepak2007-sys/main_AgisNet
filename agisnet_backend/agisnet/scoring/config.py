"""Configurable scoring parameters. Pure data + validation; no I/O except an optional JSON loader."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..contracts import SOURCE_GROUP, SignalSource, SourceGroup


class SourceConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    weight_points: float = Field(ge=0, le=100, description="Points a strength-1.0 signal from this source is worth")
    coverage_weight: float = Field(ge=0, le=10, description="Share of the coverage score this source represents")
    needs_url: bool = Field(default=False, description="Only applicable when the item contains a URL")
    expected: bool = Field(default=True, description="False = source not built yet; excluded from coverage")


def _default_sources() -> Dict[SignalSource, SourceConfig]:
    return {
        SignalSource.WEB_RISK: SourceConfig(weight_points=90, coverage_weight=1.0, needs_url=True),
        SignalSource.SAFE_BROWSING: SourceConfig(weight_points=90, coverage_weight=0.8, needs_url=True, expected=False),
        SignalSource.URLHAUS: SourceConfig(weight_points=90, coverage_weight=0.8, needs_url=True),
        SignalSource.VIRUSTOTAL: SourceConfig(weight_points=80, coverage_weight=1.0, needs_url=True),
        SignalSource.URLSCAN: SourceConfig(weight_points=60, coverage_weight=0.6, needs_url=True),
        SignalSource.URL_ML: SourceConfig(weight_points=40, coverage_weight=0.3, needs_url=True),
        SignalSource.MESSAGE_RULES: SourceConfig(weight_points=70, coverage_weight=1.0),
        SignalSource.TEXT_ML: SourceConfig(weight_points=40, coverage_weight=0.5, expected=False),
        SignalSource.GEMINI: SourceConfig(weight_points=40, coverage_weight=0.5, expected=False),
    }


class ScoringConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    version: str = "2.0-default"

    # --- levels (inclusive lower bounds) ---
    medium_min: int = Field(default=30, ge=1, le=99)
    high_min: int = Field(default=65, ge=2, le=100)

    sources: Dict[SignalSource, SourceConfig] = Field(default_factory=_default_sources)
    code_weight_multipliers: Dict[str, float] = Field(
        default_factory=dict, description="Optional per-reason-code multiplier on a signal's points (0..2)"
    )

    # --- combining evidence ---
    ti_correlation_discount: float = Field(
        default=0.3, ge=0, le=1,
        description="2nd provider counts this fraction, 3rd counts fraction^2, ... (providers share data, so they are correlated)",
    )
    rules_correlation_discount: float = Field(default=0.6, ge=0, le=1)
    multi_category_bonus: int = Field(default=5, ge=0, le=20, description="Extra points per additional category >= medium_min")
    multi_category_bonus_max: int = Field(default=10, ge=0, le=30)

    # --- URL-ML containment ---
    ml_group_cap_points: float = Field(default=25, ge=0, le=100, description="Hard ceiling on total ML points")
    high_requires_non_ml_points: float = Field(
        default=40, ge=0, le=100,
        description="ML may only help reach High if non-ML evidence alone already scores at least this",
    )

    # --- minimum-risk (floor) rules ---
    min_risk_floors: Dict[str, int] = Field(
        default_factory=lambda: {
            "WEB_RISK_LISTED": 65,
            "URLHAUS_LISTED": 65,
            "OTP_SHARING_REQUEST": 40,
            "KYC_ACCOUNT_THREAT": 40,
            "UPI_COLLECT_REQUEST": 40,
        }
    )
    floor_min_strength: float = Field(default=0.5, ge=0, le=1)
    url_unverified_floor: int = Field(
        default=30, ge=0, le=100,
        description="If the item has a URL and NO threat-intel provider answered, score is at least this (fail closed)",
    )

    # --- confidence ---
    confidence_coverage_weight: float = Field(default=0.6, ge=0, le=1)
    decisive_evidence_min: float = Field(default=0.8, ge=0, le=1)
    decisive_confidence_floor: float = Field(default=0.75, ge=0, le=1)
    conflict_min_strength: float = Field(default=0.4, ge=0, le=1)
    conflict_penalty: float = Field(default=0.2, ge=0, le=1)
    not_listed_negative_weight: float = Field(default=0.5, ge=0, le=1)
    ml_only_confidence_cap: float = Field(default=0.35, ge=0, le=1)
    rules_only_confidence_cap: float = Field(default=0.6, ge=0, le=1)
    confidence_high_min: float = Field(default=0.7, ge=0, le=1)
    confidence_medium_min: float = Field(default=0.4, ge=0, le=1)
    low_coverage_below: float = Field(default=0.5, ge=0, le=1, description="Adds a LOW_COVERAGE reason below this")

    # --- low-risk assurance ---
    assurance_reasonable_coverage: float = Field(default=0.75, ge=0, le=1)
    assurance_reasonable_confidence: float = Field(default=0.6, ge=0, le=1)
    assurance_reasonable_min_ti_negative: int = Field(default=2, ge=1, le=4)
    assurance_reasonable_max_score: int = Field(default=14, ge=0, le=29, description="Any residual warning above this caps assurance at limited")

    @model_validator(mode="after")
    def _validate(self) -> "ScoringConfig":
        if not (self.medium_min < self.high_min):
            raise ValueError("medium_min must be below high_min")
        if self.ml_group_cap_points >= self.high_min:
            raise ValueError("ml_group_cap_points must be below high_min (ML alone must never reach High)")
        if self.confidence_medium_min > self.confidence_high_min:
            raise ValueError("confidence_medium_min must not exceed confidence_high_min")
        for code, floor in self.min_risk_floors.items():
            if not 0 <= floor <= 100:
                raise ValueError(f"floor for {code} out of range")
            if code.startswith(("URL_ML", "TEXT_ML")):
                raise ValueError("ML reason codes may not have minimum-risk floors")
        for code, mult in self.code_weight_multipliers.items():
            if not 0 <= mult <= 2:
                raise ValueError(f"multiplier for {code} must be within 0..2")
        for src in SignalSource:
            if src not in self.sources:
                raise ValueError(f"missing source config for {src.value}")
        return self

    # ---- helpers ----
    def level_for(self, score: int):
        from ..contracts import RiskLevel

        if score >= self.high_min:
            return RiskLevel.HIGH
        if score >= self.medium_min:
            return RiskLevel.MEDIUM
        return RiskLevel.LOW

    def group_of(self, source: SignalSource) -> SourceGroup:
        return SOURCE_GROUP[source]

    @classmethod
    def default(cls) -> "ScoringConfig":
        return cls()

    @classmethod
    def from_json_file(cls, path: Path) -> "ScoringConfig":
        """Load overrides from JSON. Unknown keys are rejected (extra='forbid') so typos fail loudly."""
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        base = cls.default().model_dump()
        for k, v in data.items():
            if k == "sources":
                merged = dict(base["sources"])
                for name, cfg in v.items():
                    merged[SignalSource(name)] = {**merged[SignalSource(name)], **cfg}
                base["sources"] = merged
            else:
                base[k] = v
        return cls.model_validate(base)
