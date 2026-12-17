"""Tunable URL-handling policy. Defaults are conservative, not calibrated."""
from __future__ import annotations

from typing import FrozenSet

from pydantic import BaseModel, ConfigDict, Field


class UrlConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    max_text_chars: int = Field(default=50_000, ge=100, le=1_000_000)
    max_urls: int = Field(default=25, ge=1, le=200)
    max_url_length: int = Field(default=2048, ge=64, le=65_536)
    max_nested_depth: int = Field(default=2, ge=0, le=4)
    assume_scheme: str = Field(default="http", pattern="^(http|https)$")
    detect_bare_domains: bool = True
    extra_shortener_domains: FrozenSet[str] = frozenset()
    skip_if_redacted: bool = Field(
        default=False, description="True = any URL that needed masking is SKIPPED instead of REDACTED_ONLY"
    )
    share_shorteners_for_submit: bool = Field(
        default=False, description="Short codes are capability links; by default they are lookup-only"
    )
