"""FAKE signal builders for tests and demos. Nothing here touches the network or any model."""
from __future__ import annotations

from typing import List, Tuple

from ..contracts import (
    ProviderStatus,
    ProviderVerdict as V,
    RiskCategory as C,
    Signal,
    SignalSource as S,
)

TI_PROVIDERS = (S.WEB_RISK, S.URLHAUS, S.VIRUSTOTAL, S.URLSCAN)


def sig(source: S, category: C, code: str, strength: float, note: str = "") -> Signal:
    return Signal(source=source, category=category, code=code, strength=strength, note=note)


def st(provider: S, verdict: V, detail: str = "") -> ProviderStatus:
    return ProviderStatus(provider=provider, verdict=verdict, detail=detail)


def all_ti(verdict: V) -> List[ProviderStatus]:
    return [st(p, verdict) for p in TI_PROVIDERS]


def web_risk_listed(strength: float = 1.0) -> Tuple[Signal, ProviderStatus]:
    return sig(S.WEB_RISK, C.MALICIOUS_URL, "WEB_RISK_LISTED", strength), st(S.WEB_RISK, V.LISTED)


def urlhaus_listed(strength: float = 1.0) -> Tuple[Signal, ProviderStatus]:
    return sig(S.URLHAUS, C.MALICIOUS_URL, "URLHAUS_LISTED", strength), st(S.URLHAUS, V.LISTED)


def vt_flagged(strength: float) -> Tuple[Signal, ProviderStatus]:
    code = "VT_MULTI_ENGINE_FLAGGED" if strength >= 0.5 else "VT_FEW_ENGINES_FLAGGED"
    return sig(S.VIRUSTOTAL, C.MALICIOUS_URL, code, strength), st(S.VIRUSTOTAL, V.SUSPICIOUS if strength < 0.5 else V.LISTED)


def urlscan_malicious(strength: float = 1.0) -> Tuple[Signal, ProviderStatus]:
    return sig(S.URLSCAN, C.PHISHING, "URLSCAN_MALICIOUS", strength), st(S.URLSCAN, V.LISTED)


def url_ml(strength: float) -> Tuple[Signal, ProviderStatus]:
    return sig(S.URL_ML, C.PHISHING, "URL_ML_SUSPICIOUS", strength), st(S.URL_ML, V.SUSPICIOUS)


def rule(code: str, category: C, strength: float = 0.8) -> Signal:
    return sig(S.MESSAGE_RULES, category, code, strength)


def rules_ran_no_match() -> ProviderStatus:
    return st(S.MESSAGE_RULES, V.NOT_LISTED, "no_rule_matched")
