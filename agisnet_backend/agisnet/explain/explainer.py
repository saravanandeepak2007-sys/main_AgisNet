"""Turns engine outputs into reasons, a summary line and recommended actions (static text only)."""
from __future__ import annotations

from typing import Dict, List, Optional, Sequence

from ..contracts import (
    ConfidenceLevel,
    CoverageReport,
    ProviderStatus,
    Reason,
    RiskCategory,
    RiskLevel,
    Severity,
    Signal,
    SignalSource,
)
from .reasons import CATALOG, FAILURE_CODES, GENERAL_ACTIONS, lookup

CATEGORY_LABEL = {
    RiskCategory.PHISHING: "phishing",
    RiskCategory.MALICIOUS_URL: "a malicious link",
    RiskCategory.OTP_SCAM: "an OTP scam",
    RiskCategory.FINANCIAL_FRAUD: "financial fraud",
    RiskCategory.IMPERSONATION: "impersonation",
    RiskCategory.SPAM: "spam",
}


def _note(code: str, severity: Optional[Severity] = None, source: Optional[SignalSource] = None, category=None) -> Reason:
    info = lookup(code)
    return Reason(
        code=code if code in CATALOG else "UNKNOWN_REASON_CODE",
        severity=severity or info.severity,
        title=info.title,
        message=info.message,
        source=source,
        category=category or info.category,
    )


def build_reasons(
    signals: Sequence[Signal],
    status_map: Dict[SignalSource, ProviderStatus],
    url_unverified: bool,
    low_coverage: bool,
    conflict: bool,
    ml_capped: bool,
    inconsistent: bool,
    no_threat: bool,
) -> List[Reason]:
    out: List[Reason] = []
    seen = set()

    def add(r: Reason) -> None:
        key = (r.code, r.source)
        if key not in seen:
            seen.add(key)
            out.append(r)

    for s in signals:  # already sorted strongest first
        info = lookup(s.code)
        add(Reason(
            code=s.code if s.code in CATALOG else "UNKNOWN_REASON_CODE",
            severity=info.severity,
            title=info.title,
            message=info.message,
            source=s.source,
            category=s.category,
        ))
    if url_unverified:
        add(_note("URL_UNVERIFIED"))
    for src, st in status_map.items():
        if st.verdict.is_failure:
            r = _note(FAILURE_CODES.get(st.verdict.value, "PROVIDER_UNKNOWN"), source=src)
            add(r.model_copy(update={"title": f"{r.title} ({src.value})"}))
    if conflict:
        add(_note("CONFLICTING_EVIDENCE"))
    if ml_capped:
        add(_note("ML_EVIDENCE_CAPPED"))
    if low_coverage:
        add(_note("LOW_COVERAGE"))
    if inconsistent:
        add(_note("INCONSISTENT_INPUT"))
    if no_threat:
        add(_note("NO_THREAT_FOUND_LIMITED"))
    return out


def build_summary(
    level: RiskLevel,
    primary: Optional[RiskCategory],
    conf: ConfidenceLevel,
    coverage: CoverageReport,
    assurance: Optional[str],
) -> str:
    what = CATEGORY_LABEL.get(primary, "suspicious activity") if primary else "suspicious activity"
    if level == RiskLevel.HIGH:
        head = f"High risk: this shows strong signs of {what}."
    elif level == RiskLevel.MEDIUM:
        head = f"Medium risk: this shows warning signs of {what}. Be careful."
    else:
        head = "Low risk: no threat was found by the checks that ran. This is not a guarantee of safety."
        if assurance == "none":
            head = "Low risk score, but too few checks completed to rely on it. This is not a guarantee of safety."
    done = len(coverage.answered)
    total = done + len(coverage.failed) + len(coverage.missing)
    return f"{head} Confidence is {conf.value} ({done} of {total} checks completed)."


def build_recommendations(level: RiskLevel, reasons: Sequence[Reason]) -> List[str]:
    actions: List[str] = []
    for r in reasons:
        if r.severity in (Severity.RISK, Severity.WARNING):
            act = lookup(r.code).action
            if act and act not in actions:
                actions.append(act)
        if len(actions) >= 4:
            break
    for g in GENERAL_ACTIONS[level.value]:
        if g not in actions:
            actions.append(g)
    return actions
