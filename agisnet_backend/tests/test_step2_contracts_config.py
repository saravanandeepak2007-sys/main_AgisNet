import json

import pytest
from pydantic import ValidationError

from agisnet.contracts import (
    AnalysisResult, ProviderStatus, ProviderVerdict as V, RiskCategory, RiskLevel, Signal, SignalSource as S,
)
from agisnet.explain.reasons import CATALOG, FAILURE_CODES
from agisnet.scoring.combine import diminishing_sum, noisy_or
from agisnet.scoring.config import ScoringConfig


def test_six_required_categories_exist():
    assert {c.value for c in RiskCategory} == {
        "phishing", "malicious_url", "otp_scam", "financial_fraud", "impersonation", "spam"}


@pytest.mark.parametrize("v", [V.UNKNOWN, V.ERROR, V.TIMEOUT, V.RATE_LIMITED, V.UNAVAILABLE, V.NOT_CONFIGURED, V.SKIPPED_PRIVACY])
def test_failures_are_never_answers_or_negative(v):
    assert v.is_failure and not v.answered and not v.is_negative and not v.is_positive


def test_only_four_verdicts_are_answers():
    assert {v for v in V if v.answered} == {V.LISTED, V.SUSPICIOUS, V.CLEAN, V.NOT_LISTED}
    assert {v for v in V if v.is_negative} == {V.CLEAN, V.NOT_LISTED}


def test_signal_validation():
    with pytest.raises(ValidationError):
        Signal(source=S.URL_ML, category=RiskCategory.PHISHING, code="X", strength=0.5)  # bad code
    with pytest.raises(ValidationError):
        Signal(source=S.URL_ML, category=RiskCategory.PHISHING, code="GOOD_CODE", strength=1.5)
    with pytest.raises(ValidationError):
        Signal(source=S.URL_ML, category=RiskCategory.PHISHING, code="GOOD_CODE", strength=0.5, note="x" * 201)
    with pytest.raises(ValidationError):
        Signal(source=S.URL_ML, category=RiskCategory.PHISHING, code="GOOD_CODE", strength=0.5, extra_field=1)


def test_contracts_are_frozen():
    s = Signal(source=S.URL_ML, category=RiskCategory.PHISHING, code="URL_ML_SUSPICIOUS", strength=0.5)
    with pytest.raises(ValidationError):
        s.strength = 1.0


def test_low_assurance_only_on_low():
    from agisnet.contracts import ConfidenceLevel, CoverageReport
    with pytest.raises(ValidationError):
        AnalysisResult(risk_score=80, risk_level=RiskLevel.HIGH, confidence=0.5, confidence_level=ConfidenceLevel.MEDIUM,
                       coverage=CoverageReport(value=0.5), summary="x", low_risk_assurance="reasonable")


def test_no_safe_level_exists():
    assert not any("safe" in m.value for m in RiskLevel)


def test_default_config_valid_and_levels():
    c = ScoringConfig.default()
    assert (c.medium_min, c.high_min) == (30, 65)
    levels = {0: "low", 29: "low", 30: "medium", 64: "medium", 65: "high", 100: "high"}
    for score, lvl in levels.items():
        assert c.level_for(score).value == lvl


def test_config_rejects_ml_cap_that_allows_high():
    with pytest.raises(ValidationError):
        ScoringConfig(ml_group_cap_points=65)


def test_config_rejects_floor_on_ml_code_and_bad_thresholds_and_extra():
    with pytest.raises(ValidationError):
        ScoringConfig(min_risk_floors={"URL_ML_SUSPICIOUS": 70})
    with pytest.raises(ValidationError):
        ScoringConfig(medium_min=70, high_min=65)
    with pytest.raises(ValidationError):
        ScoringConfig(typo_field=1)


def test_config_json_override(tmp_path):
    p = tmp_path / "c.json"
    p.write_text(json.dumps({"medium_min": 35, "sources": {"urlscan": {"weight_points": 50}}}))
    c = ScoringConfig.from_json_file(p)
    assert c.medium_min == 35 and c.sources[S.URLSCAN].weight_points == 50
    assert c.sources[S.WEB_RISK].weight_points == 90  # untouched
    p.write_text(json.dumps({"mediun_min": 35}))
    with pytest.raises(ValidationError):
        ScoringConfig.from_json_file(p)


def test_diminishing_sum_properties():
    assert diminishing_sum([], 0.3) == 0
    assert diminishing_sum([0.6], 0.3) == pytest.approx(0.6)
    two = diminishing_sum([0.6, 0.6], 0.3)
    assert 0.6 < two < noisy_or([0.6, 0.6])  # less than independent combination = no double counting
    assert diminishing_sum([0.6, 0.6, 0.6, 0.6], 0.3) < 0.85
    assert diminishing_sum([0.5, 0.9], 0.3) == diminishing_sum([0.9, 0.5], 0.3)
    assert diminishing_sum([1.0, 1.0, 1.0], 0.3) == 1.0
    assert diminishing_sum([0.6, 0.5], 0.0) == pytest.approx(0.6)


def test_every_failure_code_and_every_source_code_in_catalog():
    for v in V:
        if v.is_failure:
            assert FAILURE_CODES[v.value] in CATALOG
    for c in ["WEB_RISK_LISTED", "URLHAUS_LISTED", "VT_MULTI_ENGINE_FLAGGED", "URLSCAN_MALICIOUS", "URL_ML_SUSPICIOUS",
              "OTP_SHARING_REQUEST", "URL_UNVERIFIED", "LOW_COVERAGE", "CONFLICTING_EVIDENCE", "NO_THREAT_FOUND_LIMITED"]:
        assert c in CATALOG


def test_catalog_texts_never_claim_safe_and_hold_no_secrets_or_templates():
    for code, info in CATALOG.items():
        text = (info.title + " " + info.message + " " + (info.action or "")).lower()
        assert "is safe" not in text and "100% safe" not in text and "{" not in text, code
        assert "this is not a clean result" in text or "clean" not in text, code
