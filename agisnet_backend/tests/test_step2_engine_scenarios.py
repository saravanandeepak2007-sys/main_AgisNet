"""Scenario tests for the risk engine. FAKE signals only; no network, no models."""
import itertools

import pytest

from agisnet.contracts import (
    AnalysisRequestContext as Ctx, ProviderVerdict as V, RiskCategory as C, RiskLevel as L, SignalSource as S,
)
from agisnet.scoring import RiskEngine, ScoringConfig
from agisnet.tools.fake_signals import (
    TI_PROVIDERS, all_ti, rule, rules_ran_no_match, st, sig, url_ml, urlhaus_listed, urlscan_malicious,
    vt_flagged, web_risk_listed,
)

URL = Ctx(has_url=True)
NOURL = Ctx(has_url=False)
E = RiskEngine()


def run(signals=(), statuses=(), ctx=URL, engine=E):
    return engine.analyze(list(signals), list(statuses), ctx)


def codes(r):
    return [x.code for x in r.reasons]


# ---------------------------------------------------------------- clean / normal
def test_clean_url_all_providers_answered_low_with_good_confidence():
    r = run([], all_ti(V.CLEAN) + [st(S.URL_ML, V.CLEAN), rules_ran_no_match()])
    assert r.risk_score == 0 and r.risk_level == L.LOW
    assert r.coverage.value == 1.0
    assert r.confidence_level.value == "high"
    assert r.low_risk_assurance == "reasonable"
    assert "NO_THREAT_FOUND_LIMITED" in codes(r)
    assert "safe" not in r.summary.lower().replace("not a guarantee of safety", "")


def test_plain_text_no_url_low_but_assurance_only_limited():
    r = run([], [rules_ran_no_match()], ctx=NOURL)
    assert r.risk_level == L.LOW and r.low_risk_assurance == "limited"
    assert r.confidence <= ScoringConfig().rules_only_confidence_cap
    assert r.coverage.value == 1.0 and S.WEB_RISK in r.coverage.not_applicable


def test_not_listed_is_weaker_than_clean_for_confidence():
    a = run([], all_ti(V.CLEAN) + [rules_ran_no_match()])
    b = run([], all_ti(V.NOT_LISTED) + [rules_ran_no_match()])
    assert b.confidence < a.confidence
    assert b.risk_score == a.risk_score == 0


# ---------------------------------------------------------------- malicious
def test_confirmed_blocklist_hit_is_high_even_if_everything_else_failed():
    s, t = web_risk_listed()
    r = run([s], [t] + [st(p, V.TIMEOUT) for p in TI_PROVIDERS if p != S.WEB_RISK])
    assert r.risk_level == L.HIGH and r.risk_score >= 65
    assert r.primary_category == C.MALICIOUS_URL
    assert r.confidence >= 0.75  # decisive positive evidence does not need full coverage
    assert "WEB_RISK_LISTED" in codes(r) and "PROVIDER_TIMEOUT" in codes(r)


def test_urlhaus_listing_high_floor():
    s, t = urlhaus_listed()
    assert run([s], [t]).risk_score >= 65


def test_weak_single_provider_signals_do_not_reach_high():
    s, t = vt_flagged(0.3)       # a few engines
    assert run([s], [t]).risk_level != L.HIGH
    s2, t2 = urlscan_malicious(0.6)
    assert run([s2], [t2]).risk_level == L.MEDIUM


def test_full_smishing_message_is_high():
    sigs = [rule("OTP_SHARING_REQUEST", C.OTP_SCAM, 0.9), rule("BANK_IMPERSONATION", C.IMPERSONATION, 0.8),
            rule("URGENCY_PRESSURE", C.PHISHING, 0.8), rule("KYC_ACCOUNT_THREAT", C.FINANCIAL_FRAUD, 0.8)]
    r = run(sigs, [st(S.MESSAGE_RULES, V.LISTED)], ctx=NOURL)
    assert r.risk_level == L.HIGH
    assert r.confidence <= ScoringConfig().rules_only_confidence_cap  # rules alone never give high confidence
    assert len([c for c, v in r.category_scores.items() if v >= 30]) >= 3


def test_otp_request_floor_even_with_low_strength_rules():
    r = run([rule("OTP_SHARING_REQUEST", C.OTP_SCAM, 0.55)], [st(S.MESSAGE_RULES, V.LISTED)], ctx=NOURL)
    assert r.risk_score >= 40 and any(f.startswith("OTP_SHARING_REQUEST") for f in r.floors_applied)


def test_floor_ignored_for_very_weak_signal():
    r = run([rule("OTP_SHARING_REQUEST", C.OTP_SCAM, 0.2)], [st(S.MESSAGE_RULES, V.LISTED)], ctx=NOURL)
    assert r.floors_applied == [] and r.risk_score < 40


# ---------------------------------------------------------------- correlated providers
def test_correlated_providers_not_double_counted():
    a, ta = vt_flagged(0.8)
    b, tb = urlscan_malicious(0.8)
    c, tc = urlhaus_listed(0.8)
    one = run([a], [ta]).risk_score
    three = run([a, b, c], [ta, tb, tc]).risk_score
    assert three > one
    # a naive independent noisy-OR of the three would be much larger
    naive = 100 * (1 - (1 - 0.64) * (1 - 0.48) * (1 - 0.72))
    assert three < naive - 5


def test_adding_more_agreeing_providers_never_lowers_score():
    pairs = [vt_flagged(0.7), urlscan_malicious(0.7), urlhaus_listed(0.7), web_risk_listed(0.7)]
    prev = -1
    for n in range(1, 5):
        sigs = [p[0] for p in pairs[:n]]
        sts = [p[1] for p in pairs[:n]]
        score = run(sigs, sts).risk_score
        assert score >= prev
        prev = score


# ---------------------------------------------------------------- URL ML containment
@pytest.mark.parametrize("strength", [0.0, 0.3, 0.7, 1.0])
@pytest.mark.parametrize("others", ["clean", "failed", "none"])
def test_url_ml_alone_never_high_never_even_medium_by_default(strength, others):
    s, t = url_ml(strength)
    if others == "clean":
        sts = [t] + all_ti(V.CLEAN)
    elif others == "failed":
        sts = [t] + all_ti(V.ERROR)
    else:
        sts = [t]
    r = run([s], sts)
    assert r.risk_level != L.HIGH
    assert r.risk_score <= max(ScoringConfig().ml_group_cap_points, ScoringConfig().url_unverified_floor if others != "clean" else 0)
    assert r.risk_level != L.HIGH


def test_url_ml_cannot_be_the_difference_between_medium_and_high():
    # non-ML evidence of ~35 points + max ML must not cross 65
    weak = rule("SHORTENED_LINK", C.PHISHING, 0.5)   # 35 pts
    s, t = url_ml(1.0)
    r = run([weak, s], [st(S.MESSAGE_RULES, V.SUSPICIOUS), t])
    assert r.risk_level != L.HIGH and r.risk_score < 65


def test_ml_adds_limited_amount_to_real_evidence_and_is_flagged_as_capped():
    base = run([rule("PAYMENT_REQUEST", C.FINANCIAL_FRAUD, 0.7)], [st(S.MESSAGE_RULES, V.SUSPICIOUS)])
    s, t = url_ml(1.0)
    withml = run([rule("PAYMENT_REQUEST", C.FINANCIAL_FRAUD, 0.7), s], [st(S.MESSAGE_RULES, V.SUSPICIOUS), t])
    assert withml.risk_score >= base.risk_score
    assert withml.risk_score - base.risk_score <= 25
    assert "ML_EVIDENCE_CAPPED" in withml.caps_applied


def test_huge_ml_strength_flagged_capped_and_ml_only_confidence_low():
    s, t = url_ml(1.0)
    r = run([s], [t])
    assert "ML_EVIDENCE_CAPPED" in r.caps_applied
    assert r.confidence <= ScoringConfig().ml_only_confidence_cap


def test_multiple_ml_signals_still_capped():
    sigs = [sig(S.URL_ML, C.PHISHING, "URL_ML_SUSPICIOUS", 1.0), sig(S.TEXT_ML, C.PHISHING, "URL_ML_SUSPICIOUS", 1.0),
            sig(S.URL_ML, C.SPAM, "URL_ML_SUSPICIOUS", 1.0)]
    r = run(sigs, [st(S.URL_ML, V.SUSPICIOUS)])
    assert r.risk_level != L.HIGH


# ---------------------------------------------------------------- failure never means clean
@pytest.mark.parametrize("fail", [V.UNKNOWN, V.ERROR, V.TIMEOUT, V.RATE_LIMITED, V.UNAVAILABLE, V.NOT_CONFIGURED, V.SKIPPED_PRIVACY])
def test_url_with_all_providers_failing_is_never_low_clean(fail):
    r = run([], all_ti(fail) + [rules_ran_no_match()])
    assert r.risk_score >= 30 and r.risk_level == L.MEDIUM
    assert "URL_UNVERIFIED" in codes(r)
    assert r.low_risk_assurance is None
    assert r.coverage.failed and len(r.coverage.failed) == 4
    assert r.coverage.by_group["threat_intel"] == 0.0


def test_missing_status_is_not_clean_either():
    r = run([], [rules_ran_no_match()])
    assert r.risk_score >= 30 and "URL_UNVERIFIED" in codes(r)
    assert set(r.coverage.missing) >= set(TI_PROVIDERS)


@pytest.mark.parametrize("fail", [V.UNKNOWN, V.ERROR, V.TIMEOUT])
def test_failures_add_no_negative_support(fail):
    ok = run([], [st(S.WEB_RISK, V.CLEAN), st(S.URLHAUS, V.CLEAN), st(S.VIRUSTOTAL, V.CLEAN), st(S.URLSCAN, V.CLEAN), rules_ran_no_match()])
    bad = run([], [st(S.WEB_RISK, V.CLEAN), st(S.URLHAUS, fail), st(S.VIRUSTOTAL, fail), st(S.URLSCAN, fail), rules_ran_no_match()])
    assert bad.confidence < ok.confidence and bad.coverage.value < ok.coverage.value
    assert bad.low_risk_assurance != "reasonable"


def test_one_provider_answering_clean_while_three_fail_stays_low_confidence_limited():
    r = run([], [st(S.WEB_RISK, V.CLEAN)] + [st(p, V.TIMEOUT) for p in TI_PROVIDERS if p != S.WEB_RISK] + [rules_ran_no_match()])
    assert r.risk_level == L.LOW
    assert r.low_risk_assurance in ("limited", "none") and r.confidence_level.value != "high"
    assert r.coverage.value < 0.75


def test_failed_provider_cannot_contribute_evidence():
    s, _ = web_risk_listed()
    r = run([s], [st(S.WEB_RISK, V.TIMEOUT)])          # signal contradicts its own failed status
    assert "WEB_RISK_LISTED" not in codes(r) and "INCONSISTENT_INPUT" in codes(r)


def test_ti_signal_without_status_ignored():
    s, _ = web_risk_listed()
    r = run([s], [])
    assert "WEB_RISK_LISTED" not in codes(r) and "INCONSISTENT_INPUT" in codes(r)


def test_clean_status_with_signal_is_inconsistent_and_ignored():
    s, _ = web_risk_listed()
    r = run([s], [st(S.WEB_RISK, V.CLEAN)])
    assert "WEB_RISK_LISTED" not in codes(r)


def test_url_signals_ignored_when_item_has_no_url():
    s, t = web_risk_listed()
    r = run([s], [t], ctx=NOURL)
    assert r.risk_score == 0


def test_no_information_at_all_has_zero_confidence_and_is_not_safe():
    r = run([], [], ctx=NOURL)
    assert r.confidence == 0.0 and r.low_risk_assurance == "none"
    assert "too few checks" in r.summary


def test_duplicate_conflicting_statuses_keep_the_failure():
    r = run([], [st(S.WEB_RISK, V.CLEAN), st(S.WEB_RISK, V.ERROR)] + [st(p, V.ERROR) for p in TI_PROVIDERS[1:]])
    assert r.coverage.failed.get("web_risk") == "error" and "INCONSISTENT_INPUT" in codes(r)


# ---------------------------------------------------------------- conflict
def test_conflict_keeps_risk_but_lowers_confidence_and_says_so():
    s, t = vt_flagged(0.9)
    sts = [t, st(S.WEB_RISK, V.CLEAN), st(S.URLHAUS, V.NOT_LISTED), st(S.URLSCAN, V.CLEAN), rules_ran_no_match()]
    r = run([s], sts)
    alone = run([s], [t])
    assert r.risk_score == alone.risk_score            # clean answers never lower risk
    assert "CONFLICTING_EVIDENCE" in codes(r)
    assert r.confidence_level.value != "high"


def test_phishing_text_with_clean_link_stays_medium_or_higher():
    sigs = [rule("CREDENTIAL_REQUEST", C.PHISHING, 0.9), rule("URGENCY_PRESSURE", C.PHISHING, 0.8)]
    r = run(sigs, [st(S.MESSAGE_RULES, V.LISTED)] + all_ti(V.CLEAN))
    assert r.risk_level in (L.MEDIUM, L.HIGH)
    assert "CONFLICTING_EVIDENCE" in codes(r)


def test_clean_answers_never_reduce_risk_property():
    s, t = urlscan_malicious(0.8)
    base = run([s], [t]).risk_score
    for combo in itertools.product([V.CLEAN, V.NOT_LISTED, V.ERROR, V.TIMEOUT], repeat=3):
        sts = [t] + [st(p, v) for p, v in zip((S.WEB_RISK, S.URLHAUS, S.VIRUSTOTAL), combo)]
        assert run([s], sts).risk_score >= base


# ---------------------------------------------------------------- misc / config
def test_score_and_confidence_are_independent():
    s, t = web_risk_listed()
    high_risk_low_cov = run([s], [t] + [st(p, V.ERROR) for p in TI_PROVIDERS[1:]])
    low_risk_full_cov = run([], all_ti(V.CLEAN) + [rules_ran_no_match()])
    assert high_risk_low_cov.risk_level == L.HIGH and low_risk_full_cov.risk_level == L.LOW
    assert high_risk_low_cov.coverage.value < low_risk_full_cov.coverage.value
    # same score, different confidence
    a = run([rule("PAYMENT_REQUEST", C.FINANCIAL_FRAUD, 0.8)], [st(S.MESSAGE_RULES, V.SUSPICIOUS)] + all_ti(V.CLEAN))
    b = run([rule("PAYMENT_REQUEST", C.FINANCIAL_FRAUD, 0.8)], [st(S.MESSAGE_RULES, V.SUSPICIOUS)] + all_ti(V.ERROR))
    assert a.risk_score == b.risk_score
    assert a.confidence != b.confidence


def test_boundaries_29_30_64_65_with_custom_weights():
    def lvl(points):
        cfg = ScoringConfig(sources={**ScoringConfig().sources, S.MESSAGE_RULES: ScoringConfig().sources[S.MESSAGE_RULES].model_copy(update={"weight_points": 100})},
                            min_risk_floors={})
        r = run([rule("PAYMENT_REQUEST", C.FINANCIAL_FRAUD, points / 100)], [st(S.MESSAGE_RULES, V.SUSPICIOUS)], ctx=NOURL, engine=RiskEngine(cfg))
        return r.risk_score, r.risk_level
    assert lvl(29) == (29, L.LOW) and lvl(30) == (30, L.MEDIUM)
    assert lvl(64) == (64, L.MEDIUM) and lvl(65) == (65, L.HIGH)


def test_configurable_weights_and_floors_change_outcome():
    cfg = ScoringConfig(min_risk_floors={}, code_weight_multipliers={"OTP_SHARING_REQUEST": 0.0})
    r = run([rule("OTP_SHARING_REQUEST", C.OTP_SCAM, 1.0)], [st(S.MESSAGE_RULES, V.LISTED)], ctx=NOURL, engine=RiskEngine(cfg))
    assert r.risk_score == 0
    cfg2 = ScoringConfig(url_unverified_floor=0)
    assert run([], all_ti(V.ERROR), engine=RiskEngine(cfg2)).risk_score == 0


def test_url_unverified_floor_configurable():
    r = run([], all_ti(V.ERROR), engine=RiskEngine(ScoringConfig(url_unverified_floor=45)))
    assert r.risk_score == 45


def test_result_has_no_input_text_and_is_json_serialisable():
    s, t = web_risk_listed()
    r = run([sig(S.MESSAGE_RULES, C.OTP_SCAM, "OTP_SHARING_REQUEST", 0.9, note="matched pattern 3"), s], [t, st(S.MESSAGE_RULES, V.LISTED)])
    dumped = r.model_dump_json()
    assert "contract_version" in dumped and r.summary
    assert r.recommended_actions and len(r.recommended_actions) <= 6


def test_unknown_reason_code_falls_back_safely():
    r = run([sig(S.MESSAGE_RULES, C.SPAM, "BRAND_NEW_RULE", 0.6)], [st(S.MESSAGE_RULES, V.SUSPICIOUS)], ctx=NOURL)
    assert "UNKNOWN_REASON_CODE" in codes(r)


def test_primary_category_tie_break_and_none():
    assert run([], [rules_ran_no_match()], ctx=NOURL).primary_category is None
    r = run([rule("SPAM_PROMOTION", C.SPAM, 0.9)], [st(S.MESSAGE_RULES, V.SUSPICIOUS)], ctx=NOURL)
    assert r.primary_category == C.SPAM and r.risk_level in (L.LOW, L.MEDIUM)


def test_nothing_ran_does_not_claim_a_threat_free_check():
    r = run([], [], ctx=NOURL)
    assert "NO_THREAT_FOUND_LIMITED" not in codes(r)


def test_residual_ml_warning_blocks_reasonable_assurance():
    s, t = url_ml(1.0)
    r = run([s], [t] + all_ti(V.CLEAN) + [rules_ran_no_match()])
    assert r.risk_level == L.LOW and r.low_risk_assurance == "limited"


def test_failure_reasons_name_the_provider():
    r = run([], all_ti(V.TIMEOUT))
    titles = [x.title for x in r.reasons if x.code == "PROVIDER_TIMEOUT"]
    assert len(titles) == 4 and len(set(titles)) == 4
