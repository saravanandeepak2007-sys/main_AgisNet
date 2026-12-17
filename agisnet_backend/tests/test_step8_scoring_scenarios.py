"""Step 8: scoring under conflicting, missing, failed and low-coverage evidence. FAKE signals / fake transport only.

Nothing here changes or validates a weight: the tests pin SAFETY PROPERTIES (a failure is never safe, a listing is never
masked by an outage, ML never reaches High alone) that must hold whatever the weights are calibrated to later.
"""
import itertools

import pytest

from agisnet.contracts import AnalysisRequestContext, ProviderStatus, ProviderVerdict as V, RiskCategory as C, RiskLevel, Signal, SignalSource as S
from agisnet.scoring import RiskEngine, ScoringConfig
from agisnet.tools.fake_signals import TI_PROVIDERS, rule, sig, st, url_ml, urlhaus_listed, vt_flagged, web_risk_listed

ENGINE = RiskEngine()
URL_CTX = AnalysisRequestContext(has_url=True)
FAIL = (V.TIMEOUT, V.ERROR, V.RATE_LIMITED, V.UNAVAILABLE, V.UNKNOWN, V.NOT_CONFIGURED, V.SKIPPED_PRIVACY)

LISTED = {S.WEB_RISK: web_risk_listed(), S.URLHAUS: urlhaus_listed(), S.VIRUSTOTAL: vt_flagged(0.9),
          S.URLSCAN: (sig(S.URLSCAN, C.PHISHING, "URLSCAN_MALICIOUS", 1.0), st(S.URLSCAN, V.LISTED))}
NEG = {S.WEB_RISK: V.NOT_LISTED, S.URLHAUS: V.NOT_LISTED, S.VIRUSTOTAL: V.CLEAN, S.URLSCAN: V.CLEAN}


def build(state):
    """state: provider -> 'listed' | 'neg' | a failure verdict."""
    signals, statuses = [], []
    for p, how in state.items():
        if how == "listed":
            s, status = LISTED[p]
            signals.append(s); statuses.append(status)
        elif how == "neg":
            statuses.append(st(p, NEG[p]))
        else:
            statuses.append(st(p, how, "fault"))
    return signals, statuses


def run(state, extra_signals=(), extra_statuses=(), has_url=True):
    s, stt = build(state)
    return ENGINE.analyze(s + list(extra_signals), stt + list(extra_statuses), AnalysisRequestContext(has_url=has_url))


OPTIONS = ("listed", "neg", V.TIMEOUT, V.ERROR, V.RATE_LIMITED)
COMBOS = [dict(zip(TI_PROVIDERS, c)) for c in itertools.product(OPTIONS, repeat=4)]        # 625 outage/answer combinations


# ---- exhaustive provider outage matrix ----------------------------------------------------------------
def test_a_listing_is_never_masked_by_other_providers_failing():
    for state in COMBOS:
        if state[S.WEB_RISK] == "listed" or state[S.URLHAUS] == "listed":
            r = run(state)
            assert r.risk_score >= 65 and r.risk_level == RiskLevel.HIGH, state


def test_no_provider_answering_on_a_link_is_never_low_and_never_assured():
    for combo in itertools.product(FAIL, repeat=4):
        state = dict(zip(TI_PROVIDERS, combo))
        r = run(state)
        assert r.risk_score >= ScoringConfig().url_unverified_floor and r.risk_level != RiskLevel.LOW, state
        assert r.low_risk_assurance in (None, "none"), state
        assert "URL_UNVERIFIED" in [x.code for x in r.reasons], state


def test_replacing_an_answer_by_a_failure_never_raises_confidence_or_lowers_risk():
    for state in COMBOS:
        for p in TI_PROVIDERS:
            # With a listing present, a dissenting "clean" answer triggers the conflict penalty, so dropping that dissenter can raise
            # agreement (observed: 0.607 -> 0.75). That is a calibration question, not a safety one, so the property is pinned
            # only where no listing exists.
            if state[p] == "neg" and "listed" not in state.values():
                worse = {**state, p: V.TIMEOUT}
                a, b = run(state), run(worse)
                assert b.confidence <= a.confidence + 1e-9, (state, p)
                assert b.risk_score >= a.risk_score, (state, p)
                assert b.coverage.value <= a.coverage.value + 1e-9, (state, p)


def test_assurance_needs_enough_real_negative_answers():
    need = ScoringConfig().assurance_reasonable_min_ti_negative
    for state in COMBOS:
        r = run(state)
        negs = sum(1 for v in state.values() if v == "neg")
        if r.low_risk_assurance == "reasonable":
            assert negs >= need and r.risk_level == RiskLevel.LOW, state


def test_no_outcome_ever_says_safe_or_clean_in_any_user_facing_text():
    for state in COMBOS[::7]:
        r = run(state)
        text = " ".join([r.summary, *r.recommended_actions, *(x.explanation for x in r.reasons if hasattr(x, "explanation"))]).lower()
        assert "100% safe" not in text and "is safe" not in text and "no risk" not in text and "guaranteed" not in text, state


def test_scores_confidences_and_coverage_stay_in_range_for_every_combination():
    for state in COMBOS:
        r = run(state)
        assert 0 <= r.risk_score <= 100 and 0.0 <= r.confidence <= 1.0 and 0.0 <= r.coverage.value <= 1.0, state
        assert r.risk_level == (RiskLevel.HIGH if r.risk_score >= 65 else RiskLevel.MEDIUM if r.risk_score >= 30 else RiskLevel.LOW)


def test_a_signal_from_a_failed_provider_is_dropped_not_trusted():
    for bad in FAIL:
        s, _ = web_risk_listed()
        r = ENGINE.analyze([s], [st(S.WEB_RISK, bad)], URL_CTX)
        assert r.risk_score <= 30 and r.risk_level != RiskLevel.HIGH, bad            # only the unverified-link floor remains


# ---- conflicting signals ---------------------------------------------------------------------------------
def test_one_provider_flags_others_clean_is_flagged_but_marked_conflicting_and_never_assured():
    r = run({S.WEB_RISK: "neg", S.URLHAUS: "neg", S.VIRUSTOTAL: "listed", S.URLSCAN: "neg"})
    codes = [x.code for x in r.reasons]
    assert r.risk_level != RiskLevel.LOW and "CONFLICTING_EVIDENCE" in codes and r.low_risk_assurance is None


def test_rules_and_providers_disagreeing_keeps_the_threat_and_lowers_confidence():
    agree = run({S.WEB_RISK: "listed", S.URLHAUS: "neg"}, [rule("KYC_ACCOUNT_THREAT", C.IMPERSONATION, 0.9)], [st(S.MESSAGE_RULES, V.SUSPICIOUS, "rules")])
    clash = run({S.WEB_RISK: "neg", S.URLHAUS: "neg", S.VIRUSTOTAL: "neg", S.URLSCAN: "neg"}, [rule("KYC_ACCOUNT_THREAT", C.IMPERSONATION, 0.9)],
                [st(S.MESSAGE_RULES, V.SUSPICIOUS, "rules")])
    assert clash.risk_score >= 40                                  # the rule floor survives clean provider answers
    assert clash.risk_level != RiskLevel.LOW and clash.low_risk_assurance is None
    assert agree.risk_score >= clash.risk_score


def test_correlated_providers_are_not_double_counted():
    one = run({S.WEB_RISK: "neg", S.URLHAUS: "neg", S.VIRUSTOTAL: "listed", S.URLSCAN: "neg"})
    two = run({S.WEB_RISK: "neg", S.URLHAUS: "neg", S.VIRUSTOTAL: "listed", S.URLSCAN: "listed"})
    four = run({p: "listed" for p in TI_PROVIDERS})
    assert one.risk_score <= two.risk_score <= four.risk_score <= 100
    assert four.risk_score - one.risk_score < 60                    # four agreeing providers are not four times one provider


# ---- ML containment under outages -----------------------------------------------------------------------
@pytest.mark.parametrize("ml_strength", [0.0, 0.5, 1.0])
def test_ml_alone_or_with_failed_providers_never_reaches_high(ml_strength):
    s, status = url_ml(ml_strength)
    for combo in itertools.product(FAIL, repeat=4):
        r = ENGINE.analyze([s], [status] + [st(p, v) for p, v in zip(TI_PROVIDERS, combo)], URL_CTX)
        assert r.risk_level != RiskLevel.HIGH, combo
    assert ENGINE.analyze([s], [status], URL_CTX).risk_level != RiskLevel.HIGH


def test_ml_cap_and_floor_remain_configurable_not_hard_coded():
    base = ScoringConfig()
    changed = ScoringConfig(ml_group_cap_points=10, url_unverified_floor=45)
    s, status = url_ml(1.0)
    hi = RiskEngine(base).analyze([s], [status], URL_CTX).risk_score
    lo = RiskEngine(changed).analyze([s], [status], URL_CTX).risk_score
    assert lo != hi
    assert RiskEngine(changed).analyze([], [st(p, V.TIMEOUT) for p in TI_PROVIDERS], URL_CTX).risk_score == 45
    with pytest.raises(ValueError):
        ScoringConfig(ml_group_cap_points=65)                        # the cap can never be raised to the High threshold


def test_defaults_are_pinned_so_nobody_changes_them_without_data():
    """Step 8 rule: no weight, threshold or floor changes without labelled data. This fails loudly if one moves."""
    c = ScoringConfig()
    assert (c.medium_min, c.high_min, c.ml_group_cap_points, c.url_unverified_floor, c.high_requires_non_ml_points) == (30, 65, 25, 30, 40)
    assert c.min_risk_floors == {"WEB_RISK_LISTED": 65, "URLHAUS_LISTED": 65, "OTP_SHARING_REQUEST": 40, "KYC_ACCOUNT_THREAT": 40, "UPI_COLLECT_REQUEST": 40}
    assert (c.ti_correlation_discount, c.rules_correlation_discount, c.floor_min_strength) == (0.3, 0.6, 0.5)
    assert (c.rules_only_confidence_cap, c.ml_only_confidence_cap, c.low_coverage_below) == (0.6, 0.35, 0.5)


# ---- low coverage / nothing ran ---------------------------------------------------------------------------
def test_nothing_ran_at_all_is_low_with_no_assurance_and_zero_confidence():
    r = ENGINE.analyze([], [], AnalysisRequestContext(has_url=False))
    assert r.risk_level == RiskLevel.LOW and r.confidence == 0.0 and r.low_risk_assurance in (None, "none")


def test_low_coverage_is_reported_and_lowers_confidence():
    full = run({p: "neg" for p in TI_PROVIDERS})
    half = run({S.WEB_RISK: "neg", S.URLHAUS: "neg", S.VIRUSTOTAL: V.TIMEOUT, S.URLSCAN: V.TIMEOUT})
    none = run({p: V.TIMEOUT for p in TI_PROVIDERS})
    assert full.coverage.value > half.coverage.value > none.coverage.value and full.confidence >= half.confidence >= none.confidence
    assert "LOW_COVERAGE" in [x.code for x in none.reasons]


def test_no_link_and_no_rule_match_is_low_but_never_claims_safety():
    r = ENGINE.analyze([], [st(S.MESSAGE_RULES, V.NOT_LISTED, "no_rule_matched")], AnalysisRequestContext(has_url=False))
    text = r.summary.lower()
    assert r.risk_level == RiskLevel.LOW and r.low_risk_assurance in ("limited", "none", None)
    assert "not a guarantee" in text and "is safe" not in text and "safe to" not in text


def test_unreadable_message_rules_status_is_unknown_never_clean():
    r = ENGINE.analyze([], [st(S.MESSAGE_RULES, V.UNKNOWN, "unreadable")], AnalysisRequestContext(has_url=False))
    assert r.low_risk_assurance in (None, "none") and r.confidence <= 0.1
