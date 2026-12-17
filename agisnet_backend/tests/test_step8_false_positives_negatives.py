"""Step 8: reproducible false-positive / false-negative tests on a small HAND-WRITTEN synthetic corpus.

READ THIS FIRST: these tests do not measure accuracy and no accuracy, precision, recall or F1 figure may be derived from them.
Their only job is to make today's known mistakes explicit and repeatable, so that any change in behaviour (better OR worse) is
noticed and has to be acknowledged on purpose. Real error rates need a real labelled dataset: see agisnet/evaluation and
calibration/README.md.
"""
import pytest

from agisnet.contracts import RiskLevel
from agisnet.providers import HttpResponse
from fixtures.fpfn_cases import CASES
from harness_faults import FaultTransport
from step7_helpers import block_network, clean_vt, make_service, make_settings

BY_ID = {c[0]: c for c in CASES}
MALICIOUS = {c[0] for c in CASES if c[2] == "malicious"}
BENIGN = {c[0] for c in CASES if c[2] == "benign"}


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    block_network(monkeypatch)


def providers_say_not_listed():
    return FaultTransport({"web_risk": HttpResponse(200, {}, b"{}"), "urlhaus": HttpResponse(200, {}, b'{"query_status":"no_results"}'),
                           "virustotal": clean_vt()})


def providers_down():
    return FaultTransport(default="timeout")


def level(case_id, transport_factory):
    svc, _ = make_service(make_settings(), transport_factory())          # fresh service per case: no shared quota or breaker state
    return svc.analyze(BY_ID[case_id][1]).risk_level


def flagged(case_id, mode):
    return level(case_id, mode) != RiskLevel.LOW                         # operating point: Medium or High counts as a warning


# What the system does TODAY, written down on purpose. Each entry is a known mistake, not a goal.
KNOWN_FALSE_NEGATIVES = {                       # malicious, but not warned about (Low), even when providers answer
    "m05_hey_mum": "no rule for 'hey mum/dad' family-emergency scams (not one of the six Step 6 categories)",
    "m10_electricity": "no rule for utility-disconnection scams; only generic urgency fires (score 21)",
    "m11_investment": "no rule for investment / get-rich scams",
    "m12_fake_job": "no rule for task / part-time-job scams",
    "m14_impersonation_link": "tax-refund wording and a government look-alike domain are not caught; new domains are in no provider list",
}
KNOWN_FALSE_POSITIVES_WHEN_PROVIDERS_DOWN = {   # benign, warned about (Medium) only because checks could not run: fail closed by design
    "b06_official_statement_link": "link could not be verified, so the unverified-link floor (30) applies",
    "b07_meeting_link": "link could not be verified, so the unverified-link floor (30) applies",
}


def test_known_false_negatives_when_providers_answer_not_listed():
    missed = {cid for cid in MALICIOUS if not flagged(cid, providers_say_not_listed)}
    assert missed == set(KNOWN_FALSE_NEGATIVES), (
        f"behaviour changed. Newly missed: {sorted(missed - set(KNOWN_FALSE_NEGATIVES))}; "
        f"newly caught: {sorted(set(KNOWN_FALSE_NEGATIVES) - missed)}. Update the pinned list on purpose, never to hide a regression.")


def test_no_benign_case_is_warned_about_when_providers_answer_not_listed():
    assert {cid for cid in BENIGN if flagged(cid, providers_say_not_listed)} == set()


def test_known_false_positives_when_every_provider_is_down():
    wrongly_warned = {cid for cid in BENIGN if flagged(cid, providers_down)}
    assert wrongly_warned == set(KNOWN_FALSE_POSITIVES_WHEN_PROVIDERS_DOWN), sorted(wrongly_warned)


def test_an_outage_never_turns_a_flagged_message_into_a_clean_one():
    """Providers going down may only keep or raise the warning level, never lower it."""
    order = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2}
    for cid, _, _ in CASES:
        up, down = level(cid, providers_say_not_listed), level(cid, providers_down)
        assert order[down] >= order[up], (cid, up, down)
    for cid in MALICIOUS:
        assert level(cid, providers_down) != RiskLevel.LOW or cid in KNOWN_FALSE_NEGATIVES, cid


def test_malicious_cases_with_a_link_are_never_low_when_providers_are_down():
    for cid in ("m02_kyc_link", "m04_delivery_fee", "m09_link_only", "m14_impersonation_link"):
        assert level(cid, providers_down) != RiskLevel.LOW, cid            # even the 'known gap' tax-refund link is caught by the fail-closed floor


def test_core_scam_types_stay_detected():
    """Regression guard for the categories Step 6 was built for: these must not silently stop being flagged."""
    for cid in ("m01_otp_share", "m02_kyc_link", "m03_upi_collect", "m04_delivery_fee", "m06_lottery", "m07_thanglish_otp",
                "m08_spaced_otp", "m09_link_only", "m13_authority"):
        assert flagged(cid, providers_say_not_listed), cid


def test_otp_and_kyc_threats_still_reach_their_floors():
    svc, _ = make_service(make_settings(), providers_say_not_listed())
    assert svc.analyze(BY_ID["m01_otp_share"][1]).risk_score >= 40
    svc, _ = make_service(make_settings(), providers_say_not_listed())
    assert svc.analyze(BY_ID["m03_upi_collect"][1]).risk_score >= 40


def test_genuine_otp_notices_and_awareness_messages_stay_low():
    for cid in ("b01_bank_otp_notice", "b05_awareness"):
        svc, _ = make_service(make_settings(), providers_say_not_listed())
        r = svc.analyze(BY_ID[cid][1])
        assert r.risk_level == RiskLevel.LOW and r.risk_score < 15, cid


def test_near_threshold_benign_message_is_recorded():
    """b11 scores just under Medium. It is Low today, but only by 2 points: a calibration watch-item, not a pass."""
    svc, _ = make_service(make_settings(), providers_say_not_listed())
    r = svc.analyze(BY_ID["b11_card_blocked_by_you"][1])
    assert r.risk_level == RiskLevel.LOW and 20 <= r.risk_score <= 29


def test_corpus_is_labelled_and_unique():
    ids = [c[0] for c in CASES]
    assert len(ids) == len(set(ids)) and {c[2] for c in CASES} == {"benign", "malicious"}
    assert all(c[0].startswith("b") == (c[2] == "benign") for c in CASES)
    assert len(BENIGN) >= 10 and len(MALICIOUS) >= 10


def test_results_are_deterministic_across_runs():
    for cid in ("m02_kyc_link", "b11_card_blocked_by_you", "m13_authority"):
        a = make_service(make_settings(), providers_say_not_listed())[0].analyze(BY_ID[cid][1])
        b = make_service(make_settings(), providers_say_not_listed())[0].analyze(BY_ID[cid][1])
        assert a.risk_score == b.risk_score and [r.code for r in a.reasons] == [r.code for r in b.reasons]
