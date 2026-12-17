"""Prints scoring examples built from FAKE signals. Run: python -m agisnet.tools.scoring_demo"""
from __future__ import annotations

from ..contracts import AnalysisRequestContext as Ctx, ProviderVerdict as V, RiskCategory as C, SignalSource as S
from ..scoring import RiskEngine
from .fake_signals import (
    TI_PROVIDERS, all_ti, rule, rules_ran_no_match, st, url_ml, urlhaus_listed, urlscan_malicious, vt_flagged, web_risk_listed,
)


def scenarios():
    wr, wr_t = web_risk_listed()
    vt, vt_t = vt_flagged(0.9)
    us, us_t = urlscan_malicious(0.8)
    uh, uh_t = urlhaus_listed(0.8)
    ml, ml_t = url_ml(1.0)
    ml2, ml2_t = url_ml(0.6)
    rs = st(S.MESSAGE_RULES, V.LISTED)
    return [
        ("1 Normal: link, every check clean", [], all_ti(V.CLEAN) + [st(S.URL_ML, V.CLEAN), rules_ran_no_match()], True),
        ("2 Normal: plain text, no rule matched", [], [rules_ran_no_match()], False),
        ("3 Malicious: Google Web Risk listing, others down", [wr], [wr_t] + [st(p, V.TIMEOUT) for p in TI_PROVIDERS[1:]], True),
        ("4 Malicious: 3 correlated providers agree", [vt, us, uh], [vt_t, us_t, uh_t, st(S.WEB_RISK, V.NOT_LISTED)], True),
        ("5 Smishing text: OTP + bank + urgency + KYC", [rule("OTP_SHARING_REQUEST", C.OTP_SCAM, .9), rule("BANK_IMPERSONATION", C.IMPERSONATION, .8),
                                                       rule("URGENCY_PRESSURE", C.PHISHING, .8), rule("KYC_ACCOUNT_THREAT", C.FINANCIAL_FRAUD, .8)], [rs], False),
        ("6 URL-ML max strength alone", [ml], [ml_t], True),
        ("7 URL-ML max + all providers clean", [ml], [ml_t] + all_ti(V.CLEAN), True),
        ("8 Conflict: VirusTotal flags, others clean", [vt], [vt_t, st(S.WEB_RISK, V.CLEAN), st(S.URLHAUS, V.NOT_LISTED), st(S.URLSCAN, V.CLEAN)], True),
        ("9 Missing: link but every provider failed", [], all_ti(V.ERROR) + [rules_ran_no_match()], True),
        ("10 Missing: nothing ran at all", [], [], False),
        ("11 Weak rule + maxed ML (ML cannot tip into High)", [rule("SHORTENED_LINK", C.PHISHING, .5), ml], [rs, ml_t], True),
        ("12 Payment ask + ML 0.6, 2 providers clean, 2 timeout", [rule("PAYMENT_REQUEST", C.FINANCIAL_FRAUD, .7), ml2],
         [rs, ml2_t, st(S.WEB_RISK, V.CLEAN), st(S.URLHAUS, V.CLEAN), st(S.VIRUSTOTAL, V.TIMEOUT), st(S.URLSCAN, V.ERROR)], True),
    ]


def main() -> None:
    engine = RiskEngine()
    for name, sigs, sts, has_url in scenarios():
        r = engine.analyze(sigs, sts, Ctx(has_url=has_url))
        cats = ", ".join(f"{c.value}={v}" for c, v in sorted(r.category_scores.items(), key=lambda kv: -kv[1])) or "-"
        print(f"\n{name}")
        print(f"  risk {r.risk_score:3d} ({r.risk_level.value.upper():6s}) | confidence {r.confidence:.2f} ({r.confidence_level.value}) | "
              f"coverage {r.coverage.value:.2f} | assurance {r.low_risk_assurance}")
        print(f"  categories: {cats}  | primary: {r.primary_category.value if r.primary_category else '-'}")
        print(f"  floors: {r.floors_applied or '-'}  caps: {r.caps_applied or '-'}")
        print(f"  reasons: {', '.join(x.code for x in r.reasons)}")
        print(f"  summary: {r.summary}")


if __name__ == "__main__":
    main()
