"""Prints SYNTHETIC message examples through the Step 6 analyzer and the Step 2 engine. No network, no real data.

    python -m agisnet.tools.message_demo
"""
from __future__ import annotations

from ..analyzers.messages import MessageRuleAnalyzer
from ..analyzers.urls import extract_urls
from ..contracts import AnalysisRequestContext, ProviderVerdict as V
from ..scoring import RiskEngine
from .fake_signals import all_ti

EXAMPLES = [
    ("Genuine OTP notice", "482913 is your OTP for login. Never share your OTP with anyone."),
    ("We will send you an OTP", "We will send you an OTP to your registered mobile number."),
    ("Plain chat", "Hi, are we meeting for lunch tomorrow at 1?"),
    ("Marketing urgency", "Hurry! Sale ends today. Last chance, limited time offer."),
    ("OTP request", "Sir this is bank executive, please share the OTP you received"),
    ("KYC + look-alike link", "Dear customer your SBI account will be blocked today. Update KYC now at http://sbi-kyc-update.top/x"),
    ("UPI refund trap", "You have received a refund of Rs 5000. Approve the collect request and enter your UPI PIN to receive it."),
    ("Thanglish OTP", "Sir ungal OTP share pannunga udane, illati account block aagum"),
    ("Unsupported language", "आपका खाता बंद हो जाएगा"),
]


def main() -> None:
    analyzer, engine = MessageRuleAnalyzer(), RiskEngine()
    for title, text in EXAMPLES:
        urls = extract_urls(text, "sms").results()
        res = analyzer.analyze(text, urls=urls)
        signals, statuses = res.engine_inputs()
        if urls:
            statuses += all_ti(V.NOT_LISTED)  # pretend link checks ran and found nothing, to show the rules' own effect
        r = engine.analyze(signals, statuses, AnalysisRequestContext(has_url=bool(urls)))
        print(f"{title:24} score={r.risk_score:3} {r.risk_level.value:6} conf={r.confidence_level.value:6} "
              f"rules={res.status.verdict.value}/{res.status.detail} codes={[s.code for s in res.signals]}")


if __name__ == "__main__":
    main()
