"""Step 6: message-rule analyzer. All texts are SYNTHETIC (no real numbers, accounts or people). Local only: sockets blocked."""
import ast
import json
import logging
import re
import socket
import time
from pathlib import Path

import pytest

from agisnet.analyzers.messages import MessageAnalysis, MessageRuleAnalyzer, RuleConfig
from agisnet.analyzers.urls import extract_urls, process_url
from agisnet.contracts import AnalysisRequestContext as Ctx, ProviderVerdict as V, RiskLevel as L, SignalSource as S
from agisnet.explain.reasons import CATALOG
from agisnet.scoring import RiskEngine
from agisnet.tools.fake_signals import all_ti

ROOT = Path(__file__).resolve().parents[1]
A = MessageRuleAnalyzer()
ENGINE = RiskEngine()


@pytest.fixture(autouse=True)
def _no_sockets(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("network access attempted in a unit test")
    monkeypatch.setattr(socket, "socket", boom)
    monkeypatch.setattr(socket, "create_connection", boom)


def run(text, sender=None, with_urls=True):
    urls = extract_urls(text, "sms").results() if with_urls else []
    return A.analyze(text, urls=urls, sender=sender)


def codes(r):
    return {s.code: s.strength for s in r.signals}


def score(text, sender=None, providers_answered=True):
    """Engine score for the rule signals. With a link, threat-intel providers are faked as 'answered, not listed' so the
    Step 2 unverified-link floor (30) does not mask what the RULES contribute; set providers_answered=False to see the floor."""
    r = run(text, sender)
    sig, st = r.engine_inputs()
    has_url = bool(extract_urls(text, "sms").results())
    if has_url and providers_answered:
        st += all_ti(V.NOT_LISTED)
    return ENGINE.analyze(sig, st, Ctx(has_url=has_url))


# =========================================================================== positives (context present)
POSITIVE = [
    ("otp_exec", "Sir this is bank executive, please share the OTP you received", "OTP_SHARING_REQUEST", 0.8),
    ("otp_tell", "kindly tell me the otp that came on your phone", "OTP_SHARING_REQUEST", 0.8),
    ("otp_send", "Send your OTP to confirm your refund immediately", "OTP_SHARING_REQUEST", 0.8),
    ("otp_after", "Your OTP is 482913, share it with the agent now", "OTP_SHARING_REQUEST", 0.8),
    ("otp_readout", "Please read out the verification code to our officer", "OTP_SHARING_REQUEST", 0.8),
    ("otp_spaced", "Share the O T P you got with the caller", "OTP_SHARING_REQUEST", 0.8),
    ("otp_weak_role", "Enter the OTP with our customer care executive to verify", "OTP_SHARING_REQUEST", 0.5),
    ("kyc_full", "Dear customer your account will be suspended today. Update KYC now at http://kyc-update.example-bank.top/x", "KYC_ACCOUNT_THREAT", 0.7),
    ("kyc_phone", "Your SBI account will be blocked. Update your KYC, call 9812345678 now", "KYC_ACCOUNT_THREAT", 0.7),
    ("kyc_apk", "Your KYC expired, account will be blocked. Install the bank app https://files.example.top/kyc.apk", "KYC_ACCOUNT_THREAT", 0.85),
    ("upi_collect", "You have received a refund of Rs 5000. Approve the collect request and enter your UPI PIN to receive it", "UPI_COLLECT_REQUEST", 0.8),
    ("upi_pin", "To claim your cashback of Rs 2000 enter your UPI PIN on PhonePe", "UPI_COLLECT_REQUEST", 0.8),
    ("upi_qr", "Scan this QR code to receive your cashback of Rs 2000 on PhonePe", "UPI_COLLECT_REQUEST", 0.7),
    ("pay_fee", "Pay Rs 500 registration fee immediately to release your loan", "PAYMENT_REQUEST", 0.4),
    ("prize", "Congratulations! You won Rs 2500000 lottery. Click http://claim-prize.top to claim now", "PRIZE_OR_LOTTERY", 0.5),
    ("delivery_fee", "Your parcel is on hold, incorrect address. Pay Rs 25 redelivery fee at http://postal-track.top", "DELIVERY_FEE_SCAM", 0.6),
    ("cred_cvv", "Please update your net banking password and CVV at http://secure-bank.top", "CREDENTIAL_REQUEST", 0.8),
    ("cred_atm", "Reply with your ATM PIN and card number to avoid closure", "CREDENTIAL_REQUEST", 0.8),
    ("gov_tax", "Income Tax Department: refund pending. Failing which legal action. Click http://incometax-refund.top", "GOVERNMENT_IMPERSONATION", 0.7),
    ("gov_arrest", "This is CBI. You are under digital arrest. Call 9812345678 immediately or case will be registered", "GOVERNMENT_IMPERSONATION", 0.85),
    ("lookalike_bank", "HDFC alert: your account will be blocked. Verify at http://hdfc-secure-login.top", "BANK_IMPERSONATION", 0.85),
    ("foreign_domain", "SBI: your account is suspended, click http://account-help.example.top to verify", "BANK_IMPERSONATION", 0.7),
    ("ip_link", "Update your account at http://192.0.2.7/login", "IP_ADDRESS_LINK", 0.5),
]


@pytest.mark.parametrize("name,text,code,min_strength", POSITIVE, ids=[p[0] for p in POSITIVE])
def test_positive_cases(name, text, code, min_strength):
    r = run(text)
    assert code in codes(r), (r, r.facets)
    assert codes(r)[code] >= min_strength
    assert r.status.verdict in (V.LISTED, V.SUSPICIOUS)


# =========================================================================== negatives (benign / protective)
NEGATIVE = [
    "482913 is your OTP for login. Never share your OTP with anyone. Bank never asks for it.",
    "Dear customer, do not share OTP, PIN or CVV with anyone including bank staff.",
    "We have sent an OTP to your registered mobile number. Please use it to complete the login.",
    "We will send you an OTP to your registered mobile number",
    "Your OTP will be sent shortly. Do not share it.",
    "We will send OTP shortly to confirm the transaction.",
    "We shall share the verification code on your registered number.",
    "Bank will give the OTP via SMS once the request is placed.",
    "If anyone asks you to share your OTP, do not share and report it.",
    "Enter the OTP on https://shop.example.de to complete your order",
    "HDFC Bank: 123456 is the OTP for your transaction of Rs 500. Valid for 10 minutes.",
    "You have received Rs 500 in your account via UPI. Ref 123456789.",
    "Never share your UPI PIN with anyone. Do not scan QR codes to receive money.",
    "Collect request of Rs 250 from a merchant. Approve in your UPI app to pay.",
    "Your Amazon order has been delivered today. Thanks for shopping.",
    "Your parcel is out for delivery today between 2 and 6 pm.",
    "Hi, are we meeting for lunch tomorrow at 1?",
    "I won't be able to come, my account got blocked but I'll call the bank",
    "Beware of digital arrest frauds. Police never arrest over video call.",
    "We will never ask for your password or CVV. Do not share them.",
    "Your statement for March is ready in the app.",
    "Congratulations, you won a free coffee! Show this SMS at the counter.",
    "Meeting rescheduled to 5 pm, please confirm.",
    "Thanks for banking with us. Your account balance is available in the app.",
    "Your electricity bill of Rs 840 is due on 15th. Pay via the official app.",
    "OTP yarukum share pannathinga. Bank officials OTP kekka maatanga.",
]


@pytest.mark.parametrize("text", NEGATIVE)
def test_negative_cases_produce_no_signals(text):
    r = run(text)
    assert not r.signals, (text, r.facets)
    assert r.status.verdict == V.NOT_LISTED


# =========================================================================== single generic keywords never decide
@pytest.mark.parametrize("word", ["OTP", "KYC", "blocked", "urgent", "UPI", "bank", "SBI", "HDFC", "account", "refund", "won", "verify",
                                  "click here", "password", "PIN", "suspended", "immediately", "lottery", "prize", "parcel", "free",
                                  "income tax", "police", "paytm", "arrest", "cvv"])
def test_single_keyword_never_produces_a_signal(word):
    assert not run(word).signals and not run(word.upper()).signals


@pytest.mark.parametrize("text", ["urgent urgent urgent", "account account blocked", "otp otp otp", "kyc kyc kyc update"])
def test_repetition_of_generic_words_is_not_evidence(text):
    assert "OTP_SHARING_REQUEST" not in codes(run(text)) and "KYC_ACCOUNT_THREAT" not in codes(run(text))


def test_urgency_alone_is_weak_and_never_medium():
    for t in ("Hurry! Sale ends today. Last chance, limited time offer.", "Please pay your bill immediately. Last date is today."):
        r = run(t)
        assert codes(r).get("URGENCY_PRESSURE", 0) <= 0.3
        assert score(t).risk_level == L.LOW


def test_brand_name_alone_is_not_impersonation():
    for t in ("HDFC Bank: your statement is ready", "Thanks for choosing SBI", "Your Paytm wallet balance is Rs 120"):
        assert "BANK_IMPERSONATION" not in codes(run(t))


def test_threat_plus_account_without_any_way_to_act_is_ignored():
    assert not run("your account is blocked").signals
    assert not run("Your card has been blocked.").signals


# =========================================================================== thresholds / floors line up with Step 2
def test_scam_texts_reach_the_existing_floors_via_the_engine():
    for t in ("Sir please share the OTP you received", "Your SBI account will be blocked. Update KYC, call 9812345678",
              "Approve the collect request and enter your UPI PIN to receive your refund of Rs 500"):
        r = score(t)
        assert r.risk_score >= 40 and r.risk_level in (L.MEDIUM, L.HIGH)


def test_weak_signals_alone_never_reach_medium():
    for t in ("Big sale! 50% off everything. Free delivery. T&C apply. Reply STOP to unsubscribe",
              "Your KYC is pending. Please update before 30 June to avoid account freeze. Visit your branch.",
              "Pay Rs 500 registration fee at the counter",
              "Your parcel is held, update address at http://postal-track.example.de",
              "Your OTP is 482913, click https://login.example.de to verify"):
        assert score(t).risk_level == L.LOW, (t, score(t).risk_score, run(t).facets)


def test_full_smishing_message_is_high():
    r = score("URGENT: SBI Dear customer your account will be blocked in 24 hours. Share OTP 482913 with our executive "
              "or update KYC at http://sbi-kyc-update.top/x")
    assert r.risk_level == L.HIGH and r.risk_score <= 100


def test_overlapping_rules_are_discounted_not_summed():
    t = "SBI executive: your KYC expired, account will be blocked. Share OTP now or update at http://sbi-kyc-update.top"
    r = run(t)
    assert len(codes(r)) >= 4 and len({s.code for s in r.signals}) == len(r.signals)  # one signal per code
    s_total = score(t).risk_score
    one = ENGINE.analyze([r.signals[0]], [r.status], Ctx(has_url=False)).risk_score
    assert one < s_total <= 100 and s_total < one + 3 * 70  # more evidence raises it, but not linearly


# =========================================================================== confidence stays separate and honest
def test_rules_only_confidence_is_capped():
    r = score("Share the OTP you received with our executive now")
    assert r.confidence <= 0.6 and r.risk_level in (L.MEDIUM, L.HIGH)


def test_link_without_any_provider_answer_still_hits_the_unverified_floor():
    r = score("Check https://shop.example.de/offer", providers_answered=False)
    assert r.risk_score == 30 and r.risk_level == L.MEDIUM  # Step 2 behaviour is untouched by Step 6


def test_low_result_never_claims_safety():
    r = score("Hi, are we meeting for lunch tomorrow at 1?")
    assert r.risk_level == L.LOW and r.low_risk_assurance in ("limited", "none") and "safe" not in r.summary.lower().replace("not a guarantee of safety", "")


# =========================================================================== edge cases: unreadable input is UNKNOWN, never clean
@pytest.mark.parametrize("bad", ["", "   ", "\n\t ", "​​"])
def test_empty_is_unknown_not_clean(bad):
    r = run(bad)
    assert r.status.verdict == V.UNKNOWN and r.status.detail == "empty_input" and not r.signals


@pytest.mark.parametrize("bad", [None, 123, b"otp", ["otp"], {"a": 1}])
def test_non_string_is_error_not_clean(bad):
    r = A.analyze(bad)  # type: ignore[arg-type]
    assert r.status.verdict == V.ERROR and not r.signals


def test_unsupported_script_without_matches_is_unknown():
    r = run("आपका खाता बंद हो जाएगा कृपया तुरंत जानकारी अपडेट करें")
    assert r.status.verdict == V.UNKNOWN and r.status.detail == "unsupported_language"
    assert run("Привет, как дела? Увидимся завтра").status.verdict == V.UNKNOWN


def test_tamil_script_without_matches_is_partial_coverage_unknown():
    r = run("நாளை சந்திப்போம் நன்றி")
    assert r.status.verdict == V.UNKNOWN and r.status.detail == "partial_language_coverage"


def test_unknown_status_lowers_confidence_instead_of_looking_clean():
    r = score("आपका खाता बंद हो जाएगा")
    assert r.risk_level == L.LOW and r.low_risk_assurance in (None, "none") and r.coverage.value < 1
    assert any(x.code == "PROVIDER_UNKNOWN" for x in r.reasons)


def test_signal_beats_unsupported_language_status():
    r = run("आपका खाता बंद. Share OTP with our executive now")
    assert "OTP_SHARING_REQUEST" in codes(r) and r.status.verdict == V.LISTED


def test_long_text_is_truncated_and_flagged():
    r = A.analyze("hello " * 3000 + " share the otp with our executive")
    assert r.truncated and r.status.detail.endswith("_truncated")


def test_max_chars_bounds_work_and_scam_after_cutoff_is_not_seen():
    a = MessageRuleAnalyzer(RuleConfig(max_chars=200))
    r = a.analyze("x " * 150 + " please share the otp with our executive")
    assert r.truncated and not r.signals and r.status.detail == "no_rule_matched_truncated"  # honest: it was cut


def test_very_short_and_odd_inputs_do_not_crash():
    for t in ("a", "😀" * 50, "\x00\x01\x02", "." * 5000, "OTP" * 2000, "\ud800", "ok"):
        assert isinstance(A.analyze(t), MessageAnalysis)


# =========================================================================== obfuscation
@pytest.mark.parametrize("text", [
    "Please sh​are the O​TP with our executive",
    "Please share the отр with our executive".replace("отр", "оtp"),
    "Please share the ＯＴＰ with our executive",
    "Please share the 0TP with our executive",
    "Please share the O.T.P with our executive",
    "PLEASE SHARE THE OTP WITH OUR EXECUTIVE",
])
def test_common_obfuscation_is_normalised(text):
    r = run(text)
    assert "OTP_SHARING_REQUEST" in codes(r)


def test_obfuscation_is_reported_without_text():
    assert run("Please share the O​TP with our executive").obfuscated is True
    assert run("Please share the OTP with our executive").obfuscated is False


# =========================================================================== Thanglish (starter set) and Tamil script
THANG_POS = [
    ("Sir ungal OTP share pannunga udane, illati account block aagum", "OTP_SHARING_REQUEST"),
    ("Anna OTP anuppunga, bank executive pesuren", "OTP_SHARING_REQUEST"),
    ("Ungal OTP-a sollunga sir, refund process panna", "OTP_SHARING_REQUEST"),
    ("Dear customer ungal account block aagum, KYC update pannunga http://kyc-update.top", "KYC_ACCOUNT_THREAT"),
    ("Ungal UPI pin potunga refund Rs 500 receive panna", "UPI_COLLECT_REQUEST"),
]


@pytest.mark.parametrize("text,code", THANG_POS)
def test_thanglish_positive(text, code):
    assert code in codes(run(text)), run(text).facets


@pytest.mark.parametrize("text", [
    "OTP yarukum share pannathinga",
    "Ungal OTP-a yaarukum sollathinga sir",
    "OTP kudukkathinga, bank oru podhum kekkadhu",
    "Anna naalaiku meet pannalam, OTP vandha sollren",
])
def test_thanglish_protective_or_casual_not_flagged(text):
    assert "OTP_SHARING_REQUEST" not in codes(run(text)), run(text).facets


def test_tamil_script_starter_patterns():
    assert "OTP_SHARING_REQUEST" in codes(run("உங்கள் OTP ஐ பகிரவும்"))
    assert "OTP_SHARING_REQUEST" not in codes(run("OTP ஐ யாருடனும் பகிராதீர்கள்"))
    assert "KYC_ACCOUNT_THREAT" in codes(run("உங்கள் கணக்கு முடக்கப்படும். KYC புதுப்பிக்க இந்த லிங்கை கிளிக் செய்யவும் http://kyc-update.top"))


def test_no_claim_of_full_multilingual_coverage_in_docs():
    src = (ROOT / "README.md").read_text(encoding='utf-8').lower()
    assert "starter" in src and "not exhaustive" in src and "full multilingual" not in src.replace("no claim of full multilingual", "")


# =========================================================================== Step 3 link integration
def test_shortener_alone_is_weak_but_stronger_with_risky_text():
    weak = run("Check this out https://bit.ly/3AbCdEf")
    assert codes(weak).get("SHORTENED_LINK") == 0.2 and score("Check this out https://bit.ly/3AbCdEf").risk_level == L.LOW
    strong = run("Your account will be blocked, update KYC now http://bit.ly/3AbCdEf")
    assert codes(strong)["SHORTENED_LINK"] == 0.4


def test_official_domain_link_lowers_kyc_and_blocks_impersonation():
    r = run("HDFC Bank: your KYC is expiring, account will be restricted. Update at https://www.hdfcbank.com/kyc")
    assert codes(r).get("KYC_ACCOUNT_THREAT", 0) <= 0.3 and "BANK_IMPERSONATION" not in codes(r)
    assert score("HDFC Bank: your KYC is expiring, account will be restricted. Update at https://www.hdfcbank.com/kyc").risk_level == L.LOW


def test_lookalike_of_official_domain_is_not_trusted():
    for host in ("hdfcbank.com.verify-now.top", "www.hdfcbank.com.evil.top", "hdfcbank-com.top"):
        r = run(f"HDFC Bank: account will be blocked, update KYC at http://{host}/kyc")
        assert "BANK_IMPERSONATION" in codes(r), host


def test_government_domains_are_not_flagged_as_impersonation_links():
    r = run("Income Tax Department notice: refund pending. Verify at https://www.incometax.gov.in/iec/foportal. Failing which legal action")
    assert codes(r).get("GOVERNMENT_IMPERSONATION", 0) <= 0.7


def test_ip_userinfo_and_mixed_script_links():
    assert "IP_ADDRESS_LINK" in codes(run("Open http://203.0.113.9/a"))  # documentation range is still an IP host flag
    assert "LOOKALIKE_LINK" in codes(run("Login at http://secure.paypal.com@evil.top/x now"))
    assert "LOOKALIKE_LINK" in codes(run("Login at http://pаypal.com/x now"))


def test_accepts_processed_urls_and_ignores_foreign_objects():
    pu = process_url("http://sbi-kyc-update.top/x")
    r = A.analyze("SBI account will be blocked, update KYC now", urls=[pu, "http://x.top", object(), None])  # type: ignore[list-item]
    assert "BANK_IMPERSONATION" in codes(r)


def test_sender_numeric_vs_brand_claim():
    t = "SBI: your account will be blocked, update KYC at http://sbi-kyc.top now"
    assert "SENDER_MISMATCH" in codes(run(t, sender="+919812345678"))
    assert "SENDER_MISMATCH" not in codes(run(t, sender="VM-SBIINB"))
    assert "SENDER_MISMATCH" in codes(run("Thanks for banking with SBI", sender="+919812345678"))  # weak (0.3) by design
    assert codes(run("Thanks for banking with SBI", sender="+919812345678"))["SENDER_MISMATCH"] == 0.3


# =========================================================================== configuration
def test_strength_scale_and_disabled_rules():
    t = "Please share the OTP you received with our executive"
    base = codes(run(t))["OTP_SHARING_REQUEST"]
    half = MessageRuleAnalyzer(RuleConfig(strength_scale={"OTP_SHARING_REQUEST": 0.5}))
    assert codes(half.analyze(t))["OTP_SHARING_REQUEST"] == pytest.approx(base * 0.5, abs=1e-3)
    off = MessageRuleAnalyzer(RuleConfig(strength_scale={"OTP_SHARING_REQUEST": 0.0}))
    assert "OTP_SHARING_REQUEST" not in codes(off.analyze(t))
    dis = MessageRuleAnalyzer(RuleConfig(enabled_rules=("kyc",)))
    assert not dis.analyze(t).signals


def test_extra_official_domains_are_honoured():
    cfg = RuleConfig(extra_official_domains={"hdfc": ("hdfc-example-official.in",)})
    t = "HDFC: account will be blocked, update KYC at https://hdfc-example-official.in/kyc"
    r = MessageRuleAnalyzer(cfg).analyze(t, urls=extract_urls(t, "sms").results())
    assert "BANK_IMPERSONATION" not in codes(r)


@pytest.mark.parametrize("kw", [{"otp_request": 1.5}, {"kyc_base": -0.1}, {"max_chars": 10}, {"strength_scale": {"X": 2}}])
def test_config_validation(kw):
    with pytest.raises(ValueError):
        RuleConfig(**kw)


def test_defaults_are_not_presented_as_calibrated():
    assert "uncalibrated" in (ROOT / "README.md").read_text(encoding='utf-8').lower()


# =========================================================================== performance / ReDoS
@pytest.mark.parametrize("text", ["a" * 5000, "otp " * 1250, "share " * 800 + "otp", "do not " * 600, ("x " * 40 + "otp ") * 60,
                                  "kyc account blocked " * 250, "http://" + "a." * 2000, "9" * 5000, "(" * 3000])
def test_adversarial_inputs_finish_quickly(text):
    t0 = time.perf_counter()
    A.analyze(text)
    assert time.perf_counter() - t0 < 1.0


# =========================================================================== privacy
SECRETS = ["482913", "9812345678", "SECRETNAME", "98765432101234", "hunter2pass", "4111111111111111"]
PRIVATE_TEXT = ("Dear SECRETNAME your A/c 98765432101234 will be blocked. Share OTP 482913 or call 9812345678 now. "
                "Card 4111111111111111 password hunter2pass http://sbi-kyc.top/x?otp=482913")


def test_nothing_sensitive_in_result_repr_json_or_logs(caplog):
    caplog.set_level(logging.DEBUG)
    r = A.analyze(PRIVATE_TEXT, urls=extract_urls(PRIVATE_TEXT, "sms").results(), sender="+919812345678")
    blob = repr(r) + str(r) + json.dumps([s.model_dump(mode="json") for s in r.signals]) + repr(r.status) + repr(r.facets) + caplog.text
    for secret in SECRETS + ["919812345678", "sbi-kyc.top"]:
        assert secret.lower() not in blob.lower(), secret
    assert "dear" not in blob.lower() and "executive" not in blob.lower()


def test_result_object_holds_no_copy_of_the_text():
    r = A.analyze(PRIVATE_TEXT)
    stack, seen = [vars(r)], []
    while stack:
        d = stack.pop()
        for v in d.values():
            if isinstance(v, str):
                seen.append(v)
            elif isinstance(v, (list, tuple)):
                seen += [x for x in v if isinstance(x, str)]
                stack += [vars(x) for x in v if hasattr(x, "__dict__")]
            elif hasattr(v, "model_dump"):
                seen += [str(x) for x in v.model_dump().values()]
    joined = " ".join(seen).lower()
    assert not any(s.lower() in joined for s in SECRETS)
    assert max((len(s) for s in seen), default=0) < 120


def test_notes_are_static_vocabulary_only():
    r = A.analyze(PRIVATE_TEXT)
    assert all(re.fullmatch(r"[a-z_+=0-9]+", s.note) for s in r.signals), [s.note for s in r.signals]
    assert not any(re.search(r"\d{4,}", s.note) for s in r.signals)


def test_reason_explanations_never_echo_message_content():
    for code in ("IP_ADDRESS_LINK", "LOOKALIKE_LINK", "OTP_SHARING_REQUEST", "KYC_ACCOUNT_THREAT"):
        info = CATALOG[code]
        assert "{" not in info.message and "safe" not in (info.title + info.message).lower().replace("not a guarantee", "")
    r = score(PRIVATE_TEXT)
    blob = r.model_dump_json()
    for secret in SECRETS:
        assert secret.lower() not in blob.lower()


def test_analyzer_is_deterministic_and_stateless():
    a, b = A.analyze(PRIVATE_TEXT), A.analyze(PRIVATE_TEXT)
    assert repr(a) == repr(b) and a.facets == b.facets
    A.analyze(PRIVATE_TEXT)
    assert not codes(A.analyze("Hi, lunch tomorrow?"))  # no state leaks between calls


# =========================================================================== static hygiene: local-only, no persistence, no ML
PKG = ROOT / "agisnet/analyzers/messages"


def _imports(path):
    names = set()
    for n in ast.walk(ast.parse(path.read_text(encoding='utf-8'))):
        if isinstance(n, ast.Import):
            names |= {a.name for a in n.names}
        elif isinstance(n, ast.ImportFrom) and n.module and n.level == 0:
            names.add(n.module)
    return names


def test_package_is_local_only_no_persistence_no_ml():
    banned = {"urllib.request", "http.client", "socket", "requests", "httpx", "aiohttp", "urllib3", "ssl", "smtplib",
              "sqlite3", "pickle", "shelve", "joblib", "sklearn", "numpy", "pandas", "torch", "subprocess", "tempfile", "logging.handlers"}
    for p in PKG.glob("*.py"):
        assert not (_imports(p) & banned), p
        src = p.read_text(encoding='utf-8')
        assert "open(" not in src and "write_text" not in src and "write_bytes" not in src, p


def test_only_one_log_call_and_it_logs_counts_only():
    calls = [ln for p in PKG.glob("*.py") for ln in p.read_text(encoding='utf-8').splitlines() if re.search(r"\blog\.(debug|info|warning|error|exception)\(", ln)]
    assert len(calls) == 1 and "matched=%d" in calls[0] and "text" not in calls[0].split("#")[0].replace("truncated", "")


def test_no_endpoints_and_providers_untouched_by_step6():
    assert sorted(p.name for p in (ROOT / "agisnet/api").glob("*.py")) in (["__init__.py"], ["__init__.py", "app.py", "auth.py", "contract.py", "errors.py", "middleware.py", "ratelimit.py", "schemas.py", "server.py"])
    assert sorted(p.name for p in (ROOT / "agisnet/providers").glob("*.py")) == ["__init__.py", "base.py", "clients.py", "runner.py", "transport.py", "url_ml.py", "url_ml_manifest.py"]
    for p in PKG.glob("*.py"):
        assert "agisnet.providers" not in p.read_text(encoding='utf-8')
