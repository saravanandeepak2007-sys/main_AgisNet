"""Local message-rule analyzer (Step 6). No network, no ML, no logging of text, nothing persisted.

Principles enforced here (and by tests):
  * a rule needs CONTEXT (several facets in proximity), never one generic keyword;
  * protective wording ("never share your OTP") is not a request, and "we will send you an OTP" is not a request either;
  * a message we could not read (empty, unsupported script) is UNKNOWN, never "no rule matched";
  * signals only ADD risk; strengths here feed the existing Step 2 engine, whose floors/caps/discounts are unchanged.
"""
from __future__ import annotations

import logging
import re
from typing import Dict, Iterable, List, Optional, Sequence, Tuple, Union

from ...contracts import ProviderStatus, ProviderVerdict as V, RiskCategory as C, Signal, SignalSource
from ..urls.models import ProcessedUrl, UrlFlag, UrlResult
from .lexicon import BRANDS, CONCEPTS, GOV_SUFFIXES
from .models import MessageAnalysis, RuleConfig
from .normalize import Normalized, normalize

log = logging.getLogger("agisnet.analyzers.messages")
Span = Tuple[int, int]

_BETWEEN_BLOCK = re.compile(r"\byou\b|\bto\b|\bwill\b|\bshall\b|\bbeen\b|\bhas\b|\bhave\b|\bregistered\b|\bwith\b|[.!?]")
_AFTER_OK = re.compile(r"\s*(?:it|this|that|the\s+code|the\s+number|same|please|now|immediately|asap)\b")
_SENDER_SIDE = re.compile(r"\b(?:we|i|bank|system|company)\s+(?:(?!you)\w+\s+){0,2}$|\b(?:will\s+be|has\s+been|have\s+been|been|being|shall\s+be)\s+$")
_WITH_ANYONE = re.compile(r"\b(?:with|to)\s+(?:anyone|anybody|any\s?one|no\s?one|others|strangers|third\s+part\w+)\b")
_THANG_PIN = re.compile(r"pin\s?(?:potunga|pottu|podunga|enter\s?pann\w+)")
_AWARENESS = re.compile(r"\b(?:beware|awareness|stay\s+alert|fraudsters?|do\s+not\s+fall|be\s+careful\s+of)\b")
_PHONE_SENDER = re.compile(r"^\+?\d{10,15}$")
_EXPIRY = re.compile(r"^expir")
_ADDRESSED = re.compile(r"\b(?:your|you|dear|customer|user|sir|madam|account\s+holder|ungal\w*|unga)\b|உங்கள்")
_BRAND_HOST_TOKEN = {
    "sbi": "sbi", "hdfc": "hdfc", "icici": "icici", "axis": "axisbank", "kotak": "kotak", "pnb": "pnb", "bob": "bankofbaroda",
    "canara": "canara", "union": "unionbank", "indianbank": "indianbank", "iob": "iob", "yes": "yesbank", "idfc": "idfc",
    "indusind": "indusind", "kvb": "kvb", "tmb": "tmb", "cub": "cityunionbank", "paytm": "paytm", "phonepe": "phonepe",
    "gpay": "gpay", "npci": "npci", "amazon": "amazon", "flipkart": "flipkart",
}
_SCAMMY_HOST_WORDS = ("kyc", "update", "verify", "login", "secure", "alert", "reward", "refund", "claim", "support", "care", "bonus")


def _gap(a: Span, b: Span) -> int:
    return max(a[0], b[0]) - min(a[1], b[1])


class _Ctx:
    def __init__(self, norm: Normalized, urls: Sequence[UrlResult], sender: Optional[str], cfg: RuleConfig) -> None:
        self.n, self.t, self.cfg, self.urls = norm, norm.text, cfg, list(urls)
        self.hits: Dict[str, List[Span]] = {}
        for name, pat in CONCEPTS.items():
            out: List[Span] = []
            for m in pat.finditer(self.t):
                out.append((m.start(), m.end()))
                if len(out) >= cfg.max_hits_per_concept:
                    break
            self.hits[name] = out
        self.has_link = bool(self.urls) or bool(self.hits["link_like"])
        self.has_phone = bool(self.hits["phone_ask"])
        self.sender_numeric = bool(sender and _PHONE_SENDER.match(re.sub(r"[\s\-()]", "", sender)))
        self.facets: List[str] = []
        self.official: Dict[str, Tuple[str, ...]] = {k: tuple(v[1]) + tuple(cfg.extra_official_domains.get(k, ())) for k, v in BRANDS.items()}
        self.claimed = [b for b, (p, _) in BRANDS.items() if p.search(self.t)]

    def near(self, a: str, b: str, window: int) -> bool:
        return any(_gap(x, y) <= window for x in self.hits[a] for y in self.hits[b])

    def any(self, name: str) -> bool:
        return bool(self.hits[name])

    def negated(self, v: Span) -> bool:
        for n in self.hits["neg_before"]:
            if 0 <= v[0] - n[1] <= 45:
                return True
        for n in self.hits["neg_after"]:
            if 0 <= n[0] - v[1] <= 40:
                return True
        return bool(_WITH_ANYONE.search(self.t[v[1]:v[1] + 50]))

    def sender_side(self, v: Span) -> bool:
        return bool(_SENDER_SIDE.search(self.t[max(0, v[0] - 30):v[0]]))

    def urgency_cues(self) -> int:
        return sum(1 for k in ("urg_now", "urg_deadline", "urg_consequence", "urg_act") if self.hits[k])

    def host_official(self, host: str, brand: str) -> bool:
        return any(host == d or host.endswith("." + d) for d in self.official.get(brand, ()))

    def host_is_gov(self, host: str) -> bool:
        return any(host == s or host.endswith("." + s) for s in GOV_SUFFIXES)

    def brand_in_host(self, host: str, brand: str) -> bool:
        token = _BRAND_HOST_TOKEN.get(brand)
        if not token:
            return False
        parts = [p for p in re.split(r"[.\-_]", host) if p]
        return any(p == token or (len(token) >= 4 and token in p) for p in parts)


Found = Tuple[str, C, float, str]   # code, category, strength, facet-note


def _otp(c: _Ctx) -> Optional[Found]:
    strong = weak = False
    for o in c.hits["otp"]:
        for v in c.hits["req_verb"]:
            if v[1] <= o[0] and o[0] - v[1] <= 30:
                if _BETWEEN_BLOCK.search(c.t[v[1]:o[0]]) or c.sender_side(v) or c.negated(v):
                    continue
                strong = True
            elif v[0] >= o[1] and v[0] - o[1] <= 40:
                if _AFTER_OK.match(c.t[v[1]:v[1] + 24]) and not c.negated(v) and not c.sender_side(v):
                    strong = True
        for v in c.hits["req_verb_thanglish"]:
            if _gap(v, o) <= 40 and not c.negated(v):
                strong = True
        for v in c.hits["weak_verb"]:
            if v[1] <= o[0] and o[0] - v[1] <= 20 and not c.negated(v) and (
                    c.any("role") or (c.has_link and (c.any("threat") or c.urgency_cues()))):
                weak = True
    if strong:
        s = c.cfg.otp_request + (0.08 if (c.any("role") or c.urgency_cues() or c.claimed or c.any("authority")) else 0.0)
        return "OTP_SHARING_REQUEST", C.OTP_SCAM, min(0.95, s), "otp_term+request_verb"
    if weak:
        return "OTP_SHARING_REQUEST", C.OTP_SCAM, c.cfg.otp_weak_request, "otp_term+weak_verb+role_or_link_with_pressure"
    if c.any("otp") and c.any("otp_code") and c.near("otp", "otp_code", 40) and c.has_link:
        return "OTP_CONTEXT_MISMATCH", C.OTP_SCAM, 0.35, "otp_delivery+link"
    return None


def _credential(c: _Ctx) -> Optional[Found]:
    best: Optional[Found] = None
    for name, strength, facet in (("secret", c.cfg.credential_secret, "secret_term+request_verb"),
                                  ("id_number", c.cfg.credential_id_number, "id_number+request_verb")):
        for s in c.hits[name]:
            for v in c.hits["cred_verb"]:
                near_before = v[1] <= s[0] and s[0] - v[1] <= 40
                near_after = v[0] >= s[1] and v[0] - s[1] <= 15 and _AFTER_OK.match(c.t[v[1]:v[1] + 24])
                if (near_before or near_after) and not c.negated(v) and not c.sender_side(v):
                    st = strength + (0.1 if name == "id_number" and (c.has_link or c.any("threat")) else 0.0)
                    if best is None or st > best[2]:
                        best = ("CREDENTIAL_REQUEST", C.PHISHING, min(0.95, st), facet)
    return best


def _kyc(c: _Ctx) -> Optional[Found]:
    subj = c.hits["subject"] + c.hits["kyc"]
    ok_threat = False
    for t in c.hits["threat"]:
        word = c.t[t[0]:t[1]]
        near_subject = any(_gap(t, s) <= 120 for s in subj)
        if not near_subject:
            continue
        if _EXPIRY.match(word) and not any(_gap(t, k) <= 60 for k in c.hits["kyc"]):
            continue  # "OTP expires in 5 minutes" is not an account threat
        if re.search(r"\bnot\s+$", c.t[max(0, t[0] - 8):t[0]]):
            continue
        ok_threat = True
        break
    if not ok_threat:
        return None
    channel = c.has_link or c.has_phone
    cta = c.any("cta")
    if cta and channel:
        s = c.cfg.kyc_with_channel + (0.05 if c.any("kyc") else 0) + (0.05 if c.urgency_cues() else 0)
        if c.any("apk"):
            s = max(s, 0.9)
    elif channel:
        s = 0.6
    elif cta and _ADDRESSED.search(c.t):
        s = c.cfg.kyc_cta_only
    else:
        return None  # threat + account words alone ("my account got blocked") is ordinary talk, not evidence
    # a real link on the claimed bank's own domain lowers it back below the floor (real banks do send KYC reminders)
    if c.claimed and c.urls and all(u.host and any(c.host_official(u.host, b) for b in c.claimed) for u in c.urls):
        s = min(s, c.cfg.kyc_base)
    return "KYC_ACCOUNT_THREAT", C.FINANCIAL_FRAUD, min(0.95, s), "account_threat+" + ("cta+channel" if cta and channel else "channel" if channel else "cta_only")


def _upi(c: _Ctx) -> Optional[Found]:
    bait = c.any("bait")
    best: Optional[Found] = None

    def keep(s: float, facet: str) -> None:
        nonlocal best
        if s <= 0:
            return  # a collect request / PIN prompt without any bait is an ordinary payment prompt
        if best is None or s > best[2]:
            best = ("UPI_COLLECT_REQUEST", C.FINANCIAL_FRAUD, s, facet)

    if c.any("collect") and c.any("approve"):
        keep(c.cfg.upi_with_bait if bait else c.cfg.upi_without_bait, "collect_request+approve" + ("+bait" if bait else ""))
    for p in c.hits["upi_pin"]:
        word = c.t[p[0]:p[1]]
        if word == "pin" and not any(_gap(p, u) <= 60 for u in c.hits["upi_ctx"]):
            continue
        for v in c.hits["cred_verb"] + c.hits["approve"]:
            if _gap(p, v) <= 40 and not c.negated(v) and not c.sender_side(v):
                keep(c.cfg.upi_with_bait if bait else c.cfg.upi_without_bait, "upi_pin+action" + ("+bait" if bait else ""))
    if _THANG_PIN.search(c.t) and c.any("upi_ctx"):
        keep(c.cfg.upi_with_bait if bait else c.cfg.upi_without_bait, "upi_pin_thanglish")
    if bait and c.any("upi_ctx") and any(not c.negated(q) for q in c.hits["qr"]):
        keep(0.8, "qr+bait")
    return best


def _payment(c: _Ctx) -> Optional[Found]:
    for f in c.hits["fee_type"]:
        for v in c.hits["pay_verb"]:
            if _gap(f, v) <= 50 and not c.negated(v):
                return "PAYMENT_REQUEST", C.FINANCIAL_FRAUD, min(0.9, c.cfg.payment_fee + (0.1 if c.urgency_cues() else 0)), "fee_type+pay_verb"
    return None


def _prize(c: _Ctx) -> Optional[Found]:
    if not c.any("prize") or not c.near("prize", "claim_cta", 80):
        return None
    if not (c.any("money") or c.has_link or c.any("fee_type") or c.has_phone):
        return None
    fee = c.any("fee_type") or c.near("claim_cta", "money", 40) and c.any("pay_verb")
    return "PRIZE_OR_LOTTERY", C.FINANCIAL_FRAUD, c.cfg.prize_with_fee if fee else c.cfg.prize_claim, "prize+claim+channel"


def _delivery(c: _Ctx) -> Optional[Found]:
    if not (c.any("parcel") and c.near("parcel", "parcel_issue", 80)):
        return None
    pays = c.any("fee_type") or (c.any("money") and c.any("pay_verb"))
    if pays:
        return "DELIVERY_FEE_SCAM", C.PHISHING, c.cfg.delivery_fee, "parcel_issue+fee"
    if c.has_link:
        return "DELIVERY_FEE_SCAM", C.PHISHING, c.cfg.delivery_link_only, "parcel_issue+link"
    return None


def _government(c: _Ctx) -> Optional[Found]:
    if not c.any("authority"):
        return None
    if _AWARENESS.search(c.t) and not c.has_link and not c.has_phone:
        return None
    pressure = c.any("urg_consequence") or c.any("threat") or c.any("refund_bait") or c.any("fee_type")
    action = c.any("cta") and (c.has_link or c.has_phone)
    if c.any("digital_arrest") and (pressure or action):
        return "GOVERNMENT_IMPERSONATION", C.IMPERSONATION, 0.9, "digital_arrest+pressure"
    if not (pressure and (action or c.any("urg_consequence") or c.any("threat"))):
        return None
    gov_urls = [u for u in c.urls if u.host]
    bad_link = bool(gov_urls) and not all(c.host_is_gov(u.host) for u in gov_urls)
    return "GOVERNMENT_IMPERSONATION", C.IMPERSONATION, c.cfg.gov_with_bad_link if (bad_link or c.has_phone) else c.cfg.gov_threat, "authority+pressure"


def _bank_impersonation(c: _Ctx, risk_codes: Iterable[str]) -> Optional[Found]:
    if not c.claimed:
        return None
    risky = bool(set(risk_codes) & {"OTP_SHARING_REQUEST", "KYC_ACCOUNT_THREAT", "UPI_COLLECT_REQUEST", "CREDENTIAL_REQUEST"})
    context = risky or c.any("cta") or c.any("threat")
    if not context:
        return None
    hosts = [u for u in c.urls if u.host]
    if hosts:
        if any(any(c.host_official(u.host, b) for b in c.claimed) for u in hosts):
            return None  # at least one link is on the claimed brand's own domain
        if any(c.brand_in_host(u.host, b) for u in hosts for b in c.claimed):
            return "BANK_IMPERSONATION", C.IMPERSONATION, c.cfg.bank_imp_lookalike, "brand_claim+lookalike_host"
        if all(u.is_shortener for u in hosts):
            return "BANK_IMPERSONATION", C.IMPERSONATION, 0.6, "brand_claim+shortened_link"
        return "BANK_IMPERSONATION", C.IMPERSONATION, c.cfg.bank_imp_mismatch, "brand_claim+foreign_domain"
    if risky:
        return "BANK_IMPERSONATION", C.IMPERSONATION, c.cfg.bank_imp_no_link, "brand_claim+risky_request"
    return None


def _sender(c: _Ctx, risky: bool) -> Optional[Found]:
    if c.claimed and c.sender_numeric:
        return "SENDER_MISMATCH", C.IMPERSONATION, 0.5 if risky else 0.3, "brand_claim+numeric_sender"
    return None


def _urgency(c: _Ctx, risky: bool) -> Optional[Found]:
    cues = c.urgency_cues()
    if risky and cues >= 1:
        return "URGENCY_PRESSURE", C.PHISHING, min(0.7, 0.35 + 0.1 * cues), f"urgency_cues={cues}+risky_context"
    if cues >= 2:
        return "URGENCY_PRESSURE", C.PHISHING, c.cfg.urgency_alone_cap, f"urgency_cues={cues}"
    return None


def _spam(c: _Ctx) -> Optional[Found]:
    kinds = sum(1 for k in ("promo_offer", "promo_free", "promo_optout") if c.hits[k])
    if kinds >= 3:
        return "SPAM_PROMOTION", C.SPAM, 0.4, "promo_cues=3"
    if kinds == 2:
        return "SPAM_PROMOTION", C.SPAM, 0.25, "promo_cues=2"
    return None


def _links(c: _Ctx, risky: bool) -> List[Found]:
    out: List[Found] = []
    if any(u.is_shortener for u in c.urls):
        out.append(("SHORTENED_LINK", C.PHISHING, 0.4 if risky else 0.2, "shortener"))
    if any(u.is_ip or UrlFlag.IP_HOST in u.flags or UrlFlag.OBFUSCATED_IP in u.flags for u in c.urls):
        out.append(("IP_ADDRESS_LINK", C.PHISHING, 0.55, "ip_host"))
    for u in c.urls:
        if not u.host:
            continue
        reason = None
        if UrlFlag.MIXED_SCRIPT_HOST in u.flags:
            reason = ("mixed_script_host", 0.6)
        elif UrlFlag.HAS_USERINFO in u.flags:
            reason = ("userinfo_trick", 0.5)
        else:
            for b in BRANDS:
                if c.brand_in_host(u.host, b) and not c.host_official(u.host, b) and (
                        b in c.claimed or any(w in u.host for w in _SCAMMY_HOST_WORDS)):
                    reason = ("brand_in_foreign_host", 0.8)
                    break
        if reason:
            out.append(("LOOKALIKE_LINK", C.PHISHING, reason[1], reason[0]))
            break
    return out


class MessageRuleAnalyzer:
    def __init__(self, config: Optional[RuleConfig] = None) -> None:
        self.cfg = config or RuleConfig()

    def analyze(self, text: str, *, urls: Sequence[Union[UrlResult, ProcessedUrl]] = (), sender: Optional[str] = None) -> MessageAnalysis:
        """``text`` is analysed in memory only. ``urls`` are Step 3 results (safe objects). ``sender`` is used only for a
        numeric-vs-brand comparison and is never stored or logged."""
        if not isinstance(text, str):
            return self._fail(V.ERROR, "invalid_input")
        norm = normalize(text, self.cfg.max_chars)
        if not norm.text:
            return self._fail(V.UNKNOWN, "empty_input")
        safe_urls = [u.result if isinstance(u, ProcessedUrl) else u for u in urls if isinstance(u, (UrlResult, ProcessedUrl))]
        c = _Ctx(norm, safe_urls, sender, self.cfg)
        en = set(self.cfg.enabled_rules)
        found: Dict[str, Found] = {}

        def add(f: Optional[Found]) -> None:
            if f is not None and (f[0] not in found or f[2] > found[f[0]][2]):
                found[f[0]] = f

        if "otp" in en: add(_otp(c))
        if "credential" in en: add(_credential(c))
        if "kyc" in en: add(_kyc(c))
        if "upi" in en: add(_upi(c))
        if "payment" in en: add(_payment(c))
        if "prize" in en: add(_prize(c))
        if "delivery" in en: add(_delivery(c))
        if "government" in en: add(_government(c))
        core = {"OTP_SHARING_REQUEST", "KYC_ACCOUNT_THREAT", "UPI_COLLECT_REQUEST", "CREDENTIAL_REQUEST"}
        risky_codes = [k for k, f in found.items() if f[2] >= 0.5]
        if "bank_impersonation" in en: add(_bank_impersonation(c, [k for k in risky_codes if k in core]))
        risky = bool(risky_codes)
        if "sender" in en: add(_sender(c, risky))
        if "links" in en:
            for f in _links(c, risky):
                add(f)
        risky = risky or any(f[2] >= 0.5 for f in found.values())
        if "urgency" in en: add(_urgency(c, risky))
        if "spam" in en: add(_spam(c))

        signals: List[Signal] = []
        facets: List[str] = []
        for code, cat, strength, facet in sorted(found.values(), key=lambda f: -f[2]):
            strength = round(strength * float(self.cfg.strength_scale.get(code, 1.0)), 4)
            if strength <= 0:
                continue
            signals.append(Signal(source=SignalSource.MESSAGE_RULES, category=cat, code=code, strength=strength, note=facet[:200]))
            facets.append(f"{code}:{facet}")
        log.debug("message rules analysed matched=%d truncated=%s", len(signals), norm.truncated)  # counts only, never text
        return MessageAnalysis(tuple(signals), self._status(signals, norm), tuple(facets), norm.truncated, norm.obfuscated)

    # ---- status: be honest about what could not be read -------------------------------------------------
    def _status(self, signals: List[Signal], n: Normalized) -> ProviderStatus:
        if signals:
            top = max(s.strength for s in signals)
            return ProviderStatus(provider=SignalSource.MESSAGE_RULES, verdict=V.LISTED if top >= 0.5 else V.SUSPICIOUS,
                                  detail="rules_matched" + ("_truncated" if n.truncated else ""))
        if n.other_share > 0.5:
            return ProviderStatus(provider=SignalSource.MESSAGE_RULES, verdict=V.UNKNOWN, detail="unsupported_language")
        if n.tamil_share > 0.3:
            return ProviderStatus(provider=SignalSource.MESSAGE_RULES, verdict=V.UNKNOWN, detail="partial_language_coverage")
        return ProviderStatus(provider=SignalSource.MESSAGE_RULES, verdict=V.NOT_LISTED,
                              detail="no_rule_matched" + ("_truncated" if n.truncated else ""))

    def _fail(self, verdict: V, detail: str) -> MessageAnalysis:
        return MessageAnalysis((), ProviderStatus(provider=SignalSource.MESSAGE_RULES, verdict=verdict, detail=detail))
