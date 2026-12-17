"""Pattern lexicon (English + a STARTER set of Tamil-English 'Thanglish' and a few Tamil-script phrases).

Not exhaustive and not a claim of multilingual coverage. All patterns run on lower-cased, whitespace-collapsed text and are
simple alternations (no nested quantifiers) so matching stays linear. Edit/extend here; rules live in rules.py.
"""
from __future__ import annotations

import re
from typing import Dict, Tuple

_L = r"(?<![a-z0-9])"   # not preceded by an ASCII letter/digit
_R = r"(?![a-z0-9])"


def _c(p: str) -> "re.Pattern[str]":
    return re.compile(p)


CONCEPTS: Dict[str, "re.Pattern[str]"] = {
    # ---- OTP and secrets -------------------------------------------------------------------------------
    "otp": _c(_L + r"(?:[o0][\s.\-]?t[\s.\-]?p|one[\s\-]?time[\s\-]?(?:password|pin|code|passcode)|"
              r"(?:verification|security|confirmation|authentication)[\s\-]?code|(?:4|6|four|six)[\s\-]?digit[\s\-]?(?:code|pin|number|otp))" + _R
              + r"|ஓடிபி|ஒடிபி"),
    "req_verb": _c(_L + r"(?:share|send|tell|give|provide|forward|dictate|disclose|read\s?out|reply\s?with|whatsapp|spell|say)" + _R),
    "weak_verb": _c(_L + r"(?:enter|submit|type|confirm|verify|fill)" + _R),
    "req_verb_thanglish": _c(_L + r"(?:(?:share|send)\s?pann?(?:u)?(?:nga|ngal)|anup+(?:u)?(?:nga|ngal)|sol+(?:u)?(?:nga|ngal)|k[uo]d(?:u)?nga|tharunga)" + _R
                             + r"|பகிரவும்|பகிருங்கள்|சொல்லுங்கள்|அனுப்புங்கள்|அனுப்பவும்"),
    "neg_before": _c(_L + r"(?:do\s?n[o']?t|don'?t|dont|never(?:\s?ever)?|not\s+to|no\s?one|nobody|anyone|someone|avoid|should\s?n[o']?t|"
                     r"should\s+not|cannot|can'?t|won'?t|will\s+not|ignore|if\s+(?:any|some)\s?one|if\s+caller|never\s+ask|not\s+ask)" + _R),
    "neg_after": _c(_L + r"(?:sol+athinga|sol+atheenga|pann?(?:a)?th(?:i|ee)nga|k[uo]dukkath(?:i|ee)nga|anupp?ath(?:i|ee)nga|v(?:e)?nd(?:a)?am)" + _R
                    + r"|பகிராதீர்கள்|சொல்லாதீர்கள்|வேண்டாம்"),
    "sender_side": _c(_L + r"(?:we|i|will|shall|has|have|had|been|being|is|are|was|were)\s+(?:\w+\s+){0,2}$"),
    "secret": _c(_L + r"(?:password|passcode|cvv|cvc|card\s?number|atm\s?pin|debit\s?card\s?pin|net\s?banking\s?(?:id|password|pin|details)|"
                 r"login\s?(?:id|details|credentials)|mpin|card\s?expiry|expiry\s?date|secret\s?(?:code|question))" + _R),
    "id_number": _c(_L + r"(?:pan\s?(?:card\s?)?number|aadhaa?r\s?(?:card\s?)?number|pan\s?details|aadhaa?r\s?details)" + _R),
    "cred_verb": _c(_L + r"(?:share|send|enter|provide|submit|confirm|give|update|reply|tell|verify|type|fill|forward)" + _R),
    # ---- account / KYC threats -------------------------------------------------------------------------
    "subject": _c(_L + r"(?:account|a/c|acct|bank|card|credit\s?card|debit\s?card|wallet|net\s?banking|internet\s?banking|sim|pan|aadhaa?r|demat|"
                  r"upi|fastag|policy|insurance)" + _R + r"|கணக்கு"),
    "kyc": _c(_L + r"(?:kyc|re[\s\-]?kyc|e[\s\-]?kyc|know\s+your\s+customer|pan[\s\-]?aadhaa?r\s?link\w*)" + _R + r"|கேஒய்சி"),
    "threat": _c(_L + r"(?:block(?:ed)?|suspend(?:ed)?|suspension|frozen|freez(?:e|ed)|deactivat(?:e|ed|ion)|disabled?|clos(?:e|ed|ure)|restrict(?:ed|ion)|"
                 r"locked?|terminat(?:e|ed|ion)|barred|expire[ds]?|expiry|cancel(?:l)?ed|disconnect(?:ed|ion)?|penalt(?:y|ies)|legal\s?action)" + _R
                 + r"|block\s?(?:aagum|aagidum|aayidum|aagividum)|nirutha?ppadum|முடக்கப்படும்|தடுக்கப்படும்|நிறுத்தப்படும்"),
    "cta": _c(_L + r"(?:update|updat\w+|verify|re[\s\-]?verify|click|tap|open|visit|log\s?in|login|sign\s?in|complete|submit|call|contact|"
              r"re[\s\-]?activate|reactivate|confirm|download|install|renew|validate|upload|link|apply)" + _R
              + r"|(?:update|click|verify|confirm)\s?pann?(?:u)?(?:nga|ngal)|(?:update|click|verify)\s?seiy\w*|கிளிக்\s?செய்|புதுப்பிக்க"),
    "apk": _c(r"\.apk\b|\b(?:anydesk|teamviewer|quicksupport|rustdesk)\b|install\s+(?:the\s+)?(?:app|application)"),
    "phone_ask": _c(_L + r"(?:call|contact|whatsapp|dial|ring)" + _R + r"[^.!?]{0,40}?(?:\+?91[\s\-]?)?[6-9]\d{4}[\s\-]?\d{5}|"
                    r"1800[\s\-]?\d{3}[\s\-]?\d{3,4}"),
    # ---- UPI / payments --------------------------------------------------------------------------------
    "collect": _c(_L + r"(?:collect\s?request|payment\s?request|request\s?money|money\s?request|pay\s?request|mandate\s?request)" + _R),
    "upi_pin": _c(_L + r"(?:upi\s?pin|mpin|upi\s?password)" + _R + r"|(?<![a-z0-9])pin(?![a-z0-9])"),
    "upi_ctx": _c(_L + r"(?:upi|phonepe|gpay|google\s?pay|paytm|bhim|collect\s?request)" + _R),
    "approve": _c(_L + r"(?:approve|accept|authori[sz]e|authori[sz]ation|enter\s+(?:your\s+)?(?:upi\s+)?pin|scan\s+(?:the\s+|this\s+)?qr)" + _R),
    "qr": _c(_L + r"(?:scan\s+(?:the\s+|this\s+)?qr(?:\s?code)?|qr\s?code)" + _R),
    "bait": _c(_L + r"(?:receive|refund(?:ed)?|cash\s?back|credited|reward|prize|claim|reversal|money\s?back|won(?!['’]?t)|lottery|bonus|"
               r"get\s+(?:rs\.?|inr|₹)\s?\d+)" + _R),
    "fee_type": _c(_L + r"(?:registration|processing|customs?|clearance|delivery|release|claim|verification|insurance|tax|gst|refundable|"
                   r"security\s?deposit|advance|token|redelivery|handling|service|shipping)\s?(?:fee|fees|charges?|amount|payment|deposit)" + _R),
    "pay_verb": _c(_L + r"(?:pay|send|transfer|deposit|remit|paid)" + _R),
    "money": _c(r"(?:₹|rs\.?|inr)\s?\d[\d,]*|\b\d[\d,]*\s?(?:rs|rupees|inr)\b"),
    "prize": _c(_L + r"(?:won(?!['’]?t)|winner|lucky\s?(?:draw|winner|customer|user)|lottery|jackpot|bumper\s?prize|you\s+(?:have\s+been\s+)?selected|"
                r"kbc)" + _R + r"|parisu\s?vendr\w*"),
    "claim_cta": _c(_L + r"(?:claim|collect|redeem|click|call|whatsapp|pay|register|link)" + _R),
    "parcel": _c(_L + r"(?:parcel|package|courier|consignment|shipment|delivery|india\s?post|dtdc|bluedart|blue\s?dart|fedex|dhl|delhivery|ecom\s?express)" + _R),
    "parcel_issue": _c(_L + r"(?:held|on\s+hold|pending|failed|undelivered|incomplete|incorrect|invalid|not\s+found|reschedule|redeliver\w*|returned|customs)" + _R),
    "link_word": _c(_L + r"(?:link|url|website|portal|site)" + _R),
    # ---- urgency ---------------------------------------------------------------------------------------
    "urg_now": _c(_L + r"(?:immediately|urgent(?:ly)?|asap|right\s+now|at\s+once|without\s+delay|udane|ippove|ippavae|udanadiya)" + _R + r"|உடனடியாக"),
    "urg_deadline": _c(_L + r"(?:within\s+\d+\s*(?:hours?|hrs?|mins?|minutes?|days?)|before\s+(?:midnight|today|tonight)|today\s+(?:only|itself)|"
                       r"by\s+(?:today|tonight)|expires?\s+(?:today|soon|in)|last\s+(?:day|chance|date|reminder|warning)|"
                       r"final\s+(?:notice|warning|reminder|call)|limited\s+time)" + _R),
    "urg_consequence": _c(_L + r"(?:or\s+else|failing\s+which|otherwise|non[\s\-]?compliance|will\s+lead\s+to|legal\s+action|fir|arrest(?:ed)?|"
                          r"penalt(?:y|ies)|case\s+(?:will\s+be\s+)?(?:registered|filed)|account\s+(?:will\s+be\s+)?(?:blocked|closed)|disconnect(?:ed|ion))" + _R),
    "urg_act": _c(_L + r"(?:act\s+now|don'?t\s+delay|do\s+not\s+delay|hurry|do\s+not\s+ignore|call\s+(?:us\s+)?now|respond\s+now)" + _R),
    # ---- authorities -----------------------------------------------------------------------------------
    "authority": _c(_L + r"(?:rbi|reserve\s+bank|income\s?tax|it\s+department|uidai|epfo|epf\s+office|trai|cbi|enforcement\s+directorate|customs|"
                    r"cyber\s?crime|narcotics|supreme\s+court|high\s+court|government\s+of\s+india|govt\.?\s+of\s+india|ministry|"
                    r"police|mumbai\s+police|digital\s+arrest)" + _R),
    "digital_arrest": _c(_L + r"digital\s+arrest" + _R),
    "refund_bait": _c(_L + r"(?:refund|rebate|reimbursement|unclaimed|reversal)" + _R),
    # ---- promotions ------------------------------------------------------------------------------------
    "promo_offer": _c(_L + r"(?:offers?|discount|sale|cash\s?back|coupon|voucher|deal|exclusive|pre[\s\-]?approved|gift|recharge)" + _R + r"|\d+\s?%\s?off"),
    "promo_free": _c(_L + r"(?:free|limited\s+period|buy\s+now|shop\s+now|order\s+now|book\s+now|loan\s+offer|lowest\s+interest)" + _R),
    "promo_optout": _c(_L + r"(?:unsubscribe|opt[\s\-]?out|reply\s+stop|stop\s+to\s+\d+|t\s?&\s?c|terms\s+apply|dnd)" + _R),
    # ---- generic ---------------------------------------------------------------------------------------
    "role": _c(_L + r"(?:executive|agent|officer|customer\s?care|caller|representative|support\s+team|manager|official)" + _R),
    "link_like": _c(r"https?://|www\.|(?<![a-z0-9@.])[a-z0-9\-]{2,}\.(?:com|in|co\.in|net|org|xyz|top|info|club|online|site|link|ly|live|vip|icu|cc|app)(?:/|\b)"),
    "otp_code": _c(r"(?<!\d)\d{4,8}(?!\d)"),
}

# Brand -> (claim regex, official registrable domains). PARTIAL, hand-written, to be reviewed before production use.
BRANDS: Dict[str, Tuple["re.Pattern[str]", Tuple[str, ...]]] = {
    "sbi": (_c(_L + r"(?:sbi|state\s+bank\s+of\s+india|yono)" + _R), ("sbi.co.in", "onlinesbi.sbi", "sbicard.com", "sbi.bank.in")),
    "hdfc": (_c(_L + r"hdfc" + _R), ("hdfcbank.com", "hdfc.com", "hdfcbank.bank.in")),
    "icici": (_c(_L + r"icici" + _R), ("icicibank.com", "icici.com")),
    "axis": (_c(_L + r"axis\s?bank" + _R), ("axisbank.com", "axis.bank.in")),
    "kotak": (_c(_L + r"kotak" + _R), ("kotak.com", "kotakbank.com")),
    "pnb": (_c(_L + r"(?:pnb|punjab\s+national\s+bank)" + _R), ("pnbindia.in", "netpnb.com")),
    "bob": (_c(_L + r"(?:bank\s+of\s+baroda|bobcard)" + _R), ("bankofbaroda.in", "bankofbaroda.com")),
    "canara": (_c(_L + r"canara" + _R), ("canarabank.com", "canarabank.in")),
    "union": (_c(_L + r"union\s+bank" + _R), ("unionbankofindia.co.in",)),
    "indianbank": (_c(_L + r"indian\s+bank" + _R), ("indianbank.in", "indianbank.net.in")),
    "iob": (_c(_L + r"(?:iob|indian\s+overseas\s+bank)" + _R), ("iob.in",)),
    "yes": (_c(_L + r"yes\s+bank" + _R), ("yesbank.in",)),
    "idfc": (_c(_L + r"idfc" + _R), ("idfcfirstbank.com",)),
    "indusind": (_c(_L + r"indusind" + _R), ("indusind.com",)),
    "kvb": (_c(_L + r"(?:kvb|karur\s+vysya)" + _R), ("kvb.co.in", "kvb.bank.in")),
    "tmb": (_c(_L + r"(?:tmb|tamilnad\s+mercantile)" + _R), ("tmb.in",)),
    "cub": (_c(_L + r"city\s+union\s+bank" + _R), ("cityunionbank.com",)),
    "paytm": (_c(_L + r"paytm" + _R), ("paytm.com", "paytmbank.com")),
    "phonepe": (_c(_L + r"phonepe" + _R), ("phonepe.com",)),
    "gpay": (_c(_L + r"(?:gpay|google\s?pay)" + _R), ("pay.google.com", "google.com")),
    "npci": (_c(_L + r"(?:npci|bhim)" + _R), ("npci.org.in", "bhimupi.org.in")),
    "amazon": (_c(_L + r"amazon" + _R), ("amazon.in", "amazon.com", "amzn.in", "amzn.to", "a.co")),
    "flipkart": (_c(_L + r"flipkart" + _R), ("flipkart.com", "fkrt.it")),
}
GOV_SUFFIXES: Tuple[str, ...] = ("gov.in", "nic.in")
BANK_BRANDS = frozenset(BRANDS)
