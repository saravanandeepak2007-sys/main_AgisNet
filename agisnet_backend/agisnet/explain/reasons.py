"""Reason-code catalogue: code -> plain-English title, explanation and recommended action.

Texts are static. They never echo message content, URLs or numbers, so they cannot leak user data.
Wording rule: never say a message is "safe". Absence of evidence is reported as "no threat found by the checks that ran".
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional

from ..contracts import RiskCategory as C
from ..contracts import Severity as S


@dataclass(frozen=True)
class ReasonInfo:
    severity: S
    title: str
    message: str
    action: Optional[str] = None
    category: Optional[C] = None


def _r(sev, title, msg, action=None, cat=None) -> ReasonInfo:
    return ReasonInfo(sev, title, msg, action, cat)


CATALOG: Dict[str, ReasonInfo] = {
    # ---- threat-intelligence evidence ----
    "WEB_RISK_LISTED": _r(S.RISK, "Link flagged by Google", "Google's Web Risk list flags this link as dangerous (for example phishing or malware).", "Do not open the link.", C.MALICIOUS_URL),
    "SAFE_BROWSING_LISTED": _r(S.RISK, "Link flagged by Google Safe Browsing", "Google Safe Browsing reported a threat-list match for this link. External threat information can be stale or inaccurate.", "Do not open the link.", C.MALICIOUS_URL),
    "GEMINI_MEDIUM_RISK": _r(S.WARNING, "AI found possible scam signs", "Gemini's advisory analysis found possible scam indicators. AI results can be wrong and are not a verified threat finding.", "Verify the message through an official channel.", C.PHISHING),
    "GEMINI_HIGH_RISK": _r(S.WARNING, "AI flagged possible fraud signs", "Gemini's advisory analysis found strong fraud indicators. AI results can be wrong and are not a verified threat finding.", "Verify the message through an official channel.", C.PHISHING),
    "URLHAUS_LISTED": _r(S.RISK, "Link on a malware blocklist", "The link appears on URLhaus, a database of web addresses used to spread malware.", "Do not open the link.", C.MALICIOUS_URL),
    "VT_MULTI_ENGINE_FLAGGED": _r(S.RISK, "Link flagged by security engines", "Several independent security engines on VirusTotal flag this link as harmful.", "Do not open the link.", C.MALICIOUS_URL),
    "VT_FEW_ENGINES_FLAGGED": _r(S.WARNING, "Link flagged by a few engines", "A small number of security engines flag this link. This can be a real threat or a false alarm.", "Avoid the link unless you are sure who sent it.", C.MALICIOUS_URL),
    "URLSCAN_MALICIOUS": _r(S.RISK, "Link behaves like a phishing page", "A scan of the web page found signs of a phishing or malicious page.", "Do not open the link or enter any details.", C.PHISHING),
    "URL_ML_SUSPICIOUS": _r(S.WARNING, "Link looks unusual", "The shape of the link resembles known scam links. This automatic check is weak evidence on its own.", "Check the sender before opening the link.", C.PHISHING),
    # ---- message rules ----
    "OTP_SHARING_REQUEST": _r(S.RISK, "Asks you to share an OTP", "The message asks you to share or read out a one-time password. Genuine banks and services never ask for this.", "Never share an OTP with anyone.", C.OTP_SCAM),
    "OTP_CONTEXT_MISMATCH": _r(S.WARNING, "Unexpected OTP message", "The message mentions a one-time password you may not have requested.", "If you did not request it, ignore it and do not share the code.", C.OTP_SCAM),
    "URGENCY_PRESSURE": _r(S.WARNING, "Pressure to act quickly", "The message uses urgency or threats (for example 'within 24 hours') to rush you.", "Slow down and verify through the official app or website.", C.PHISHING),
    "BANK_IMPERSONATION": _r(S.RISK, "Pretends to be a bank", "The message appears to come from a bank but shows signs it is not genuine.", "Contact your bank using the number on your card or official app.", C.IMPERSONATION),
    "GOVERNMENT_IMPERSONATION": _r(S.RISK, "Pretends to be an authority", "The message appears to come from a government body or tax authority.", "Verify through the official website, not through this message.", C.IMPERSONATION),
    "KYC_ACCOUNT_THREAT": _r(S.RISK, "Threatens account block or KYC expiry", "The message claims your account will be blocked unless you update KYC or details through a link.", "Check your account only through the official app.", C.FINANCIAL_FRAUD),
    "UPI_COLLECT_REQUEST": _r(S.RISK, "Asks for a payment approval", "The message pushes you to approve a collect request or enter a UPI PIN to 'receive' money.", "You never need a PIN to receive money. Do not approve.", C.FINANCIAL_FRAUD),
    "PAYMENT_REQUEST": _r(S.WARNING, "Asks for a payment", "The message asks you to pay money or a fee.", "Do not pay until you have verified the request independently.", C.FINANCIAL_FRAUD),
    "PRIZE_OR_LOTTERY": _r(S.WARNING, "Prize or reward claim", "The message says you have won something or are owed a refund.", "Real prizes do not require you to pay or click.", C.FINANCIAL_FRAUD),
    "DELIVERY_FEE_SCAM": _r(S.WARNING, "Delivery fee request", "The message claims a parcel is held and asks for a small fee or details.", "Track parcels only on the courier's official app or site.", C.PHISHING),
    "CREDENTIAL_REQUEST": _r(S.RISK, "Asks for passwords or card details", "The message asks for a password, PIN, card number or similar private detail.", "Never share passwords, PINs or card details.", C.PHISHING),
    "SHORTENED_LINK": _r(S.WARNING, "Shortened link hides the destination", "The link is shortened, so you cannot see where it leads.", "Avoid shortened links from unknown senders.", C.PHISHING),
    "IP_ADDRESS_LINK": _r(S.WARNING, "Link uses a raw IP address", "The link points to a numeric address instead of a normal website name, which genuine services rarely do.", "Do not open it unless you are sure who sent it.", C.PHISHING),
    "LOOKALIKE_LINK": _r(S.RISK, "Link imitates a known name", "The link's web address looks like a trusted brand or mixes look-alike characters, but it is not that brand's own site.", "Do not open it. Go to the official app or website yourself.", C.PHISHING),
    "LINKS_NOT_CHECKED": _r(S.WARNING, "Some links were not checked", "The message contains more links than can be checked at once, so only some were looked up.", "Do not open links in this message unless you are sure who sent it.", C.PHISHING),
    "SENDER_MISMATCH": _r(S.WARNING, "Sender does not match the claim", "The sender ID or address does not match the organisation the message claims to be from.", "Treat the sender as unverified.", C.IMPERSONATION),
    "SPAM_PROMOTION": _r(S.INFO, "Looks like promotional spam", "The message looks like unsolicited advertising.", "Block the sender if unwanted.", C.SPAM),
    # ---- engine / coverage notes (not evidence of a threat) ----
    "PROVIDER_TIMEOUT": _r(S.WARNING, "A check timed out", "One security check did not answer in time, so it could not help. This is not a clean result."),
    "PROVIDER_ERROR": _r(S.WARNING, "A check failed", "One security check returned an error, so it could not help. This is not a clean result."),
    "PROVIDER_RATE_LIMITED": _r(S.WARNING, "A check was rate limited", "One security check was temporarily unavailable. This is not a clean result."),
    "PROVIDER_UNAVAILABLE": _r(S.WARNING, "A check was unavailable", "One security check could not be reached. This is not a clean result."),
    "PROVIDER_NOT_CONFIGURED": _r(S.INFO, "A check is not set up", "One security check is not configured on this server, so it was not used."),
    "PROVIDER_UNKNOWN": _r(S.WARNING, "A check gave no clear answer", "One security check could not decide. This is not a clean result."),
    "PROVIDER_SKIPPED_PRIVACY": _r(S.INFO, "A check was skipped to protect privacy", "The link looks private, so it was not sent to a public scanning service."),
    "URL_UNVERIFIED": _r(S.WARNING, "Link could not be verified", "The message contains a link but none of the link-reputation checks could answer.", "Treat the link with caution until it can be checked."),
    "LOW_COVERAGE": _r(S.WARNING, "Only some checks completed", "Fewer checks than normal completed, so this result is less certain."),
    "CONFLICTING_EVIDENCE": _r(S.WARNING, "Checks disagree", "Some checks found warning signs while another check found nothing harmful. The warning signs still count."),
    "ML_EVIDENCE_CAPPED": _r(S.INFO, "Automatic link check limited", "The automatic link-shape check can only add a limited amount of risk by itself."),
    "INCONSISTENT_INPUT": _r(S.INFO, "Some evidence was ignored", "Some evidence was inconsistent with its source's status and was ignored."),
    "NO_THREAT_FOUND_LIMITED": _r(S.INFO, "No threat found by the checks that ran", "This is not a guarantee of safety. Stay careful with unexpected messages."),
    "UNKNOWN_REASON_CODE": _r(S.INFO, "Additional warning sign", "An additional warning sign was detected."),
}

FAILURE_CODES: Dict[str, str] = {
    "timeout": "PROVIDER_TIMEOUT",
    "error": "PROVIDER_ERROR",
    "rate_limited": "PROVIDER_RATE_LIMITED",
    "unavailable": "PROVIDER_UNAVAILABLE",
    "not_configured": "PROVIDER_NOT_CONFIGURED",
    "unknown": "PROVIDER_UNKNOWN",
    "skipped_privacy": "PROVIDER_SKIPPED_PRIVACY",
}

GENERAL_ACTIONS = {
    "low": [
        "No threat was found by the checks that ran, but this is not a guarantee. Be careful with unexpected requests.",
    ],
    "medium": [
        "Do not click links or share any details until you have verified the sender through an official channel.",
    ],
    "high": [
        "Do not click links, reply, or share any codes or details. Delete or report the message.",
        "If you already acted on it, contact your bank immediately and change affected passwords.",
    ],
}


def lookup(code: str) -> ReasonInfo:
    return CATALOG.get(code) or CATALOG["UNKNOWN_REASON_CODE"]
