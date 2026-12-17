"""Detectors for sensitive values / parameter names. Used only to decide what to MASK; values are never stored."""
from __future__ import annotations

import math
import re
from typing import Optional

from .constants import SENSITIVE_WORDS, TRACKING_PARAMS, TRACKING_PREFIXES
from .models import RedactionKind as K

EMAIL_RE = re.compile(r"^[^@\s/]{1,64}@[^@\s/]+\.[^@\s/]{2,}$")
EMAIL_ANY = re.compile(r"[^@\s/=&?]{1,64}@[^@\s/=&?]+\.[A-Za-z]{2,}")
JWT_RE = re.compile(r"^eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*$")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
HEX_RE = re.compile(r"^[0-9a-fA-F]{24,}$")
PAN_RE = re.compile(r"^[A-Za-z]{5}\d{4}[A-Za-z]$")
TOKEN_CHARS = re.compile(r"^[A-Za-z0-9_\-+/=.~]{20,}$")
NUMERIC_RE = re.compile(r"^\+?\d[\d\s().-]*$")
DATE_RE = re.compile(r"^(?:\d{4}[-/.]\d{1,2}[-/.]\d{1,2}|\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4})$")
_WORD_SPLIT = re.compile(r"[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])")

_NAME_KIND = {
    "otp": K.OTP, "card": K.CARD, "email": K.EMAIL, "phone": K.PHONE, "token": K.TOKEN, "secret": K.SECRET,
    "identifier": K.IDENTIFIER,
}


def name_words(name: str):
    return [w.lower() for w in _WORD_SPLIT.split(name) if w]


def sensitive_name_kind(name: str) -> Optional[K]:
    """Kind implied by a parameter NAME, or None. Whole-word match only, so 'author' or 'keyword' are not hits."""
    words = name_words(name)
    joined = "".join(words)
    cands = words + ([joined] if len(words) > 1 else [])
    for w in cands:
        k = SENSITIVE_WORDS.get(w)
        if k:
            return _NAME_KIND[k]
    return None


def is_tracking_name(name: str) -> bool:
    n = name.lower()
    return n in TRACKING_PARAMS or n.startswith(TRACKING_PREFIXES)


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _luhn(d: str) -> bool:
    tot, alt = 0, False
    for ch in reversed(d):
        x = int(ch)
        if alt:
            x *= 2
            if x > 9:
                x -= 9
        tot += x
        alt = not alt
    return tot % 10 == 0


def _looks_like_token(v: str, *, min_len: int) -> bool:
    if JWT_RE.match(v) or UUID_RE.match(v) or HEX_RE.match(v):
        return True
    if len(v) < min_len or not TOKEN_CHARS.match(v):
        return False
    if len(re.findall(r"[-_]", v)) >= 3:  # slug-like ("how-to-reset-your-password")
        return False
    alnum = re.sub(r"[^A-Za-z0-9]", "", v)
    has_l, has_d = bool(re.search(r"[A-Za-z]", alnum)), bool(re.search(r"\d", alnum))
    return has_l and has_d and _entropy(alnum) >= 3.3


def classify_value(v: str, *, in_path: bool = False) -> Optional[K]:
    """Kind of sensitive data the (already decoded) value looks like, or None."""
    v = v.strip()
    if not v:
        return None
    if EMAIL_RE.match(v) or EMAIL_ANY.search(v):
        return K.EMAIL
    if DATE_RE.match(v):
        return None
    if NUMERIC_RE.match(v):
        digits = re.sub(r"\D", "", v)
        n = len(digits)
        if 13 <= n <= 19 and _luhn(digits):
            return K.CARD
        if 10 <= n <= 15:
            return K.PHONE
        floor = 10 if in_path else 6
        if floor <= n <= 19:
            return K.NUMERIC_ID
        return None
    if PAN_RE.match(v):
        return K.IDENTIFIER
    if _looks_like_token(v, min_len=20):
        return K.TOKEN
    return None
