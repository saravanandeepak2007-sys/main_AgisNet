"""Text normalisation for rule matching. In-memory only; nothing here stores or logs text."""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

_INVISIBLE = dict.fromkeys(map(ord, "​‌‍⁠﻿­‪‫‬‭‮"), None)
# Cyrillic/Greek look-alikes of Latin letters (used to dodge keyword filters). Applied AFTER script statistics are taken.
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d",
    "ο": "o", "α": "a", "ι": "i", "ν": "v", "ρ": "p", "τ": "t", "κ": "k", "ε": "e",
})
_WS = re.compile(r"\s+")


@dataclass(frozen=True)
class Normalized:
    text: str
    truncated: bool
    letters: int
    latin_share: float
    tamil_share: float
    other_share: float  # scripts the rules do not cover (Devanagari, Arabic, CJK, Cyrillic, ...)
    obfuscated: bool    # invisible characters or look-alike letters were present


def normalize(raw: str, max_chars: int) -> Normalized:
    truncated = len(raw) > max_chars
    raw = raw[:max_chars]
    had_invisible = any(ord(c) in _INVISIBLE for c in raw)
    nfkc = unicodedata.normalize("NFKC", raw).translate(_INVISIBLE)
    latin = tamil = other = 0
    for ch in nfkc:
        if not ch.isalpha():
            continue
        name = unicodedata.name(ch, "")
        if name.startswith("LATIN"):
            latin += 1
        elif name.startswith("TAMIL"):
            tamil += 1
        else:
            other += 1
    letters = latin + tamil + other
    mapped = nfkc.translate(_CONFUSABLES)
    obfuscated = had_invisible or mapped != nfkc
    text = _WS.sub(" ", mapped.casefold()).strip()
    d = float(letters) or 1.0
    return Normalized(text, truncated, letters, latin / d, tamil / d, other / d, obfuscated)
