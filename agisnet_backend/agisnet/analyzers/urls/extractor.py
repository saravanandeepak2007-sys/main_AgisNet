"""Find URL-like candidates in SMS / email / plain text. Pure regex; no network, no expansion of short links."""
from __future__ import annotations

import html
import re
from dataclasses import dataclass
from typing import List

from .constants import BARE_TLDS, UNSUPPORTED_SCHEMES

ZERO_WIDTH = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\u00ad]")
_STOP = "\\s<>\"'`\u201c\u201d\u2018\u2019\u300c\u300d\uff0c\u3002\uff1b\uff01\uff1f\u3001\uff09\u3011\u00ab\u00bb"
_BODY = f"[^{_STOP}]"
_SEP = r"(?:[.\u3002\uff0e\uff61]|\[\.\]|\(\.\)|\[dot\]|\(dot\))"
_TLDS = "|".join(sorted(BARE_TLDS, key=len, reverse=True))
_DANGER = "|".join(sorted(UNSUPPORTED_SCHEMES))

_PATTERN = re.compile(
    rf"""
    (?P<scheme>(?<![\w])(?:h(?:tt|xx)ps?|ftps?)(?:://|\[:\]//|\[://\]){_BODY}+)
  | (?P<danger>(?<![\w])(?:{_DANGER}):{_BODY}+)
  | (?P<www>(?<![\w@.\-/])www\d{{0,3}}{_SEP}{_BODY}+)
  | (?P<bare>(?<![\w@.\-/])(?:[^\W_][\w\-]{{0,62}}{_SEP})+(?:{_TLDS})(?![\w\-])(?::\d{{1,5}})?(?:[/?#]{_BODY}*)?)
    """,
    re.IGNORECASE | re.VERBOSE | re.UNICODE,
)

_TRAIL = ".,;:!?*"
_CLOSERS = {")": "(", "]": "[", "}": "{"}
_QP_SOFT = re.compile(r"=\r?\n")
_QP_HEX = re.compile(r"=([0-9A-Fa-f]{2})")


@dataclass(frozen=True)
class Candidate:
    text: str
    start: int
    end: int
    kind: str  # scheme | danger | www | bare


def prepare_text(text: str, kind: str) -> str:
    """Email bodies: undo quoted-printable soft breaks and HTML entities so wrapped / escaped links rejoin."""
    if kind != "email":
        return text
    if _QP_SOFT.search(text) or "=3D" in text:
        text = _QP_SOFT.sub("", text)
        text = _QP_HEX.sub(lambda m: chr(int(m.group(1), 16)) if 0x20 <= int(m.group(1), 16) < 0x7F else m.group(0), text)
    return html.unescape(text)


def _trim(s: str) -> str:
    while s:
        last = s[-1]
        if last in _TRAIL:
            s = s[:-1]
        elif last in _CLOSERS and s.count(last) > s.count(_CLOSERS[last]):
            s = s[:-1]
        else:
            break
    return s


def find_candidates(text: str, *, bare: bool = True) -> List[Candidate]:
    out: List[Candidate] = []
    for m in _PATTERN.finditer(text):
        kind = m.lastgroup or "scheme"
        if kind == "bare" and not bare:
            continue
        raw = _trim(m.group(0))
        if len(raw) < 4:
            continue
        out.append(Candidate(raw, m.start(), m.start() + len(raw), kind))
    return out
