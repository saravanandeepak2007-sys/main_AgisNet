"""RFC 3986-style percent-encoding normalisation and dot-segment removal (meaning-preserving)."""
from __future__ import annotations

import re
from typing import Tuple
from urllib.parse import unquote

_UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
_SUBDELIMS = frozenset("!$&'()*+,;=")
PATH_SAFE = _UNRESERVED | _SUBDELIMS | frozenset(":@/")
QUERY_SAFE = _UNRESERVED | _SUBDELIMS | frozenset(":@/?[]")
_HEX = frozenset("0123456789abcdefABCDEF")
_PCT = re.compile(r"%[0-9A-Fa-f]{2}")


def normalise_component(s: str, safe: frozenset) -> Tuple[str, bool]:
    """Return (normalised, had_malformed_percent).

    * %XX of an unreserved char is decoded (%41 -> A); other triplets are kept, upper-cased (%2f -> %2F)
    * a lone '%' becomes %25 (what browsers send)
    * non-ASCII and unsafe characters are UTF-8 percent-encoded
    """
    out = []
    malformed = False
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c == "%":
            if i + 2 < n and s[i + 1] in _HEX and s[i + 2] in _HEX:
                ch = chr(int(s[i + 1:i + 3], 16))
                out.append(ch if ch in _UNRESERVED else "%" + s[i + 1:i + 3].upper())
                i += 3
                continue
            malformed = True
            out.append("%25")
        elif c in safe:
            out.append(c)
        else:
            try:
                b = c.encode("utf-8")
            except UnicodeEncodeError:  # lone surrogate
                b = b"\xef\xbf\xbd"
            out.append("".join("%%%02X" % x for x in b))
        i += 1
    return "".join(out), malformed


def remove_dot_segments(path: str) -> str:
    """RFC 3986 section 5.2.4."""
    inp, out = path, []
    while inp:
        if inp.startswith("../"):
            inp = inp[3:]
        elif inp.startswith("./"):
            inp = inp[2:]
        elif inp.startswith("/./"):
            inp = inp[2:]
        elif inp == "/.":
            inp = "/"
        elif inp.startswith("/../"):
            inp = inp[3:]
            if out:
                out.pop()
        elif inp == "/..":
            inp = "/"
            if out:
                out.pop()
        elif inp in (".", ".."):
            inp = ""
        else:
            start = 1 if inp.startswith("/") else 0
            idx = inp.find("/", start)
            seg, inp = (inp, "") if idx == -1 else (inp[:idx], inp[idx:])
            out.append(seg)
    return "".join(out)


def decode_for_inspection(s: str, rounds: int = 3) -> Tuple[str, bool]:
    """Fully percent-decode (+ as space) for DETECTION only. Returns (decoded, was_multiply_encoded)."""
    cur = s.replace("+", " ")
    multi = False
    for r in range(rounds):
        nxt = unquote(cur, errors="replace")
        if nxt == cur:
            break
        if r >= 1:
            multi = True
        cur = nxt
    return cur, multi


def has_pct(s: str) -> bool:
    return bool(_PCT.search(s))
