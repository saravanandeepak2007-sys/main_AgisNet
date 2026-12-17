"""Host parsing: IDNA, IPv4 (incl. obfuscated forms), IPv6, private-host detection. No DNS, no sockets."""
from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass, field
from typing import List, Optional, Set

from .constants import PRIVATE_TLDS
from .models import UrlFlag

_DOTS = re.compile("[。．｡]")
_LABEL_OK = re.compile(r"^[a-z0-9_-]{1,63}$")


@dataclass
class HostInfo:
    ok: bool
    ascii: str = ""  # normalised host as used in the URL ('[::1]' for IPv6)
    display: str = ""
    is_ip: bool = False
    is_private: bool = False
    flags: Set[UrlFlag] = field(default_factory=set)
    reason: str = ""


def _parse_ipv4_part(p: str) -> Optional[int]:
    if not p:
        return None
    try:
        if p[:2].lower() == "0x":
            return int(p[2:] or "0", 16)
        if len(p) > 1 and p[0] == "0":
            return int(p, 8)
        if p.isdigit():
            return int(p, 10)
    except ValueError:
        return None
    return None


def parse_ipv4_loose(host: str):
    """Browser-style IPv4: decimal / hex / octal parts and short forms. Returns (IPv4Address, obfuscated) or None."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    vals = []
    plain = len(parts) == 4
    for p in parts:
        v = _parse_ipv4_part(p)
        if v is None:
            return None
        if not (p.isdigit() and (p == "0" or not p.startswith("0"))):
            plain = False
        vals.append(v)
    for v in vals[:-1]:
        if v > 255:
            return None
    if vals[-1] >= 256 ** (5 - len(vals)):
        return None
    num = 0
    for v in vals[:-1]:
        num = (num << 8) | v
    num = (num << (8 * (5 - len(vals)))) | vals[-1]
    if num > 0xFFFFFFFF:
        return None
    if plain and any(v > 255 for v in vals):
        return None
    return ipaddress.IPv4Address(num), (not plain)


def _scripts(label: str) -> Set[str]:
    out = set()
    for ch in label:
        if ch.isalpha():
            try:
                out.add(unicodedata.name(ch).split()[0])
            except ValueError:
                out.add("UNKNOWN")
    return out


def _ip_is_private(ip) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return not ip.is_global


def parse_host(raw: str) -> HostInfo:
    h = raw.strip()
    flags: Set[UrlFlag] = set()
    if not h:
        return HostInfo(False, reason="empty_host")
    if h.startswith("["):
        if not h.endswith("]"):
            return HostInfo(False, reason="bad_ipv6")
        inner = h[1:-1].split("%", 1)[0]
        try:
            ip6 = ipaddress.IPv6Address(inner)
        except ValueError:
            return HostInfo(False, reason="bad_ipv6")
        flags.add(UrlFlag.IP_HOST)
        return HostInfo(True, f"[{ip6.compressed}]", f"[{ip6.compressed}]", True, _ip_is_private(ip6), flags)
    if "%" in h:
        from urllib.parse import unquote
        dec = unquote(h, errors="replace")
        if dec != h:
            flags.add(UrlFlag.ENCODED_HOST)
            h = dec
    h = unicodedata.normalize("NFKC", h)
    h = _DOTS.sub(".", h).lower().rstrip(".")
    if not h or ".." in h or h.startswith("."):
        return HostInfo(False, reason="empty_label")
    if any(ord(c) < 33 or c in "/\\?#@:<>\"'`{}|^" for c in h):
        return HostInfo(False, reason="bad_host_char")

    non_ascii = not h.isascii()
    if non_ascii:
        flags.add(UrlFlag.NON_ASCII_HOST)
        for lab in h.split("."):
            if len(_scripts(lab)) > 1:
                flags.add(UrlFlag.MIXED_SCRIPT_HOST)
        try:
            ascii_h = h.encode("idna").decode("ascii")
        except UnicodeError:
            return HostInfo(False, reason="idna_failed")
    else:
        ascii_h = h
    labels = ascii_h.split(".")
    if len(ascii_h) > 253 or any(not _LABEL_OK.match(lab) for lab in labels):
        return HostInfo(False, reason="bad_label")
    if any(lab.startswith("xn--") for lab in labels):
        flags.add(UrlFlag.PUNYCODE_HOST)
    try:
        display = ascii_h.encode("ascii").decode("idna") if UrlFlag.PUNYCODE_HOST in flags else ascii_h
    except UnicodeError:
        display = ascii_h
        flags.add(UrlFlag.PUNYCODE_HOST)

    # numeric-looking hosts are IPs to a browser
    last = labels[-1]
    if re.fullmatch(r"(?:0x[0-9a-f]*|[0-9]+)", last):
        ip = parse_ipv4_loose(ascii_h)
        if ip is None:
            return HostInfo(False, reason="bad_numeric_host")
        addr, obf = ip
        flags.add(UrlFlag.IP_HOST)
        if obf:
            flags.add(UrlFlag.OBFUSCATED_IP)
        return HostInfo(True, str(addr), str(addr), True, _ip_is_private(addr), flags)

    private = False
    if len(labels) == 1:
        flags.add(UrlFlag.SINGLE_LABEL_HOST)
        private = True
    if last in PRIVATE_TLDS or ".".join(labels[-2:]) in PRIVATE_TLDS:
        flags.add(UrlFlag.LOCAL_HOSTNAME)
        private = True
    if len(labels) >= 5:
        flags.add(UrlFlag.DEEP_SUBDOMAINS)
    return HostInfo(True, ascii_h, display, False, private, flags)


def shortener_match(host: str, domains) -> Optional[str]:
    for d in domains:
        if host == d or host.endswith("." + d):
            return d
    return None
