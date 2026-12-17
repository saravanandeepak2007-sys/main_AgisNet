"""Normalise, sanitise and classify URLs for external sharing. Pure functions; never touches the network."""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import quote

from ...contracts import ProviderStatus, ProviderVerdict, SignalSource
from ...core.fingerprint import fingerprint
from .config import UrlConfig
from .constants import DEFAULT_PORTS, SHORTENER_DOMAINS, UNSUPPORTED_SCHEMES, WEB_SCHEMES
from .extractor import ZERO_WIDTH, Candidate, find_candidates, prepare_text
from .host import parse_host, shortener_match
from .models import (
    ExternalShare, ExtractionOutcome, ProcessedUrl, Redaction, RedactionKind as K, ShareStatus, UrlFlag as F, UrlResult,
)
from .pct import PATH_SAFE, QUERY_SAFE, decode_for_inspection, normalise_component, remove_dot_segments
from .sensitive import classify_value, is_tracking_name, sensitive_name_kind

MASK = "REDACTED"
_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*):")
_DEFANG = [("[.]", "."), ("(.)", "."), ("[dot]", "."), ("(dot)", "."), ("[:]", ":"), ("[://]", "://")]
_NESTED = re.compile(r"^(?:https?|ftp)://", re.I)
_TI = (SignalSource.WEB_RISK, SignalSource.URLHAUS, SignalSource.VIRUSTOTAL, SignalSource.URLSCAN)


class _Core:
    """Intermediate, in-memory result of processing one URL string."""

    def __init__(self) -> None:
        self.flags: Set[F] = set()
        self.redactions: List[Redaction] = []
        self.valid = False
        self.scheme: Optional[str] = None
        self.host_ascii: Optional[str] = None
        self.host_display: Optional[str] = None
        self.port: Optional[int] = None
        self.is_ip = False
        self.private = False
        self.normalized = ""  # unredacted (in memory only)
        self.sanitized: Optional[str] = None
        self.origin = ""
        self.skip: List[str] = []
        self.redacted_reasons: List[str] = []


def _redact(core: _Core, location: str, kind: K, name: Optional[str]) -> None:
    safe_name = None
    if name:
        n = name[:40]
        safe_name = n if classify_value(n) is None and "@" not in n else None
    core.redactions.append(Redaction(location=location, kind=kind, name=safe_name))


def _clean_candidate(raw: str, core: _Core) -> str:
    s = raw
    if ZERO_WIDTH.search(s):
        s = ZERO_WIDTH.sub("", s)
        core.flags.add(F.HIDDEN_CHARS)
    low = s.lower()
    changed = False
    for a, b in _DEFANG:
        if a in low:
            s = re.sub(re.escape(a), b, s, flags=re.I)
            low = s.lower()
            changed = True
    m = re.match(r"^(h)xx(ps?)(?=:)", s, re.I)
    if m:
        s = m.group(1) + "tt" + m.group(2) + s[m.end():]
        changed = True
    if changed:
        core.flags.add(F.DEFANGED)
    return s.strip()


def _process_query(query: str, core: _Core, cfg: UrlConfig, depth: int) -> Tuple[str, str]:
    """Return (normalised_query, sanitised_query)."""
    norm_parts, san_parts = [], []
    for part in query.split("&"):
        if part == "":
            continue
        name_raw, eq, val_raw = part.partition("=")
        name_n, m1 = normalise_component(name_raw, QUERY_SAFE)
        val_n, m2 = normalise_component(val_raw, QUERY_SAFE)
        if m1 or m2:
            core.flags.add(F.MALFORMED_ENCODING)
        norm_parts.append(name_n + (eq + val_n if eq else ""))
        name_dec, multi_n = decode_for_inspection(name_raw)
        val_dec, multi_v = decode_for_inspection(val_raw)
        if multi_n or multi_v:
            core.flags.add(F.DOUBLE_ENCODING)
        if eq and classify_value(name_dec):  # the NAME itself carries a secret, e.g. ?john@example.com=1
            _redact(core, "query", classify_value(name_dec), None)
            san_parts.append(MASK)
            continue
        if eq and is_tracking_name(name_dec):
            core.flags.add(F.TRACKING_REMOVED)
            continue
        if not eq:  # bare token such as ?user@example.com or ?123456789
            kind = classify_value(name_dec)
            if kind:
                _redact(core, "query", kind, None)
                san_parts.append(MASK)
            else:
                san_parts.append(name_n)
            continue
        kind = sensitive_name_kind(name_dec) if val_dec.strip() else None
        if kind is None and val_dec.strip():
            kind = classify_value(val_dec)
        if kind is None and _NESTED.match(val_dec.strip()):
            core.flags.add(F.REDIRECT_PARAM)
            inner = _core(val_dec.strip(), cfg, depth + 1) if depth < cfg.max_nested_depth else None
            if inner is not None and inner.sanitized:
                core.redactions.extend(inner.redactions)
                if inner.redactions:
                    _redact(core, "query", K.NESTED_URL, name_dec)
                san_parts.append(name_n + "=" + quote(inner.sanitized, safe=""))
            else:
                _redact(core, "query", K.NESTED_URL, name_dec)
                san_parts.append(name_n + "=" + MASK)
            continue
        if kind is not None:
            _redact(core, "query", kind, name_dec)
            san_parts.append(name_n + "=" + MASK)
        else:
            san_parts.append(name_n + "=" + val_n)
    return "&".join(norm_parts), "&".join(san_parts)


def _process_path(path: str, core: _Core, shortener: bool) -> Tuple[str, str]:
    norm, malformed = normalise_component(path, PATH_SAFE)
    if malformed:
        core.flags.add(F.MALFORMED_ENCODING)
    norm = remove_dot_segments(norm) or "/"
    if not norm.startswith("/"):
        norm = "/" + norm
    if shortener:  # the short code IS the identity of a public short link; masking it would make lookups useless
        return norm, norm
    segs = norm.split("/")
    out = []
    for seg in segs:
        dec, multi = decode_for_inspection(seg.replace("+", "%2B"))
        if multi:
            core.flags.add(F.DOUBLE_ENCODING)
        kind = classify_value(dec, in_path=True) if seg else None
        if kind:
            _redact(core, "path", kind, None)
            out.append(MASK)
        else:
            out.append(seg)
    return norm, "/".join(out)


def _core(raw: str, cfg: UrlConfig, depth: int = 0) -> _Core:
    core = _Core()
    s = _clean_candidate(raw, core)
    m = _SCHEME_RE.match(s)
    scheme = None
    if m and (m.group(1).lower() in WEB_SCHEMES or m.group(1).lower() in UNSUPPORTED_SCHEMES):
        scheme = m.group(1).lower()
        rest = s[m.end():]
        if scheme in UNSUPPORTED_SCHEMES:
            core.scheme = scheme
            core.flags.update({F.UNSUPPORTED_SCHEME})
            core.skip.append("UNSUPPORTED_SCHEME")
            core.normalized = scheme + ":"
            return core
        if rest.startswith("//"):
            rest = rest[2:]
        else:
            rest = rest.lstrip("/")
    else:
        scheme = cfg.assume_scheme
        core.flags.add(F.SCHEME_ASSUMED)
        rest = s[2:] if s.startswith("//") else s
    core.scheme = scheme

    frag = ""
    if "#" in rest:
        rest, frag = rest.split("#", 1)
        core.flags.add(F.HAS_FRAGMENT)
    query = ""
    qpos = rest.find("?")
    spos = min([p for p in (rest.find("/"), rest.find("\\")) if p != -1], default=-1)
    if qpos != -1 and (spos == -1 or qpos < spos):
        auth, rest2 = rest[:qpos], "/" + rest[qpos:]
    elif spos != -1:
        auth, rest2 = rest[:spos], rest[spos:]
    else:
        auth, rest2 = rest, ""
    if "?" in rest2:
        path_part, query = rest2.split("?", 1)
    else:
        path_part = rest2
    if "\\" in auth or "\\" in path_part:
        core.flags.add(F.BACKSLASH_USED)
        auth, path_part = auth.replace("\\", "/"), path_part.replace("\\", "/")

    userinfo = ""
    if "@" in auth:
        userinfo, auth = auth.rsplit("@", 1)
        core.flags.add(F.HAS_USERINFO)
        _redact(core, "userinfo", K.USERINFO, None)
    host_raw, port = auth, None
    if auth.startswith("["):
        end = auth.find("]")
        if end == -1:
            core.flags.add(F.INVALID)
            return core
        host_raw, tail = auth[:end + 1], auth[end + 1:]
        if tail:
            if not tail.startswith(":"):
                core.flags.add(F.INVALID)
                return core
            port = tail[1:]
    elif ":" in auth:
        host_raw, port = auth.rsplit(":", 1)
    if port not in (None, ""):
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            core.flags.add(F.INVALID)
            return core
        core.port = int(port)
        if core.port != DEFAULT_PORTS.get(scheme):
            core.flags.add(F.NONSTANDARD_PORT)
    info = parse_host(host_raw)
    core.flags |= info.flags
    if not info.ok:
        core.flags.add(F.INVALID)
        return core
    core.valid = True
    core.host_ascii, core.host_display, core.is_ip, core.private = info.ascii, info.display, info.is_ip, info.is_private
    short = None if core.is_ip else shortener_match(info.ascii, SHORTENER_DOMAINS | cfg.extra_shortener_domains)
    if short:
        core.flags.add(F.SHORTENER)
    core._short = short  # type: ignore[attr-defined]

    port_s = f":{core.port}" if core.port is not None and core.port != DEFAULT_PORTS.get(scheme) else ""
    core.origin = f"{scheme}://{info.ascii}{port_s}"
    path_n, path_s = _process_path(path_part, core, bool(short))
    q_n, q_s = _process_query(query, core, cfg, depth) if query else ("", "")
    core.normalized = core.origin + path_n + ("?" + q_n if q_n else "")
    if frag:
        fdec, _ = decode_for_inspection(frag)
        if sensitive_name_kind(fdec.split("=", 1)[0]) or classify_value(fdec.split("=", 1)[-1]):
            core.flags.add(F.SENSITIVE_FRAGMENT)
    core.sanitized = core.origin + path_s + ("?" + q_s if q_s else "")

    # --- sharing policy ---
    if core.private:
        core.skip.append("PRIVATE_HOST" if core.is_ip else "LOCAL_HOSTNAME")
        core.flags.add(F.PRIVATE_HOST)
    if len(core.normalized) > cfg.max_url_length:
        core.flags.add(F.TOO_LONG)
        core.skip.append("URL_TOO_LONG")
    if core.skip:  # keep only the origin: private paths/queries are never echoed back
        core.sanitized = core.origin + "/"
    return core


def _decide(core: _Core, cfg: UrlConfig) -> ExternalShare:
    if not core.valid:
        return ExternalShare(status=ShareStatus.SKIPPED, reasons=["INVALID_URL"])
    if core.skip:
        return ExternalShare(status=ShareStatus.SKIPPED, reasons=list(dict.fromkeys(core.skip)))
    reasons: List[str] = []
    if any(r.location == "userinfo" for r in core.redactions):
        reasons.append("USERINFO_REMOVED")
    if any(r.location == "query" for r in core.redactions):
        reasons.append("SENSITIVE_QUERY_REDACTED")
    if any(r.location == "path" for r in core.redactions):
        reasons.append("SENSITIVE_PATH_REDACTED")
    short = getattr(core, "_short", None)
    if reasons:
        if cfg.skip_if_redacted:
            return ExternalShare(status=ShareStatus.SKIPPED, reasons=reasons + ["REDACTED_BY_POLICY"])
        return ExternalShare(status=ShareStatus.REDACTED_ONLY, reasons=reasons, scan_url=core.sanitized, submit_allowed=False)
    if short and not cfg.share_shorteners_for_submit:
        return ExternalShare(status=ShareStatus.ALLOWED, reasons=["SHORTENER_LOOKUP_ONLY"], scan_url=core.sanitized, submit_allowed=False)
    return ExternalShare(status=ShareStatus.ALLOWED, reasons=[], scan_url=core.sanitized, submit_allowed=True)


def _to_processed(raw: str, core: _Core, cfg: UrlConfig, span: Tuple[int, int]) -> ProcessedUrl:
    share = _decide(core, cfg)
    if not core.valid:
        core.flags.add(F.INVALID)
    short = getattr(core, "_short", None)
    result = UrlResult(
        url_id=fingerprint(core.normalized or raw),
        sanitized_url=core.sanitized if core.valid else None,
        scheme=core.scheme,
        host=core.host_ascii,
        display_host=core.host_display,
        port=core.port,
        is_ip=core.is_ip,
        is_shortener=bool(short),
        shortener_domain=short,
        flags=sorted(core.flags, key=lambda f: f.value),
        redactions=core.redactions,
        share=share,
        span=span,
    )
    return ProcessedUrl(result=result, _original=raw, _normalized=core.normalized)


def process_url(raw: str, config: Optional[UrlConfig] = None) -> ProcessedUrl:
    """Process ONE url string (no extraction)."""
    cfg = config or UrlConfig()
    return _to_processed(raw, _core(raw, cfg), cfg, (0, len(raw)))


def extract_urls(text: str, kind: str = "text", config: Optional[UrlConfig] = None) -> ExtractionOutcome:
    """Find, normalise, sanitise and de-duplicate every URL in ``text`` (kind: sms | email | text)."""
    cfg = config or UrlConfig()
    if kind not in ("sms", "email", "text"):
        raise ValueError("kind must be 'sms', 'email' or 'text'")
    text_truncated = len(text) > cfg.max_text_chars
    prepared = prepare_text(text[: cfg.max_text_chars], kind)
    seen: Dict[str, int] = {}
    items: List[ProcessedUrl] = []
    total = 0
    for cand in find_candidates(prepared, bare=cfg.detect_bare_domains):
        core = _core(cand.text, cfg)
        key = core.normalized or ("raw:" + cand.text)
        total += 1
        if key in seen:
            first = items[seen[key]]
            items[seen[key]] = ProcessedUrl(
                result=first.result.model_copy(update={"occurrences": first.result.occurrences + 1}),
                _original=first._original, _normalized=first._normalized)
            continue
        seen[key] = len(items)
        items.append(_to_processed(cand.text, core, cfg, (cand.start, cand.end)))
    truncated = len(items) > cfg.max_urls
    return ExtractionOutcome(urls=items[: cfg.max_urls], total_found=total, truncated=truncated, text_truncated=text_truncated)


def skipped_provider_statuses(result: UrlResult) -> List[ProviderStatus]:
    """Step-2 contract bridge: which providers must be reported as SKIPPED_PRIVACY for this URL.

    SKIPPED            -> every provider
    submit not allowed -> only urlscan (the one provider that fetches/publishes the URL)
    """
    if result.share.status == ShareStatus.SKIPPED:
        targets = _TI
    elif not result.share.submit_allowed:
        targets = (SignalSource.URLSCAN,)
    else:
        targets = ()
    return [ProviderStatus(provider=p, verdict=ProviderVerdict.SKIPPED_PRIVACY, detail="privacy_policy") for p in targets]
