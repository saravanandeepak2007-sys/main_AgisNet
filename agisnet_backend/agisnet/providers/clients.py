"""The four external threat-intelligence clients (Step 5). Request/response formats follow each provider's own docs;
anything that does not match is a FAILURE status (ERROR/UNKNOWN), never CLEAN. No live call is made by the tests.

Verified against provider docs: Web Risk uris.search (GET, repeated threatTypes, key= param, `{}` = no match),
VirusTotal GET /urls/{id} (id = SHA-256 of the URL, x-apikey header, last_analysis_stats), urlscan POST /api/v1/scan +
GET /api/v1/result/{uuid}/ (api-key header, verdicts.urlscan.score/categories).
NOT officially verified (to be confirmed with an approved live test): URLhaus POST /v1/url/ response values (taken from a
secondary source; Auth-Key header per abuse.ch's auth notice), VirusTotal 404 body, urlscan "404 until finished".
"""
from __future__ import annotations

import hashlib
import json
import re
import urllib.parse
from dataclasses import dataclass
from typing import Any, List, Optional, Union

from ..analyzers.urls.models import ProcessedUrl, UrlResult
from ..contracts import ProviderVerdict as V
from ..contracts import RiskCategory, Signal, SignalSource
from .base import BadResponse, ClientConfig, ProviderOutcome, ThreatIntelClient, outcome, parse_json_object
from .transport import HttpRequest, HttpResponse

_SAFE_TOKEN = re.compile(r"^[A-Z_]{3,40}$")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_SAFE_BROWSING_TYPES = frozenset({"MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"})


def _signal(source: SignalSource, category: RiskCategory, code: str, strength: float, note: str = "") -> Signal:
    return Signal(source=source, category=category, code=code, strength=round(max(0.0, min(1.0, strength)), 4), note=note[:200])


# ------------------------------------------------------------------------------------------ Google Web Risk
class WebRiskClient(ThreatIntelClient):
    """Lookup API. NOTE: the (masked) URL is sent to Google in the query string; the key is a query parameter per the docs."""
    source = SignalSource.WEB_RISK

    def __init__(self, *a: Any, threat_types: tuple = ("MALWARE", "SOCIAL_ENGINEERING"), **kw: Any) -> None:
        super().__init__(*a, **kw)
        if not threat_types or any(not _SAFE_TOKEN.match(t) for t in threat_types):
            raise ValueError("invalid threat_types")
        self.threat_types = tuple(threat_types)

    def _build_request(self, scan_url: str, key: str) -> HttpRequest:
        q = [("threatTypes", t) for t in self.threat_types] + [("uri", scan_url), ("key", key)]
        return HttpRequest("GET", "https://webrisk.googleapis.com/v1/uris:search?" + urllib.parse.urlencode(q),
                           {"Accept": "application/json"})

    def _interpret(self, resp: HttpResponse, result: UrlResult) -> ProviderOutcome:
        data = parse_json_object(resp)
        threat = data.get("threat")
        # The documented "no match" answer is exactly {} (or an empty/absent threat). Any other 200 body without a threat
        # (an {"error": ...} object, a changed schema, a proxy's JSON) is NOT an answer and must never read as "not listed".
        if threat in (None, {}) and (not data or "threat" in data):
            return outcome(self.source, V.NOT_LISTED, "web_risk_no_match")  # absence from a list is NOT proof of safety
        if threat is None:
            raise BadResponse("shape")
        if not isinstance(threat, dict) or not isinstance(threat.get("threatTypes"), list):
            raise BadResponse("shape")
        types = [t for t in threat["threatTypes"] if isinstance(t, str) and _SAFE_TOKEN.match(t)]
        if not types:
            raise BadResponse("types")
        cat = RiskCategory.PHISHING if "SOCIAL_ENGINEERING" in types else RiskCategory.MALICIOUS_URL
        return outcome(self.source, V.LISTED, "web_risk_match",
                       [_signal(self.source, cat, "WEB_RISK_LISTED", 1.0, "types=" + ",".join(sorted(set(types))))])


# ------------------------------------------------------------------------------------ Google Safe Browsing v4
class SafeBrowsingClient(ThreatIntelClient):
    """Safe Browsing lookup. URLs and the API key are sent to Google in the HTTPS query/body request."""
    source = SignalSource.SAFE_BROWSING

    def _build_request(self, scan_url: str, key: str) -> HttpRequest:
        url = "https://safebrowsing.googleapis.com/v4/threatMatches:find?" + urllib.parse.urlencode({"key": key})
        payload = {
            "client": {"clientId": "agisnet", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": scan_url}],
            },
        }
        return HttpRequest("POST", url, {"Content-Type": "application/json", "Accept": "application/json"},
                           json.dumps(payload, separators=(",", ":")).encode("utf-8"))

    def _interpret(self, resp: HttpResponse, result: UrlResult) -> ProviderOutcome:
        data = parse_json_object(resp)
        matches = data.get("matches", [])
        if not isinstance(matches, list):
            raise BadResponse("matches")
        if not matches:
            return outcome(self.source, V.NOT_LISTED, "safe_browsing_no_match")
        valid = [m for m in matches if isinstance(m, dict) and isinstance(m.get("threatType"), str)
                 and isinstance(m.get("threatEntryType"), str)]
        if len(valid) != len(matches):
            raise BadResponse("match_shape")
        if any(m["threatType"] not in _SAFE_BROWSING_TYPES or m["threatEntryType"] != "URL" for m in valid):
            raise BadResponse("match_type")
        types = sorted({m["threatType"] for m in valid})
        return outcome(self.source, V.LISTED, "safe_browsing_match",
                       [_signal(self.source, RiskCategory.MALICIOUS_URL, "SAFE_BROWSING_LISTED", 1.0,
                                "types=" + ",".join(types)[:100])])


# ------------------------------------------------------------------------------------------ VirusTotal
@dataclass(frozen=True)
class VirusTotalConfig:
    engines_for_full_strength: float = 10.0   # UNCALIBRATED
    multi_engine_min: float = 5.0             # effective detections at/above this => VT_MULTI_ENGINE_FLAGGED
    min_engines_for_clean: int = 10           # fewer analysed engines than this is not evidence of anything


class VirusTotalClient(ThreatIntelClient):
    """Report lookup only (never submits). Only the SHA-256 of the URL is sent, not the URL itself."""
    source = SignalSource.VIRUSTOTAL

    def __init__(self, *a: Any, vt: Optional[VirusTotalConfig] = None, **kw: Any) -> None:
        super().__init__(*a, **kw)
        self.vt = vt or VirusTotalConfig()

    def _build_request(self, scan_url: str, key: str) -> HttpRequest:
        url_id = hashlib.sha256(scan_url.encode("utf-8")).hexdigest()
        return HttpRequest("GET", f"https://www.virustotal.com/api/v3/urls/{url_id}", {"x-apikey": key, "Accept": "application/json"})

    def _on_404(self) -> ProviderOutcome:
        return outcome(self.source, V.UNKNOWN, "vt_url_not_found")  # never analysed != harmless

    def _interpret(self, resp: HttpResponse, result: UrlResult) -> ProviderOutcome:
        data = parse_json_object(resp)
        try:
            stats = data["data"]["attributes"]["last_analysis_stats"]
        except (KeyError, TypeError):
            raise BadResponse("no_stats") from None
        if not isinstance(stats, dict):
            raise BadResponse("stats")
        counts = {k: v for k, v in stats.items() if isinstance(v, int) and not isinstance(v, bool) and v >= 0}
        mal, sus = counts.get("malicious", 0), counts.get("suspicious", 0)
        answered = sum(counts.get(k, 0) for k in ("malicious", "suspicious", "harmless", "undetected"))
        effective = mal + 0.5 * sus
        if effective > 0:
            strength = min(1.0, effective / self.vt.engines_for_full_strength)
            multi = effective >= self.vt.multi_engine_min
            sig = _signal(self.source, RiskCategory.MALICIOUS_URL, "VT_MULTI_ENGINE_FLAGGED" if multi else "VT_FEW_ENGINES_FLAGGED",
                          strength, f"malicious={mal} suspicious={sus} engines={answered}")
            return outcome(self.source, V.LISTED if multi else V.SUSPICIOUS, "vt_flagged", [sig])
        if answered < self.vt.min_engines_for_clean:
            return outcome(self.source, V.UNKNOWN, "vt_too_few_engines")
        return outcome(self.source, V.CLEAN, "vt_no_detections")


# ------------------------------------------------------------------------------------------ URLhaus
class UrlhausClient(ThreatIntelClient):
    """POST lookup. The (masked) URL is sent to abuse.ch in the form body; Auth-Key header per abuse.ch's notice."""
    source = SignalSource.URLHAUS

    def _build_request(self, scan_url: str, key: str) -> HttpRequest:
        body = urllib.parse.urlencode({"url": scan_url}).encode("ascii")
        return HttpRequest("POST", "https://urlhaus-api.abuse.ch/v1/url/",
                           {"Auth-Key": key, "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}, body)

    def _interpret(self, resp: HttpResponse, result: UrlResult) -> ProviderOutcome:
        data = parse_json_object(resp)
        qs = data.get("query_status")
        if qs == "no_results":
            return outcome(self.source, V.NOT_LISTED, "urlhaus_no_results")
        if qs == "ok":
            online = str(data.get("url_status", "")).lower() == "online"
            threat = data.get("threat") if isinstance(data.get("threat"), str) and _SAFE_TOKEN.match(data["threat"].upper().replace(" ", "_")) else "unknown"
            return outcome(self.source, V.LISTED, "urlhaus_listed",
                           [_signal(self.source, RiskCategory.MALICIOUS_URL, "URLHAUS_LISTED", 1.0 if online else 0.8,
                                    f"online={online} threat={threat}"[:100])])
        if qs == "invalid_url":
            return outcome(self.source, V.UNKNOWN, "urlhaus_invalid_url")
        raise BadResponse("query_status")


# ------------------------------------------------------------------------------------------ urlscan.io
@dataclass(frozen=True)
class UrlscanConfig:
    submit_enabled: bool = False      # OFF: a submission makes urlscan fetch the page; enable deliberately
    visibility: str = "unlisted"      # public | unlisted | private (private may need a paid plan)
    initial_wait: float = 10.0        # urlscan asks clients to wait before polling
    poll_interval: float = 2.0
    max_wait: float = 60.0            # used only when the caller gives no deadline
    listed_score: int = 50            # verdicts.urlscan.score (-100..100) at/above => listed. UNCALIBRATED

    def __post_init__(self) -> None:
        if self.visibility not in ("public", "unlisted", "private"):
            raise ValueError("visibility must be public, unlisted or private")


class UrlscanClient(ThreatIntelClient):
    """Submit-type provider: only for URLs Step 3 marked ``submit_allowed`` (nothing redacted, not a short link)."""
    source = SignalSource.URLSCAN
    submit_type = True

    def __init__(self, *a: Any, urlscan: Optional[UrlscanConfig] = None, **kw: Any) -> None:
        super().__init__(*a, **kw)
        self.us = urlscan or UrlscanConfig()

    def _build_request(self, scan_url: str, key: str) -> HttpRequest:
        body = json.dumps({"url": scan_url, "visibility": self.us.visibility}).encode("utf-8")
        return HttpRequest("POST", "https://urlscan.io/api/v1/scan/",
                           {"api-key": key, "Content-Type": "application/json", "Accept": "application/json"}, body)

    def check(self, url: Union[ProcessedUrl, UrlResult], deadline: Optional[float] = None) -> ProviderOutcome:
        if self._secret() is not None and not self.config.enabled:
            return self._fail(V.DISABLED, "provider_disabled")
        if self._secret() is not None and not self.us.submit_enabled:
            return self._fail(V.NOT_CONFIGURED, "urlscan_submit_disabled")
        gate = self._gate(url)
        if isinstance(gate, ProviderOutcome):
            return gate
        result, key = gate, self._secret()
        deadline = deadline if deadline is not None else self._clock() + self.us.max_wait

        resp = self._send(self._build_request(result.share.scan_url, key), deadline, idempotent=False)  # type: ignore[arg-type]
        if isinstance(resp, ProviderOutcome):
            return resp
        failure = self._http_failure(resp)
        if failure is not None:
            return failure
        try:
            scan_id = parse_json_object(resp).get("uuid")
            if not isinstance(scan_id, str) or not _UUID.match(scan_id):
                raise BadResponse("uuid")
        except BadResponse:
            return self._fail(V.ERROR, "unexpected_response")

        wait = self.us.initial_wait
        while True:  # poll until the result exists or the deadline passes
            if self._clock() + wait >= deadline:
                return self._fail(V.TIMEOUT, "scan_pending")
            self._sleep(wait)
            wait = self.us.poll_interval
            req = HttpRequest("GET", f"https://urlscan.io/api/v1/result/{scan_id}/", {"api-key": key, "Accept": "application/json"})
            poll = self._send(req, deadline, idempotent=True, use_quota=False)
            if isinstance(poll, ProviderOutcome):
                return poll
            if poll.status == 404:  # not finished yet (behaviour not in the docs I could read: treated as "pending")
                continue
            return self._finish(poll, result)

    def _interpret(self, resp: HttpResponse, result: UrlResult) -> ProviderOutcome:
        data = parse_json_object(resp)
        try:
            verdict = data["verdicts"]["urlscan"]
            score = verdict["score"]
        except (KeyError, TypeError):
            return outcome(self.source, V.UNKNOWN, "urlscan_no_verdict")
        if isinstance(score, bool) or not isinstance(score, int) or not -100 <= score <= 100:
            raise BadResponse("score")
        cats = verdict.get("categories") if isinstance(verdict.get("categories"), list) else []
        bad_cat = bool({c.lower() for c in cats if isinstance(c, str)} & {"phishing", "malware"})
        if bad_cat or score >= self.us.listed_score:
            strength = max(score / 100 if score > 0 else 0.0, 0.8 if bad_cat else 0.0, 0.5)
            return outcome(self.source, V.LISTED, "urlscan_malicious",
                           [_signal(self.source, RiskCategory.PHISHING, "URLSCAN_MALICIOUS", strength, f"score={score}")])
        if score > 0:
            return outcome(self.source, V.SUSPICIOUS, "urlscan_suspicious",
                           [_signal(self.source, RiskCategory.PHISHING, "URLSCAN_MALICIOUS", score / 100, f"score={score}")])
        if score < 0:
            return outcome(self.source, V.CLEAN, "urlscan_legitimate_leaning")
        return outcome(self.source, V.NOT_LISTED, "urlscan_no_verdict")
