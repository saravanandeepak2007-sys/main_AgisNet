"""Runs the configured clients for a URL concurrently under one total deadline, and merges results across URLs.

This is NOT the Step 7 orchestrator (no message parsing, no scoring, no endpoints): it only fans a URL out to providers.
A thread cannot be killed, so a provider that overruns the deadline is reported as TIMEOUT and abandoned; every real
transport call is itself bounded by the per-request timeout, so abandoned threads end shortly after.
"""
from __future__ import annotations

import logging
import time
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Sequence, Tuple, Union

from ..analyzers.urls.models import ProcessedUrl, UrlResult
from ..contracts import ProviderStatus, ProviderVerdict as V, Signal, SignalSource
from .base import ClientConfig, ProviderOutcome, ThreatIntelClient, outcome
from .clients import SafeBrowsingClient, UrlhausClient, UrlscanClient, UrlscanConfig, VirusTotalClient, WebRiskClient
from .transport import Transport

log = logging.getLogger("agisnet.providers.runner")


@dataclass(frozen=True)
class UrlIntelOutcome:
    url_id: str
    by_source: Dict[SignalSource, ProviderOutcome]


class ThreatIntelRunner:
    def __init__(self, clients: Sequence[ThreatIntelClient], clock: Callable[[], float] = time.monotonic) -> None:
        self.clients, self._clock = list(clients), clock

    def check_url(self, url: Union[ProcessedUrl, UrlResult], total_deadline_seconds: float = 8.0) -> UrlIntelOutcome:
        result = url.result if isinstance(url, ProcessedUrl) else url
        out: Dict[SignalSource, ProviderOutcome] = {}
        if not self.clients:
            return UrlIntelOutcome(result.url_id, out)
        pool = ThreadPoolExecutor(max_workers=len(self.clients), thread_name_prefix="ti")
        try:
            futures = {pool.submit(c.check, url, c.now() + total_deadline_seconds): c for c in self.clients}
            done, pending = wait(futures, timeout=total_deadline_seconds)
            for fut in done:
                c = futures[fut]
                try:
                    out[c.source] = fut.result()
                except Exception as exc:  # noqa: BLE001 - a client bug must not take the request down
                    log.warning("threat-intel client crashed provider=%s kind=%s", c.source.value, type(exc).__name__)
                    out[c.source] = outcome(c.source, V.ERROR, "client_exception")
            for fut in pending:
                out[futures[fut].source] = outcome(futures[fut].source, V.TIMEOUT, "deadline_exceeded")
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
        return UrlIntelOutcome(result.url_id, out)


_RANK = {V.LISTED: 0, V.SUSPICIOUS: 1, V.UNKNOWN: 2, V.ERROR: 2, V.TIMEOUT: 2, V.RATE_LIMITED: 2, V.UNAVAILABLE: 2,
         V.NOT_CONFIGURED: 2, V.SKIPPED_PRIVACY: 2, V.NOT_LISTED: 3, V.CLEAN: 4, V.DISABLED: 5}


def merge_outcomes(per_url: Sequence[UrlIntelOutcome]) -> Tuple[List[Signal], List[ProviderStatus]]:
    """Message-level view for the Step 2 engine, from one outcome set per URL.

    Per provider the WORST outcome wins: a listing on any URL beats everything; if any URL could not be checked (and none
    was flagged) the provider is reported as failed, so one unverified link is never hidden by a clean sibling. The
    strongest signal per provider is kept (one provider counts once, as in Step 2).
    """
    statuses: Dict[SignalSource, ProviderStatus] = {}
    signals: Dict[SignalSource, Signal] = {}
    for u in per_url:
        for src, o in u.by_source.items():
            cur = statuses.get(src)
            if cur is None or _RANK[o.status.verdict] < _RANK[cur.verdict]:
                statuses[src] = o.status
            for s in o.signals:
                if src not in signals or s.strength > signals[src].strength:
                    signals[src] = s
    # a provider whose kept status is not positive must not carry a signal (Step 2 would ignore it as inconsistent)
    final_signals = [s for src, s in signals.items() if statuses[src].verdict.is_positive]
    return final_signals, list(statuses.values())


def build_clients(settings, transport: Transport, *, urlscan: Optional[UrlscanConfig] = None,
                  clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep) -> List[ThreatIntelClient]:
    """Create the four clients from Settings (SecretStr keys). Nothing is called here. urlscan submissions stay OFF unless enabled."""
    t = settings.provider_timeout_seconds
    common = dict(clock=clock, sleep=sleep)
    clients = [
        WebRiskClient(settings.web_risk_api_key, transport, ClientConfig(timeout=t, enabled=settings.web_risk_enabled), **common),
        UrlhausClient(settings.urlhaus_auth_key, transport, ClientConfig(timeout=t, enabled=settings.urlhaus_enabled), **common),
        VirusTotalClient(settings.virustotal_api_key, transport, ClientConfig(timeout=t, enabled=settings.virustotal_enabled,
                                                                               quota_per_minute=4, quota_per_day=500), **common),
        UrlscanClient(settings.urlscan_api_key, transport, ClientConfig(timeout=t, enabled=settings.urlscan_enabled),
                      urlscan=urlscan or UrlscanConfig(), **common),
    ]
    if settings.google_safe_browsing_api_key is not None:
        clients.append(SafeBrowsingClient(settings.google_safe_browsing_api_key, transport,
                                          ClientConfig(timeout=t, enabled=settings.safe_browsing_enabled, quota_per_minute=60), **common))
    return clients
