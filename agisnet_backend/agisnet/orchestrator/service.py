"""Central orchestrator (Step 7): URL analyzer -> threat-intel providers -> message rules -> scoring engine -> AnalysisResult.

Framework-free and synchronous, so it is testable without HTTP. It composes existing pieces and adds NO scoring logic:
all weights, floors, caps and the unverified-link rule still live in the Step 2 engine.

Privacy: text, URLs and sender exist only in local variables for the duration of one call. Nothing is stored; the only
log line carries the verdict, counts and timing. Providers only ever see Step 3's ``scan_url`` (masked) and SKIPPED
URLs are never sent anywhere. URL ML never loads a model here (no verifier/runner is ever injected).
"""
from __future__ import annotations

import logging
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Sequence

from ..analyzers.messages import MessageRuleAnalyzer
from ..analyzers.urls import UrlConfig, extract_urls
from ..analyzers.urls.models import ProcessedUrl
from ..contracts import (
    AnalysisRequestContext, AnalysisResult, ProviderStatus, ProviderVerdict as V, RiskCategory, Signal, SignalSource,
)
from ..providers import (
    ClientConfig, GeminiClient, ProviderOutcome, ThreatIntelClient, ThreatIntelRunner, Transport, UrllibTransport, UrlIntelOutcome, UrlMlConfig,
    UrlMlProvider, build_clients, merge_outcomes,
)
from ..scoring import RiskEngine

log = logging.getLogger("agisnet.orchestrator")

_TI_FAILURE_DETAIL = "orchestrator_error"
KINDS = ("sms", "email", "text")
_ORDER = {src: i for i, src in enumerate(SignalSource)}      # canonical order of sources for the response
LINKS_NOT_CHECKED = "LINKS_NOT_CHECKED"


def is_effectively_empty(text: str) -> bool:
    """True for text with nothing a person could read: only whitespace, zero-width or other non-printable characters."""
    return not any(ch.isprintable() and not ch.isspace() for ch in text)


class AnalysisInputError(ValueError):
    """The caller passed something the orchestrator refuses (never contains the offending text)."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class OrchestratorConfig:
    max_message_chars: int = 5000
    max_urls: int = 5
    total_deadline_seconds: float = 8.0
    unchecked_links_strength: float = 0.45  # UNCALIBRATED: >5 links is rare in SMS; unchecked links must not read as Low


class AnalysisService:
    def __init__(
        self,
        *,
        clients: Sequence[ThreatIntelClient],
        gemini: Optional[GeminiClient] = None,
        rules: Optional[MessageRuleAnalyzer] = None,
        engine: Optional[RiskEngine] = None,
        url_ml: Optional[UrlMlProvider] = None,
        config: Optional[OrchestratorConfig] = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.cfg = config or OrchestratorConfig()
        self._runner = ThreatIntelRunner(list(clients))
        self._gemini = gemini
        self._sources = [c.source for c in clients]
        self._rules = rules or MessageRuleAnalyzer()
        self._engine = engine or RiskEngine()
        self._url_ml = url_ml or UrlMlProvider(UrlMlConfig())  # disabled; never given a verifier or a runner
        self._clock = clock
        self._url_cfg = UrlConfig(max_urls=self.cfg.max_urls, max_text_chars=max(100, self.cfg.max_message_chars))

    @classmethod
    def from_settings(cls, settings, transport: Optional[Transport] = None, **overrides) -> "AnalysisService":
        """Wire everything from Settings. ``transport`` defaults to the real HTTPS transport (it opens nothing until used);
        tests always inject a fake. Even with AGISNET_URL_ML_ENABLED=true no model is loaded (no verifier is wired)."""
        clients = build_clients(settings, transport or UrllibTransport())
        cfg = OrchestratorConfig(max_message_chars=settings.max_message_chars, max_urls=settings.max_urls_per_message,
                                 total_deadline_seconds=settings.total_deadline_seconds)
        gemini = GeminiClient(settings.gemini_api_key, transport or UrllibTransport(),
                              model=settings.gemini_model,
                              config=ClientConfig(timeout=settings.provider_timeout_seconds), enabled=settings.gemini_enabled)
        return cls(clients=clients, gemini=gemini, url_ml=UrlMlProvider(UrlMlConfig.from_settings(settings)), config=cfg, **overrides)

    # ------------------------------------------------------------------------------------------------------------
    def analyze(self, text: str, *, kind: str = "sms", sender: Optional[str] = None,
                allow_cloud_ai: bool = True, allow_external_url_intel: bool = True) -> AnalysisResult:
        if not isinstance(text, str):
            raise AnalysisInputError("invalid_text")
        if kind not in KINDS:
            raise AnalysisInputError("invalid_kind")
        if is_effectively_empty(text):
            raise AnalysisInputError("empty_message")
        if len(text) > self.cfg.max_message_chars:
            raise AnalysisInputError("message_too_long")
        started = self._clock()

        # Run model advice alongside URL checks and keep it inside the request's total analysis budget.
        gemini_ready = bool(self._gemini and self._gemini.configured)
        gemini_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="gemini") if gemini_ready and allow_cloud_ai else None
        gemini_future = gemini_pool.submit(self._gemini.analyze, text) if gemini_pool and self._gemini else None
        consent_status = None
        if gemini_ready and not allow_cloud_ai and self._gemini is not None:
            consent_status = ProviderStatus(
                provider=SignalSource.GEMINI, verdict=V.DISABLED,
                detail="user_consent_not_granted" if self._gemini.enabled else "provider_disabled",
            )

        extraction = extract_urls(text, kind, self._url_cfg)
        processed = list(extraction.urls)
        results = [p.result for p in processed]

        per_url = self._intel_for_all(processed, allow_external_url_intel=allow_external_url_intel)
        signals, statuses = merge_outcomes(per_url)
        if consent_status is not None:
            statuses.append(consent_status)
        if gemini_future is not None:
            remaining = max(0.0, self.cfg.total_deadline_seconds - (self._clock() - started))
            try:
                model_out = gemini_future.result(timeout=remaining)
            except FutureTimeout:
                model_out = ProviderOutcome(ProviderStatus(provider=SignalSource.GEMINI, verdict=V.TIMEOUT, detail="deadline_exceeded"))
            except Exception:
                model_out = ProviderOutcome(ProviderStatus(provider=SignalSource.GEMINI, verdict=V.ERROR, detail="provider_error"))
            if model_out.status.verdict != V.NOT_CONFIGURED:
                signals.extend(model_out.signals)
                statuses.append(model_out.status)
            gemini_pool.shutdown(wait=False, cancel_futures=True)

        rules = self._rules.analyze(text, urls=results, sender=sender)
        rule_signals, rule_status = list(rules.signals), rules.status
        if extraction.truncated:  # some links were never looked at: fail closed, and say so
            rule_signals.append(Signal(source=SignalSource.MESSAGE_RULES, category=RiskCategory.PHISHING, code=LINKS_NOT_CHECKED,
                                       strength=self.cfg.unchecked_links_strength, note="more_links_than_checked"))
            if not rule_status.verdict.is_positive:  # the engine drops rule evidence whose status is negative/unanswered
                rule_status = ProviderStatus(provider=SignalSource.MESSAGE_RULES, verdict=V.SUSPICIOUS, detail="links_not_all_checked")

        # Providers finish in a different order every run. Fix the order of the lists so the API response is reproducible
        # (a client UI and a golden test must not depend on thread timing). Order only: no value is touched.
        all_signals = sorted(signals + rule_signals, key=lambda s: (_ORDER[s.source], s.code, -s.strength))
        all_statuses = sorted(statuses + [rule_status], key=lambda s: (_ORDER[s.provider], s.verdict.value, s.detail))
        result = self._engine.analyze(all_signals, all_statuses, AnalysisRequestContext(has_url=bool(processed)))
        log.info("analysis done score=%d level=%s confidence=%s urls=%d truncated_urls=%s ms=%d",
                 result.risk_score, result.risk_level.value, result.confidence_level.value, len(processed),
                 extraction.truncated, int((self._clock() - started) * 1000))
        return result

    def analyze_email(self, *, sender: str, subject: str, body: str,
                      allow_cloud_ai: bool = False, allow_external_url_intel: bool = True) -> AnalysisResult:
        """Analyze structured email fields through the shared rules, providers and RiskEngine."""
        if not all(isinstance(value, str) for value in (sender, subject, body)):
            raise AnalysisInputError("invalid_email")
        text = f"Subject: {subject}\n\n{body}"
        return self.analyze(text, kind="email", sender=sender or None, allow_cloud_ai=allow_cloud_ai,
                            allow_external_url_intel=allow_external_url_intel)

    # ------------------------------------------------------------------------------------------------------------
    def _intel_for_all(self, processed: List[ProcessedUrl], *, allow_external_url_intel: bool = True) -> List[UrlIntelOutcome]:
        if not processed:
            return []
        budget = self.cfg.total_deadline_seconds
        with ThreadPoolExecutor(max_workers=len(processed), thread_name_prefix="url") as pool:
            futures = [pool.submit(self._intel_for_one, p, budget, allow_external_url_intel) for p in processed]
            return [f.result() for f in futures]  # _intel_for_one never raises

    def _intel_for_one(self, p: ProcessedUrl, budget: float, allow_external_url_intel: bool = True) -> UrlIntelOutcome:
        url_id = p.result.url_id
        try:
            if allow_external_url_intel:
                out = self._runner.check_url(p, budget)
                by_source: Dict[SignalSource, ProviderOutcome] = dict(out.by_source)
            else:
                by_source = {
                    source: ProviderOutcome(ProviderStatus(provider=source, verdict=V.SKIPPED_PRIVACY,
                                                           detail="user_consent_not_granted"))
                    for source in self._sources
                }
        except Exception as exc:  # noqa: BLE001 - one broken URL must not take the whole analysis down
            log.warning("threat-intel fan-out failed kind=%s", type(exc).__name__)
            by_source = {s: ProviderOutcome(ProviderStatus(provider=s, verdict=V.ERROR, detail=_TI_FAILURE_DETAIL)) for s in self._sources}
        try:
            ml = self._url_ml.assess(p)
            by_source[SignalSource.URL_ML] = ProviderOutcome(ml.status, list(ml.signals))
        except Exception as exc:  # noqa: BLE001
            log.warning("url-ml adapter failed kind=%s", type(exc).__name__)
            by_source[SignalSource.URL_ML] = ProviderOutcome(ProviderStatus(provider=SignalSource.URL_ML, verdict=V.ERROR, detail=_TI_FAILURE_DETAIL))
        return UrlIntelOutcome(url_id, by_source)
