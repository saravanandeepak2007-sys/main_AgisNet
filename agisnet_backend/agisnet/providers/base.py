"""Shared engine for external threat-intelligence clients: privacy gate, quota, breaker, retry, status mapping.

Hard rules implemented ONCE here so no client can forget them:
  * never called for a Step 3 SKIPPED URL; only ``share.scan_url`` (the masked/sanitised form) is ever sent;
  * submit-type providers (those that make a third party fetch or publish the URL) need ``share.submit_allowed``;
  * a missing key, open breaker, exhausted quota, timeout, HTTP error or odd response is a FAILURE status, never CLEAN;
  * keys, URLs and response bodies are never logged.
"""
from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Dict, List, Optional, Union

from pydantic import SecretStr

from ..analyzers.urls.models import ProcessedUrl, ShareStatus, UrlResult
from ..contracts import ProviderStatus, ProviderVerdict, Signal, SignalSource
from ..resilience import CircuitBreaker, QuotaLimiter, RetryPolicy, call_with_retry
from .transport import HttpRequest, HttpResponse, Transport, TransportError, TransportTimeout

log = logging.getLogger("agisnet.providers.threat_intel")

_RETRYABLE_STATUS = frozenset({408, 500, 502, 503, 504})


@dataclass(frozen=True)
class ProviderOutcome:
    status: ProviderStatus
    signals: List[Signal] = field(default_factory=list)


@dataclass(frozen=True)
class ClientConfig:
    enabled: bool = True
    timeout: float = 4.0
    retry: RetryPolicy = field(default_factory=RetryPolicy)
    breaker_failures: int = 5
    breaker_reset_seconds: float = 60.0
    quota_per_minute: Optional[int] = None
    quota_per_day: Optional[int] = None


class _RetryableStatus(Exception):
    def __init__(self, response: HttpResponse) -> None:
        super().__init__("retryable_status")
        self.response = response


class _DeadlineExceeded(Exception):
    pass


class BadResponse(Exception):
    """The provider answered 200 but not in a shape we recognise. Becomes ERROR, never clean."""


def outcome(source: SignalSource, verdict: ProviderVerdict, detail: str, signals: Optional[List[Signal]] = None) -> ProviderOutcome:
    return ProviderOutcome(ProviderStatus(provider=source, verdict=verdict, detail=detail[:120]), signals or [])


def parse_json_object(resp: HttpResponse) -> Dict[str, Any]:
    try:
        data = json.loads(resp.body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):   # RecursionError: deeply nested JSON (raised by CPython 3.11's parser)
        raise BadResponse("not_json") from None
    if not isinstance(data, dict):
        raise BadResponse("not_object")
    return data


class ThreatIntelClient:
    source: SignalSource
    submit_type: bool = False  # True: a third party fetches/publishes the URL (needs share.submit_allowed)

    def __init__(
        self,
        api_key: Union[SecretStr, str, None],
        transport: Transport,
        config: Optional[ClientConfig] = None,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        breaker: Optional[CircuitBreaker] = None,
        limiter: Optional[QuotaLimiter] = None,
    ) -> None:
        self._key = api_key
        self.transport, self.config, self._clock, self._sleep = transport, config or ClientConfig(), clock, sleep
        c = self.config
        self.breaker = breaker or CircuitBreaker(c.breaker_failures, c.breaker_reset_seconds, clock)
        self.limiter = limiter or QuotaLimiter(c.quota_per_minute, c.quota_per_day, clock)

    def __repr__(self) -> str:  # never expose the key
        return f"{type(self).__name__}(configured={self._secret() is not None})"

    # -- subclass hooks -----------------------------------------------------------------
    def _build_request(self, scan_url: str, key: str) -> HttpRequest:  # pragma: no cover
        raise NotImplementedError

    def _interpret(self, resp: HttpResponse, result: UrlResult) -> ProviderOutcome:  # pragma: no cover
        raise NotImplementedError

    def _on_404(self) -> ProviderOutcome:
        return self._fail(ProviderVerdict.ERROR, "not_found")

    def now(self) -> float:
        """Current time on this client's clock (deadlines passed to ``check`` are absolute on this clock)."""
        return self._clock()

    # -- helpers --------------------------------------------------------------------------
    def _secret(self) -> Optional[str]:
        k = self._key.get_secret_value() if isinstance(self._key, SecretStr) else self._key
        k = (k or "").strip()
        return k or None

    def _fail(self, verdict: ProviderVerdict, detail: str) -> ProviderOutcome:
        return outcome(self.source, verdict, detail)

    def _gate(self, url: Any) -> Union[ProviderOutcome, UrlResult]:
        """Config + privacy checks. Returns an outcome to stop, or the UrlResult to proceed with."""
        result = url.result if isinstance(url, ProcessedUrl) else url
        if not isinstance(result, UrlResult):
            return self._fail(ProviderVerdict.UNKNOWN, "invalid_input")
        if self._secret() is None:
            return self._fail(ProviderVerdict.NOT_CONFIGURED, "no_api_key")
        if not self.config.enabled:
            return self._fail(ProviderVerdict.DISABLED, "provider_disabled")
        share = result.share
        if share.status == ShareStatus.SKIPPED or not share.scan_url or (self.submit_type and not share.submit_allowed):
            return self._fail(ProviderVerdict.SKIPPED_PRIVACY, "privacy_policy")
        return result

    def _send(self, request: HttpRequest, deadline: Optional[float], *, idempotent: bool, use_quota: bool = True) -> Union[HttpResponse, ProviderOutcome]:
        if not self.breaker.allow():
            return self._fail(ProviderVerdict.UNAVAILABLE, "circuit_open")
        if use_quota and not self.limiter.try_acquire():
            self.breaker.abandon_trial()
            return self._fail(ProviderVerdict.RATE_LIMITED, "local_quota")
        policy = self.config.retry if idempotent else RetryPolicy(max_attempts=1)

        def attempt(_n: int) -> HttpResponse:
            remaining = (deadline - self._clock()) if deadline is not None else self.config.timeout
            if remaining <= 0:
                raise _DeadlineExceeded()
            resp = self.transport.send(replace(request, timeout=min(self.config.timeout, remaining)))
            if resp.status in _RETRYABLE_STATUS:
                raise _RetryableStatus(resp)
            return resp

        try:
            resp = call_with_retry(attempt, policy=policy, retry_on=(TransportError, _RetryableStatus),
                                   deadline=deadline, clock=self._clock, sleep=self._sleep)
        except _DeadlineExceeded:
            self.breaker.abandon_trial()
            return self._fail(ProviderVerdict.TIMEOUT, "deadline_exceeded")
        except TransportTimeout:
            self.breaker.record_failure()
            return self._fail(ProviderVerdict.TIMEOUT, "timeout")
        except TransportError:
            self.breaker.record_failure()
            return self._fail(ProviderVerdict.UNAVAILABLE, "connection_error")
        except _RetryableStatus:
            self.breaker.record_failure()
            return self._fail(ProviderVerdict.UNAVAILABLE, "server_error")
        self.breaker.record_success()
        return resp

    def _http_failure(self, resp: HttpResponse) -> Optional[ProviderOutcome]:
        s = resp.status
        if s == 200:
            return None
        if s == 429:
            try:
                wait = float(resp.header("Retry-After") or 60)
            except ValueError:
                wait = 60.0
            if wait != wait or wait < 0:   # NaN or negative is not a usable instruction: fall back to the default (huge values are capped)
                wait = 60.0
            self.limiter.cool_down(wait)
            return self._fail(ProviderVerdict.RATE_LIMITED, "rate_limited")
        if s in (401, 403):
            return self._fail(ProviderVerdict.ERROR, "auth_failed")
        if s == 400:
            return self._fail(ProviderVerdict.ERROR, "bad_request")
        if s == 404:
            return self._on_404()
        if 300 <= s < 400:
            return self._fail(ProviderVerdict.ERROR, "unexpected_redirect")
        return self._fail(ProviderVerdict.ERROR, f"http_{s}")

    def _finish(self, resp: HttpResponse, result: UrlResult) -> ProviderOutcome:
        failure = self._http_failure(resp)
        if failure is not None:
            return failure
        try:
            return self._interpret(resp, result)
        except BadResponse:
            return self._fail(ProviderVerdict.ERROR, "unexpected_response")
        except Exception as exc:  # noqa: BLE001 - a parsing bug must fail closed, not crash the request
            log.warning("threat-intel parse failure provider=%s kind=%s", self.source.value, type(exc).__name__)
            return self._fail(ProviderVerdict.ERROR, "unexpected_response")

    # -- public ---------------------------------------------------------------------------
    def check(self, url: Union[ProcessedUrl, UrlResult], deadline: Optional[float] = None) -> ProviderOutcome:
        """``deadline`` is an absolute time on this client's clock."""
        gate = self._gate(url)
        if isinstance(gate, ProviderOutcome):
            return gate
        result = gate
        request = self._build_request(result.share.scan_url, self._secret())  # type: ignore[arg-type]
        resp = self._send(request, deadline, idempotent=True)
        out = resp if isinstance(resp, ProviderOutcome) else self._finish(resp, result)
        log.debug("threat-intel provider=%s url_id=%s verdict=%s", self.source.value, result.url_id, out.status.verdict.value)
        return out
