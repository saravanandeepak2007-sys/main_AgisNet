"""Per-provider circuit breaker: stop hammering a provider that keeps failing."""
from __future__ import annotations

import threading
import time
from typing import Callable


class CircuitBreaker:
    """closed -> (N consecutive failures) -> open -> (reset_timeout) -> half-open (one trial) -> closed/open."""

    def __init__(self, failure_threshold: int = 5, reset_timeout: float = 60.0, clock: Callable[[], float] = time.monotonic):
        if failure_threshold < 1 or reset_timeout <= 0:
            raise ValueError("invalid breaker settings")
        self.failure_threshold, self.reset_timeout, self._clock = failure_threshold, reset_timeout, clock
        self._failures = 0
        self._opened_at = None  # type: ignore[var-annotated]
        self._trial_in_flight = False
        self._lock = threading.Lock()

    def allow(self) -> bool:
        with self._lock:
            if self._opened_at is None:
                return True
            if self._clock() - self._opened_at >= self.reset_timeout and not self._trial_in_flight:
                self._trial_in_flight = True  # half-open: exactly one trial request
                return True
            return False

    def abandon_trial(self) -> None:
        """The half-open trial never reached the provider (local quota or spent deadline): release it without counting a failure,
        otherwise the breaker would wait for a trial result that can never arrive and stay open forever."""
        with self._lock:
            self._trial_in_flight = False

    def record_success(self) -> None:
        with self._lock:
            self._failures, self._opened_at, self._trial_in_flight = 0, None, False

    def record_failure(self) -> None:
        with self._lock:
            self._failures += 1
            self._trial_in_flight = False
            if self._failures >= self.failure_threshold or self._opened_at is not None:
                self._opened_at = self._clock()

    @property
    def is_open(self) -> bool:
        with self._lock:
            return self._opened_at is not None
