"""Bounded retry with exponential backoff + jitter. Pure; clock/sleep/random are injectable for tests."""
from __future__ import annotations

import random
import time
from dataclasses import dataclass
from typing import Callable, Optional, Tuple, Type, TypeVar

T = TypeVar("T")


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int = 2          # total tries including the first
    base_delay: float = 0.25       # seconds
    max_delay: float = 1.0
    jitter: float = 0.25           # +/- fraction of the delay

    def __post_init__(self) -> None:
        if not 1 <= self.max_attempts <= 5:
            raise ValueError("max_attempts must be 1..5")
        if self.base_delay < 0 or self.max_delay < self.base_delay or not 0 <= self.jitter <= 1:
            raise ValueError("invalid delay/jitter")

    def delay(self, attempt: int, rng: Callable[[], float] = random.random) -> float:
        d = min(self.max_delay, self.base_delay * (2 ** (attempt - 1)))
        return max(0.0, d * (1 + self.jitter * (2 * rng() - 1)))


def call_with_retry(
    fn: Callable[[int], T],
    *,
    policy: RetryPolicy,
    retry_on: Tuple[Type[BaseException], ...],
    deadline: Optional[float] = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    rng: Callable[[], float] = random.random,
) -> T:
    """Run ``fn(attempt)``; retry only on ``retry_on`` and only while the absolute ``deadline`` allows another try.

    The last exception is re-raised when attempts or time run out. Anything not in ``retry_on`` propagates at once.
    """
    attempt = 0
    while True:
        attempt += 1
        try:
            return fn(attempt)
        except retry_on:
            if attempt >= policy.max_attempts:
                raise
            wait = policy.delay(attempt, rng)
            if deadline is not None and clock() + wait >= deadline:
                raise
            sleep(wait)
