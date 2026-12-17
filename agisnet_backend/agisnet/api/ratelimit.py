"""Keyed token-bucket rate limiter (in memory, thread-safe, bounded). Per process: run one worker, or add a shared store later."""
from __future__ import annotations

import math
import threading
import time
from collections import OrderedDict
from typing import Callable, Dict, Tuple


class KeyedRateLimiter:
    def __init__(self, per_minute: int, burst: int, *, max_keys: int = 10_000, clock: Callable[[], float] = time.monotonic) -> None:
        if per_minute < 1 or burst < 1 or max_keys < 1:
            raise ValueError("per_minute, burst and max_keys must be >= 1")
        self._rate = per_minute / 60.0
        self._burst = float(burst)
        self._max_keys, self._clock = max_keys, clock
        self._state: "OrderedDict[str, Tuple[float, float]]" = OrderedDict()  # key -> (tokens, last_seen)
        self._lock = threading.Lock()

    def acquire(self, key: str) -> Tuple[bool, int]:
        """(allowed, retry_after_seconds). The key is only ever used as a dict key; never logged by this class."""
        with self._lock:
            now = self._clock()
            tokens, last = self._state.get(key, (self._burst, now))
            tokens = min(self._burst, tokens + max(0.0, now - last) * self._rate)
            allowed = tokens >= 1.0
            if allowed:
                tokens -= 1.0
            self._state[key] = (tokens, now)
            self._state.move_to_end(key)
            while len(self._state) > self._max_keys:
                self._state.popitem(last=False)  # evict least recently seen
            retry = 0 if allowed else max(1, math.ceil((1.0 - tokens) / self._rate))
            return allowed, retry

    def __len__(self) -> int:
        with self._lock:
            return len(self._state)
