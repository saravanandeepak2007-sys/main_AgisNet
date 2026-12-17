"""Local quota guard (sliding minute + daily window + provider cooldown). Protects your API allowance."""
from __future__ import annotations

import threading
import time
from collections import deque
from typing import Callable, Deque, Optional


class QuotaLimiter:
    def __init__(self, per_minute: Optional[int] = None, per_day: Optional[int] = None, clock: Callable[[], float] = time.monotonic):
        for v in (per_minute, per_day):
            if v is not None and v < 1:
                raise ValueError("quota must be >= 1 or None")
        self.per_minute, self.per_day, self._clock = per_minute, per_day, clock
        self._minute: Deque[float] = deque()
        self._day: Deque[float] = deque()
        self._cooldown_until = 0.0
        self._lock = threading.Lock()

    def try_acquire(self) -> bool:
        """Reserve one request slot. False = do NOT call the provider."""
        with self._lock:
            now = self._clock()
            if now < self._cooldown_until:
                return False
            while self._minute and now - self._minute[0] >= 60:
                self._minute.popleft()
            while self._day and now - self._day[0] >= 86400:
                self._day.popleft()
            if self.per_minute is not None and len(self._minute) >= self.per_minute:
                return False
            if self.per_day is not None and len(self._day) >= self.per_day:
                return False
            self._minute.append(now)
            self._day.append(now)
            return True

    def cool_down(self, seconds: float, cap: float = 300.0) -> None:
        """Honour a provider's Retry-After (capped so a hostile header cannot silence us for long)."""
        with self._lock:
            self._cooldown_until = max(self._cooldown_until, self._clock() + max(0.0, min(float(seconds), cap)))
