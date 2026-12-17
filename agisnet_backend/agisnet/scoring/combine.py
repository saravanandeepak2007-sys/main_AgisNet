"""Pure math for combining evidence. No I/O, no state."""
from __future__ import annotations

from typing import Iterable, List


def diminishing_sum(values: Iterable[float], discount: float) -> float:
    """Combine fractions in 0..1 where evidence overlaps (correlated sources).

    Strongest value counts fully; the 2nd counts ``discount``, the 3rd ``discount**2`` ... and each
    extra only fills the gap left by the strongest. Result is in 0..1, never below the strongest value,
    and never above 1. With discount 0 the extras are ignored; with 1 it becomes a noisy-OR.
    """
    xs: List[float] = sorted((min(1.0, max(0.0, v)) for v in values), reverse=True)
    if not xs:
        return 0.0
    top = xs[0]
    extra = sum((discount ** k) * x for k, x in enumerate(xs[1:], start=1))
    return min(1.0, top + (1.0 - top) * min(1.0, extra))


def noisy_or(values: Iterable[float]) -> float:
    """Independent-evidence combination: 1 - prod(1 - x). Used only across *different* groups."""
    p = 1.0
    for v in values:
        p *= 1.0 - min(1.0, max(0.0, v))
    return 1.0 - p


def round_half_up(x: float) -> int:
    return int(x + 0.5)
