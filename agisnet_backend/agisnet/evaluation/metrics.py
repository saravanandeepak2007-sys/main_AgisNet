"""Pure metric functions. Undefined values are None, never 0: a rate with no denominator is NOT "0%".

Positive class = "malicious". Every function here is checked against hand-computed values in the tests.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple


@dataclass(frozen=True)
class Confusion:
    tp: int
    fp: int
    tn: int
    fn: int

    @property
    def n(self) -> int:
        return self.tp + self.fp + self.tn + self.fn

    def as_dict(self) -> Dict[str, object]:
        wi = lambda k, n: _ci(k, n)  # noqa: E731
        return {
            "tp": self.tp, "fp": self.fp, "tn": self.tn, "fn": self.fn, "n": self.n,
            "precision": rate(self.tp, self.tp + self.fp), "precision_ci95": wi(self.tp, self.tp + self.fp),
            "recall": rate(self.tp, self.tp + self.fn), "recall_ci95": wi(self.tp, self.tp + self.fn),
            "false_positive_rate": rate(self.fp, self.fp + self.tn), "false_positive_rate_ci95": wi(self.fp, self.fp + self.tn),
            "f1": f1(self), "accuracy": rate(self.tp + self.tn, self.n),
        }


def _ci(k: int, n: int) -> Optional[List[float]]:
    w = wilson_interval(k, n)
    return None if w is None else [round(w[0], 4), round(w[1], 4)]


def rate(num: int, den: int) -> Optional[float]:
    return None if den <= 0 else num / den


def f1(c: Confusion) -> Optional[float]:
    d = 2 * c.tp + c.fp + c.fn
    return None if d == 0 else 2 * c.tp / d


def wilson_interval(k: int, n: int, z: float = 1.959964) -> Optional[Tuple[float, float]]:
    """95% Wilson score interval for k successes in n trials. None when n == 0. Wide when n is small: that is the point."""
    if n <= 0 or k < 0 or k > n:
        return None
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, centre - half), min(1.0, centre + half)


def confusion(is_malicious: Sequence[bool], flagged: Sequence[bool]) -> Confusion:
    if len(is_malicious) != len(flagged):
        raise ValueError("length mismatch")
    tp = fp = tn = fn = 0
    for m, f in zip(is_malicious, flagged):
        if m and f:
            tp += 1
        elif m:
            fn += 1
        elif f:
            fp += 1
        else:
            tn += 1
    return Confusion(tp, fp, tn, fn)


def roc_auc(scores: Sequence[float], is_malicious: Sequence[bool]) -> Optional[float]:
    """P(score of a random malicious example > score of a random benign one), ties count half. None if a class is missing."""
    pos = [s for s, m in zip(scores, is_malicious) if m]
    neg = [s for s, m in zip(scores, is_malicious) if not m]
    if not pos or not neg:
        return None
    wins = 0.0
    for p in pos:
        for q in neg:
            wins += 1.0 if p > q else 0.5 if p == q else 0.0
    return wins / (len(pos) * len(neg))


def score_bands(scores: Sequence[float], is_malicious: Sequence[bool], edges: Sequence[int]) -> List[Dict[str, object]]:
    """Per score band [lo, hi): how many examples, how many malicious, and the malicious share with its 95% interval.

    This describes the data. It is NOT a probability calibration: a risk score is not a probability.
    """
    out = []
    for lo, hi in zip(edges, edges[1:]):
        idx = [i for i, s in enumerate(scores) if lo <= s < hi]
        mal = sum(1 for i in idx if is_malicious[i])
        out.append({"band": [lo, hi], "n": len(idx), "malicious": mal, "malicious_share": rate(mal, len(idx)), "ci95": _ci(mal, len(idx))})
    return out
