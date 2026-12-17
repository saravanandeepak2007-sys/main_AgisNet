"""Calibration report + parameter sweep. REPORT ONLY: nothing here changes, writes or recommends a scoring value.

Honesty rules enforced in code:
  * Metrics are WITHHELD (None) unless each class has at least ``min_per_class`` examples. With ``allow_small=True`` they are shown
    but the report is stamped PIPELINE_CHECK_ONLY, i.e. "the plumbing works", never "the system is accurate".
  * Undefined rates are None. Every proportion carries a Wilson 95% interval so small samples look as uncertain as they are.
  * Sweeps never touch the test split (tuning on it would leak), never write a config, and never name a "best" value.
  * Reports contain ids, counts and reason codes only: never message text.
"""
from __future__ import annotations

import hashlib
from typing import Dict, Iterable, List, Optional, Sequence

from ..contracts import RiskLevel
from ..scoring import ScoringConfig
from .dataset import LabelledExample
from .metrics import confusion, rate, roc_auc, score_bands, wilson_interval
from .runner import ScoredExample, score_examples

REPORT_SCHEMA = "agisnet.calibration.report/1"
DEFAULT_MIN_PER_CLASS = 200
MIN_PER_CATEGORY = 30
MAX_LISTED_ERRORS = 200
NOTICE = ("REPORT ONLY. No weight, threshold or floor was changed, applied or recommended. A person must review this and edit "
          "ScoringConfig deliberately. Results describe THIS dataset only.")

# scalar ScoringConfig fields a sweep may vary (a floor is addressed as "floor:CODE"). Structural fields are not sweepable.
SWEEPABLE = frozenset({
    "medium_min", "high_min", "ml_group_cap_points", "high_requires_non_ml_points", "url_unverified_floor", "floor_min_strength",
    "ti_correlation_discount", "rules_correlation_discount", "multi_category_bonus", "multi_category_bonus_max",
    "conflict_penalty", "conflict_min_strength", "decisive_evidence_min", "rules_only_confidence_cap", "ml_only_confidence_cap",
})


def config_digest(cfg: ScoringConfig) -> str:
    return hashlib.sha256(cfg.model_dump_json().encode()).hexdigest()


def _flagged_medium(s: ScoredExample) -> bool:
    return s.level != RiskLevel.LOW


def _flagged_high(s: ScoredExample) -> bool:
    return s.level == RiskLevel.HIGH


def _point(scored: Sequence[ScoredExample], flag) -> Dict[str, object]:
    c = confusion([s.malicious for s in scored], [flag(s) for s in scored])
    d = c.as_dict()
    cats: Dict[str, Dict[str, object]] = {}
    for cat in sorted({s.category for s in scored if s.malicious and s.category}):
        rows = [s for s in scored if s.malicious and s.category == cat]
        hit = sum(1 for s in rows if flag(s))
        enough = len(rows) >= MIN_PER_CATEGORY
        w = wilson_interval(hit, len(rows))
        cats[cat] = {"n": len(rows), "detected": hit, "enough_data": enough,
                     "recall": rate(hit, len(rows)) if enough else None,
                     "recall_ci95": [round(w[0], 4), round(w[1], 4)] if (enough and w) else None}
    d["by_category"] = cats
    return d


def _split(examples: Sequence[LabelledExample], split: str) -> List[LabelledExample]:
    if split not in ("all", "dev", "test"):
        raise ValueError("split must be all, dev or test")
    return [e for e in examples if split == "all" or e.split == split]


def _sufficiency(scored: Sequence[ScoredExample], min_per_class: int) -> Dict[str, object]:
    mal = sum(1 for s in scored if s.malicious)
    ben = len(scored) - mal
    reasons = []
    if mal < min_per_class:
        reasons.append(f"malicious examples {mal} < {min_per_class}")
    if ben < min_per_class:
        reasons.append(f"benign examples {ben} < {min_per_class}")
    return {"ok": not reasons, "min_per_class": min_per_class, "malicious": mal, "benign": ben, "reasons": reasons}


def build_report(examples: Sequence[LabelledExample], config: Optional[ScoringConfig] = None, *, dataset_sha256: Optional[str] = None,
                 min_per_class: int = DEFAULT_MIN_PER_CLASS, allow_small: bool = False, split: str = "all",
                 thresholds: Iterable[int] = range(0, 101, 5), band_edges: Sequence[int] = (0, 15, 30, 45, 65, 80, 101)) -> Dict[str, object]:
    cfg = config or ScoringConfig()
    chosen = _split(examples, split)
    scored = score_examples(chosen, cfg)
    suff = _sufficiency(scored, min_per_class)
    show = bool(suff["ok"]) or allow_small
    status = ("OK_FOR_REVIEW" if suff["ok"] else
              "PIPELINE_CHECK_ONLY_NOT_AN_ACCURACY_CLAIM" if allow_small else "INSUFFICIENT_DATA_METRICS_WITHHELD")

    report: Dict[str, object] = {
        "schema": REPORT_SCHEMA, "status": status, "notice": NOTICE, "applied": False, "recommendation": None,
        "dataset": {"sha256": dataset_sha256, "split": split, "n": len(scored),
                    "malicious": suff["malicious"], "benign": suff["benign"],
                    "by_mode": {m: sum(1 for s in scored if s.mode == m) for m in ("text", "engine_inputs")},
                    "by_split": {k: sum(1 for s in scored if s.split == k) for k in ("dev", "test")},
                    "malicious_by_category": {c: sum(1 for s in scored if s.malicious and s.category == c)
                                              for c in sorted({s.category for s in scored if s.category})}},
        "sufficiency": suff,
        "scoring_config": {"version": cfg.version, "sha256": config_digest(cfg), "medium_min": cfg.medium_min, "high_min": cfg.high_min,
                           "ml_group_cap_points": cfg.ml_group_cap_points, "url_unverified_floor": cfg.url_unverified_floor,
                           "min_risk_floors": dict(sorted(cfg.min_risk_floors.items()))},
        "calibrated": False,
        "metrics": None,
    }
    if not show:
        return report

    ml = [s.malicious for s in scored]
    scores = [s.score for s in scored]
    low_cov = [s for s in scored if s.coverage < cfg.low_coverage_below]
    fp_ids = sorted(s.id for s in scored if not s.malicious and _flagged_medium(s))
    fn_ids = sorted(s.id for s in scored if s.malicious and not _flagged_medium(s))
    keep = ("tp", "fp", "tn", "fn", "precision", "recall", "false_positive_rate", "f1")
    report["metrics"] = {
        "positive_class": "malicious",
        "medium_or_higher": _point(scored, _flagged_medium),
        "high_only": _point(scored, _flagged_high),
        "roc_auc": roc_auc(scores, ml),
        "score_threshold_sweep": [{"score_at_or_above": t,
                                   **{k: v for k, v in confusion(ml, [sc >= t for sc in scores]).as_dict().items() if k in keep}}
                                  for t in thresholds],
        "score_bands": score_bands(scores, ml, band_edges),
        "low_coverage": {"below": cfg.low_coverage_below, "n": len(low_cov), "malicious": sum(1 for s in low_cov if s.malicious),
                         "flagged_medium_or_higher": sum(1 for s in low_cov if _flagged_medium(s))},
        "errors_at_medium_or_higher": {"false_positive_count": len(fp_ids), "false_negative_count": len(fn_ids),
                                       "false_positive_ids": fp_ids[:MAX_LISTED_ERRORS],
                                       "false_negative_ids": fn_ids[:MAX_LISTED_ERRORS]},
    }
    return report


def sweep_config(examples: Sequence[LabelledExample], field: str, values: Sequence[float], base: Optional[ScoringConfig] = None, *,
                 min_per_class: int = DEFAULT_MIN_PER_CLASS, allow_small: bool = False) -> Dict[str, object]:
    """Evaluate the same dataset under different values of ONE setting. Reports; never applies, writes or picks a best value."""
    base = base or ScoringConfig()
    is_floor = field.startswith("floor:")
    code = field.split(":", 1)[1] if is_floor else ""
    if is_floor:
        if code not in base.min_risk_floors:
            raise ValueError("unknown floor code")
    elif field not in SWEEPABLE:
        raise ValueError("field is not sweepable")
    if not values or len(values) > 50:
        raise ValueError("provide between 1 and 50 values")
    pool = [e for e in examples if e.split != "test"]          # the test split is never used for tuning (it would leak)
    if not pool:
        raise ValueError("no non-test examples available for a sweep")
    results: List[Dict[str, object]] = []
    for v in values:
        entry: Dict[str, object] = {"value": v}
        try:
            data = base.model_dump()
            if is_floor:
                data["min_risk_floors"] = {**data["min_risk_floors"], code: int(v)}
            else:
                data[field] = v
            cfg = ScoringConfig.model_validate(data)
        except Exception:                                      # noqa: BLE001 - never echo the validator's message
            entry["status"] = "rejected_by_config_validation"
            results.append(entry)
            continue
        scored = score_examples(pool, cfg)
        suff = _sufficiency(scored, min_per_class)
        entry["status"] = "evaluated"
        entry["sufficiency_ok"] = suff["ok"]
        if suff["ok"] or allow_small:
            entry["medium_or_higher"] = {k: x for k, x in _point(scored, _flagged_medium).items() if k != "by_category"}
            entry["high_only"] = {k: x for k, x in _point(scored, _flagged_high).items() if k != "by_category"}
        else:
            entry["metrics"] = None
        results.append(entry)
    return {"schema": REPORT_SCHEMA + ".sweep", "notice": NOTICE, "applied": False, "recommendation": None, "field": field,
            "base_config_sha256": config_digest(base), "examples_used": len(pool), "test_split_excluded": True,
            "status": "PIPELINE_CHECK_ONLY_NOT_AN_ACCURACY_CLAIM" if allow_small else "SWEEP_FOR_REVIEW", "results": results}
