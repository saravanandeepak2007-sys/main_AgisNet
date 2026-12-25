"""Risk scoring engine: fake or real Signals + ProviderStatuses in, one AnalysisResult out.

Design rules (all enforced by tests):
  * Risk score (how dangerous) and confidence (how much we trust that score) are computed separately.
  * Evidence only ever ADDS risk. A CLEAN / NOT_LISTED answer never lowers a score; it only raises confidence.
  * Threat-intel providers share data, so their evidence is combined with a diminishing discount.
  * ML evidence is hard-capped and can never reach High alone or without real non-ML evidence.
  * UNKNOWN / ERROR / TIMEOUT / RATE_LIMITED / UNAVAILABLE / NOT_CONFIGURED never count as clean:
    they add no negative support, lower coverage, and a URL nobody could check gets a minimum risk.
  * There is no 'safe' output. A LOW score carries an assurance of none / limited / reasonable.
"""
from __future__ import annotations

from typing import Dict, List, Optional, Sequence, Tuple

from ..contracts import (
    CATEGORY_PRIORITY,
    SOURCE_GROUP,
    AnalysisRequestContext,
    AnalysisResult,
    ConfidenceLevel,
    CoverageReport,
    ProviderStatus,
    ProviderVerdict,
    Reason,
    RiskCategory,
    RiskLevel,
    Signal,
    SignalSource,
    SourceGroup,
)
from ..explain.explainer import build_reasons, build_recommendations, build_summary
from .combine import diminishing_sum, noisy_or, round_half_up
from .config import ScoringConfig


class _Parts:
    __slots__ = ("ti", "rules", "ml", "ml_raw")

    def __init__(self, ti: float, rules: float, ml: float, ml_raw: float):
        self.ti, self.rules, self.ml, self.ml_raw = ti, rules, ml, ml_raw


class RiskEngine:
    def __init__(self, config: Optional[ScoringConfig] = None):
        self.cfg = config or ScoringConfig.default()

    # ------------------------------------------------------------------ public
    def analyze(
        self,
        signals: Sequence[Signal],
        statuses: Sequence[ProviderStatus] = (),
        context: Optional[AnalysisRequestContext] = None,
    ) -> AnalysisResult:
        cfg = self.cfg
        ctx = context or AnalysisRequestContext()
        status_map, dup_conflict = self._normalise_statuses(statuses)
        valid, dropped = self._filter_signals(signals, status_map, ctx)
        inconsistent = dup_conflict or dropped > 0

        pts = {id(s): self._points(s) for s in valid}
        non_ml = [s for s in valid if s.group != SourceGroup.ML]

        # ---- coverage -------------------------------------------------------------
        answered, applicable, coverage = self._coverage(valid, status_map, ctx)

        # ---- global score ---------------------------------------------------------
        parts_all = self._parts(valid, pts)
        parts_non_ml = self._parts(non_ml, pts)
        total = noisy_or([parts_all.ti, parts_all.rules, parts_all.ml])
        non_ml_frac = noisy_or([parts_non_ml.ti, parts_non_ml.rules])

        # per-category scores (non-ML evidence + capped ML), used for reporting and the multi-category bonus
        cat_scores: Dict[RiskCategory, float] = {}
        cat_non_ml: Dict[RiskCategory, float] = {}
        for cat in RiskCategory:
            sig_c = [s for s in valid if s.category == cat]
            if sig_c:
                p = self._parts(sig_c, pts)
                cat_scores[cat] = noisy_or([p.ti, p.rules, p.ml]) * 100
                pn = self._parts([s for s in sig_c if s.group != SourceGroup.ML], pts)
                cat_non_ml[cat] = noisy_or([pn.ti, pn.rules]) * 100

        score = total * 100
        extra_cats = max(0, sum(1 for v in cat_non_ml.values() if v >= cfg.medium_min) - 1)
        if extra_cats and non_ml:
            score += min(cfg.multi_category_bonus_max, extra_cats * cfg.multi_category_bonus)

        caps: List[str] = []
        if parts_all.ml_raw > cfg.ml_group_cap_points + 1e-9:
            caps.append("ML_EVIDENCE_CAPPED")
        if score >= cfg.high_min and non_ml_frac * 100 < cfg.high_requires_non_ml_points:
            score = cfg.high_min - 1
            if "ML_EVIDENCE_CAPPED" not in caps:
                caps.append("ML_EVIDENCE_CAPPED")

        # ---- minimum-risk floors ---------------------------------------------------
        floors: List[str] = []
        for s in valid:
            floor = cfg.min_risk_floors.get(s.code)
            if floor is not None and s.strength >= cfg.floor_min_strength:
                if floor > score:
                    score = floor
                if f"{s.code}>={floor}" not in floors:
                    floors.append(f"{s.code}>={floor}")
                if floor > cat_scores.get(s.category, 0):
                    cat_scores[s.category] = float(floor)
        ti_sources = [x for x in applicable if SOURCE_GROUP[x] == SourceGroup.THREAT_INTEL]
        url_unverified = bool(
            ctx.has_url and ti_sources and not any(x in answered for x in ti_sources)
        )
        if url_unverified and cfg.url_unverified_floor > score:
            score = cfg.url_unverified_floor
            floors.append(f"URL_UNVERIFIED>={cfg.url_unverified_floor}")
        elif url_unverified:
            floors.append(f"URL_UNVERIFIED>={cfg.url_unverified_floor}")

        risk_score = max(0, min(100, round_half_up(score)))
        level = cfg.level_for(risk_score)
        cat_int = {c: max(0, min(100, round_half_up(v))) for c, v in cat_scores.items() if v > 0}
        primary = self._primary(cat_int)

        # ---- confidence ------------------------------------------------------------
        confidence, conflict = self._confidence(valid, non_ml_frac, status_map, answered, applicable, coverage.value)
        conf_level = (
            ConfidenceLevel.HIGH if confidence >= cfg.confidence_high_min
            else ConfidenceLevel.MEDIUM if confidence >= cfg.confidence_medium_min
            else ConfidenceLevel.LOW
        )
        assurance = self._assurance(level, risk_score, coverage.value, confidence, conflict, status_map, answered)

        # ---- explanations ----------------------------------------------------------
        reasons = build_reasons(
            signals=sorted(valid, key=lambda s: -pts[id(s)]),
            status_map=status_map,
            url_unverified=url_unverified,
            low_coverage=bool(applicable) and coverage.value < cfg.low_coverage_below,
            conflict=conflict,
            ml_capped="ML_EVIDENCE_CAPPED" in caps,
            inconsistent=inconsistent,
            no_threat=(level == RiskLevel.LOW and bool(answered) and not any(s.strength > 0 for s in non_ml)),
        )
        result = AnalysisResult(
            risk_score=risk_score,
            risk_level=level,
            confidence=round(confidence, 3),
            confidence_level=conf_level,
            coverage=coverage,
            primary_category=primary,
            category_scores=cat_int,
            reasons=reasons,
            summary=build_summary(level, primary, conf_level, coverage, assurance),
            recommended_actions=build_recommendations(level, reasons),
            provider_statuses=list(status_map.values()),
            floors_applied=floors,
            caps_applied=caps,
            low_risk_assurance=assurance,
        )
        return result

    # ------------------------------------------------------------------ helpers
    def _normalise_statuses(self, statuses: Sequence[ProviderStatus]) -> Tuple[Dict[SignalSource, ProviderStatus], bool]:
        """One status per source. If the caller sends conflicting duplicates, keep the failure (conservative)."""
        out: Dict[SignalSource, ProviderStatus] = {}
        conflict = False
        for st in statuses:
            prev = out.get(st.provider)
            if prev is None:
                out[st.provider] = st
            elif prev.verdict != st.verdict:
                conflict = True
                if prev.answered and not st.answered:
                    out[st.provider] = st
        return out, conflict

    def _filter_signals(self, signals, status_map, ctx) -> Tuple[List[Signal], int]:
        valid: List[Signal] = []
        dropped = 0
        for s in signals:
            if s.strength <= 0:
                continue
            src_cfg = self.cfg.sources[s.source]
            st = status_map.get(s.source)
            if src_cfg.needs_url and not ctx.has_url:
                dropped += 1
                continue
            if s.group == SourceGroup.THREAT_INTEL:
                # provider evidence needs a matching positive status; otherwise we cannot trust it
                if st is None or not st.verdict.is_positive:
                    dropped += 1
                    continue
            elif st is not None and not st.answered:
                dropped += 1
                continue
            elif st is not None and st.verdict.is_negative:
                dropped += 1
                continue
            valid.append(s)
        return valid, dropped

    def _points(self, s: Signal) -> float:
        base = self.cfg.sources[s.source].weight_points * s.strength
        return base * self.cfg.code_weight_multipliers.get(s.code, 1.0)

    def _parts(self, signals: Sequence[Signal], pts: Dict[int, float]) -> _Parts:
        cfg = self.cfg
        ti = [min(100.0, pts[id(s)]) / 100 for s in signals if s.group == SourceGroup.THREAT_INTEL]
        ru = [min(100.0, pts[id(s)]) / 100 for s in signals if s.group == SourceGroup.RULES]
        ml = [min(100.0, pts[id(s)]) / 100 for s in signals if s.group == SourceGroup.ML]
        ml_raw = diminishing_sum(ml, 0.5) * 100
        return _Parts(
            ti=diminishing_sum(ti, cfg.ti_correlation_discount),
            rules=diminishing_sum(ru, cfg.rules_correlation_discount),
            ml=min(ml_raw, cfg.ml_group_cap_points) / 100,
            ml_raw=ml_raw,
        )

    def _coverage(self, valid, status_map, ctx):
        cfg = self.cfg
        sig_sources = {s.source for s in valid}
        applicable: List[SignalSource] = []
        not_applicable: List[SignalSource] = []
        for src, sc in cfg.sources.items():
            if sc.expected and (ctx.has_url or not sc.needs_url):
                applicable.append(src)
            else:
                not_applicable.append(src)
        answered: List[SignalSource] = []
        failed: Dict[str, str] = {}
        missing: List[SignalSource] = []
        for src in list(applicable):
            st = status_map.get(src)
            if st is not None:
                if st.verdict == ProviderVerdict.DISABLED:
                    applicable.remove(src)
                    not_applicable.append(src)
                    continue
                if st.answered:
                    answered.append(src)
                else:
                    failed[src.value] = st.verdict.value
            elif src in sig_sources and SOURCE_GROUP[src] != SourceGroup.THREAT_INTEL:
                answered.append(src)  # rules/ML that emitted evidence obviously ran
            else:
                missing.append(src)
        total_w = sum(cfg.sources[x].coverage_weight for x in applicable)
        got_w = sum(cfg.sources[x].coverage_weight for x in answered)
        value = (got_w / total_w) if total_w > 0 else 0.0
        by_group: Dict[str, float] = {}
        for g in SourceGroup:
            members = [x for x in applicable if SOURCE_GROUP[x] == g]
            tw = sum(cfg.sources[x].coverage_weight for x in members)
            if tw > 0:
                by_group[g.value] = round(sum(cfg.sources[x].coverage_weight for x in members if x in answered) / tw, 3)
        report = CoverageReport(
            value=round(min(1.0, max(0.0, value)), 3),
            answered=answered,
            failed=failed,
            missing=missing,
            not_applicable=not_applicable,
            by_group=by_group,
        )
        return set(answered), applicable, report

    def _confidence(self, valid, non_ml_frac, status_map, answered, applicable, coverage_value) -> Tuple[float, bool]:
        cfg = self.cfg
        if not answered:
            return 0.0, False
        total_w = sum(cfg.sources[x].coverage_weight for x in applicable) or 1.0
        neg = 0.0
        for src, st in status_map.items():
            if src in answered and SOURCE_GROUP[src] != SourceGroup.ML and st.verdict.is_negative:
                w = cfg.sources[src].coverage_weight
                neg += w * (1.0 if st.verdict == ProviderVerdict.CLEAN else cfg.not_listed_negative_weight)
        negative_support = min(1.0, neg / total_w)
        support = max(non_ml_frac, negative_support)
        raw = cfg.confidence_coverage_weight * coverage_value + (1 - cfg.confidence_coverage_weight) * support
        if non_ml_frac >= cfg.decisive_evidence_min:
            raw = max(raw, cfg.decisive_confidence_floor)
        clean_sources = {src for src, st in status_map.items() if st.verdict == ProviderVerdict.CLEAN and src in answered}
        conflict = any(
            s.group != SourceGroup.ML and s.strength >= cfg.conflict_min_strength and (clean_sources - {s.source})
            for s in valid
        )
        if conflict:
            raw -= cfg.conflict_penalty
        groups = {SOURCE_GROUP[x] for x in answered}
        if groups == {SourceGroup.ML}:
            raw = min(raw, cfg.ml_only_confidence_cap)
        elif SourceGroup.THREAT_INTEL not in groups:
            raw = min(raw, cfg.rules_only_confidence_cap)
        return max(0.0, min(1.0, raw)), conflict

    def _assurance(self, level, risk_score, coverage_value, confidence, conflict, status_map, answered) -> Optional[str]:
        if level != RiskLevel.LOW:
            return None
        cfg = self.cfg
        ti_negative = sum(
            1 for src, st in status_map.items()
            if src in answered and SOURCE_GROUP[src] == SourceGroup.THREAT_INTEL and st.verdict.is_negative
        )
        if not answered or coverage_value < 0.5 or confidence < 0.35:
            return "none"
        if (
            coverage_value >= cfg.assurance_reasonable_coverage
            and confidence >= cfg.assurance_reasonable_confidence
            and ti_negative >= cfg.assurance_reasonable_min_ti_negative
            and not conflict
            and risk_score <= cfg.assurance_reasonable_max_score
        ):
            return "reasonable"
        return "limited"

    @staticmethod
    def _primary(cat_scores: Dict[RiskCategory, int]) -> Optional[RiskCategory]:
        if not cat_scores:
            return None
        best = max(cat_scores.values())
        if best < 10:
            return None
        for cat in CATEGORY_PRIORITY:
            if cat_scores.get(cat) == best:
                return cat
        return None
