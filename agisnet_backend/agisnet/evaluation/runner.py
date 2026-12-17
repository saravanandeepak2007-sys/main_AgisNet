"""Run the existing engine over labelled examples. Local only: no network, no model, no logging of content."""
from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

from ..analyzers.messages import MessageRuleAnalyzer
from ..analyzers.urls import UrlConfig, extract_urls
from ..contracts import AnalysisRequestContext, RiskLevel
from ..scoring import RiskEngine, ScoringConfig
from .dataset import LabelledExample


@dataclass(frozen=True)
class ScoredExample:
    id: str
    label: str
    category: Optional[str]
    split: Optional[str]
    mode: str                      # "text" or "engine_inputs"
    score: int
    level: RiskLevel
    confidence: float
    coverage: float
    codes: Tuple[str, ...]         # reason codes only: never text

    @property
    def malicious(self) -> bool:
        return self.label == "malicious"


def score_examples(examples: Sequence[LabelledExample], config: Optional[ScoringConfig] = None) -> List[ScoredExample]:
    engine = RiskEngine(config or ScoringConfig())
    rules = MessageRuleAnalyzer()
    url_cfg = UrlConfig()
    out: List[ScoredExample] = []
    for ex in examples:
        signals, statuses = list(ex.signals), list(ex.statuses)
        if ex.text is not None:
            urls = list(extract_urls(ex.text, ex.kind, url_cfg).urls)
            analysis = rules.analyze(ex.text, urls=[u.result for u in urls], sender=ex.sender)
            r_sig, r_st = analysis.engine_inputs()
            signals, statuses, has_url = signals + r_sig, statuses + r_st, bool(urls)
        else:
            has_url = bool(ex.has_url)
        res = engine.analyze(signals, statuses, AnalysisRequestContext(has_url=has_url))
        out.append(ScoredExample(ex.id, ex.label, ex.category.value if ex.category else None, ex.split,
                                 "text" if ex.text is not None else "engine_inputs", res.risk_score, res.risk_level,
                                 res.confidence, res.coverage.value, tuple(r.code for r in res.reasons)))
    return out
