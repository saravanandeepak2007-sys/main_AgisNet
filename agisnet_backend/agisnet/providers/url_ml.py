"""Optional URL ML provider (Step 4): STRUCTURE ONLY. It never loads, opens or executes a model file.

What it does
  * Decides, for one processed URL, which Step 2 contract objects to emit: a ``ProviderStatus`` for the
    ``URL_ML`` source and (only after a real, verified prediction) a capped-by-the-engine ``Signal``.
  * Respects Step 3: SKIPPED URLs are never scored; only the Step 3 *sanitised* URL is ever handed to a runner.
  * Fails closed: disabled / unconfigured / unverified / broken => a failure status and NO signal.
    A failure is never a "legitimate" result.

What it deliberately does NOT do (deferred to the final Enhancement phase)
  * Verify model provenance, load a model, or run inference. There is no default verifier or runner here.
    A model can run only if a caller injects BOTH a ``UrlModelVerifier`` and a ``runner_factory``; configuration
    alone can never switch real inference on.
  * Match training-time URL shape (e.g. the trailing-slash difference) - needs the original feature extractor.
  * Import joblib / pickle / sklearn / numpy / pandas, read files, use the network or read environment variables.

Runner contract (for the future verified runner): ``predict_phishing_probability(sanitised_url) -> float`` in
0..1 where HIGHER = MORE PHISHING-LIKE. The runner owns the class-order mapping (the research project uses
label 0 = phishing, 1 = legitimate; predict_proba columns follow ``classes_`` order). That mapping is unverified.
"""
from __future__ import annotations

import logging
import math
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, List, Optional, Protocol, Union

from ..analyzers.urls.models import ProcessedUrl, ShareStatus, UrlResult
from ..contracts import ProviderStatus, ProviderVerdict, RiskCategory, Signal, SignalSource

log = logging.getLogger("agisnet.providers.url_ml")

SIGNAL_CODE = "URL_ML_SUSPICIOUS"


class UrlMlState(str, Enum):
    DISABLED = "disabled"
    NO_MODEL_DIR = "no_model_dir"
    MODEL_DIR_INVALID = "model_dir_invalid"
    NOT_VERIFIED = "not_verified"  # enabled + valid dir, but no verifier injected / verification not passed
    LOAD_FAILED = "load_failed"
    READY = "ready"


class VerificationResult(Protocol):
    ok: bool
    reason: str


class UrlModelVerifier(Protocol):
    def verify(self, model_dir: Path) -> VerificationResult:  # pragma: no cover - interface only
        ...


class UrlModelRunner(Protocol):
    def predict_phishing_probability(self, sanitised_url: str) -> float:  # pragma: no cover - interface only
        ...


RunnerFactory = Callable[[Path], UrlModelRunner]


@dataclass(frozen=True)
class UrlMlConfig:
    enabled: bool = False
    model_dir: Optional[Path] = None
    ml_project_root: Optional[Path] = None
    # UNCALIBRATED: probabilities are not real-world accuracy. Probability at/under this adds no risk evidence.
    score_threshold: float = 0.5

    def __post_init__(self) -> None:
        if not 0.0 <= self.score_threshold < 1.0:
            raise ValueError("score_threshold must be in [0, 1)")

    @classmethod
    def from_settings(cls, settings: Any, score_threshold: float = 0.5) -> "UrlMlConfig":
        """Copy only the attributes; reads nothing from the environment."""
        return cls(
            enabled=bool(settings.url_ml_enabled),
            model_dir=settings.url_ml_model_dir,
            ml_project_root=settings.ml_project_root,
            score_threshold=score_threshold,
        )


@dataclass(frozen=True)
class UrlMlOutcome:
    status: ProviderStatus
    signals: List[Signal] = field(default_factory=list)


def resolve_model_dir(model_dir: Optional[Path], ml_project_root: Optional[Path]) -> Optional[Path]:
    """Resolve the configured directory without reading anything in it. None = unusable.

    Relative paths are taken relative to ``ml_project_root`` (required for them). The resolved directory (symlinks
    followed) must exist and, when a project root is configured, stay inside it - no ``..`` or symlink escape.
    """
    if model_dir is None:
        return None
    try:
        p = Path(model_dir).expanduser()
        root = Path(ml_project_root).expanduser().resolve() if ml_project_root is not None else None
        if not p.is_absolute():
            if root is None:
                return None
            p = root / p
        p = p.resolve()
        if not p.is_dir():
            return None
        if root is not None and p != root and root not in p.parents:
            return None
        return p
    except (OSError, RuntimeError, ValueError):
        return None


def _status(verdict: ProviderVerdict, detail: str) -> ProviderStatus:
    return ProviderStatus(provider=SignalSource.URL_ML, verdict=verdict, detail=detail)


def _valid_probability(value: Any) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    f = float(value)
    if math.isnan(f) or math.isinf(f) or not 0.0 <= f <= 1.0:
        return None
    return f


class UrlMlProvider:
    """Nothing happens at construction: no verification, no model load, no file access."""

    def __init__(
        self,
        config: Optional[UrlMlConfig] = None,
        verifier: Optional[UrlModelVerifier] = None,
        runner_factory: Optional[RunnerFactory] = None,
    ) -> None:
        self.config = config or UrlMlConfig()
        self._verifier = verifier
        self._runner_factory = runner_factory
        self._runner: Optional[UrlModelRunner] = None
        self._failed: Optional[UrlMlState] = None  # sticky: a failed verification/load is not retried per request

    # ------------------------------------------------------------------ state (no model access)
    def state(self) -> UrlMlState:
        cfg = self.config
        if not cfg.enabled:
            return UrlMlState.DISABLED
        if cfg.model_dir is None:
            return UrlMlState.NO_MODEL_DIR
        if resolve_model_dir(cfg.model_dir, cfg.ml_project_root) is None:
            return UrlMlState.MODEL_DIR_INVALID
        if self._runner is not None:
            return UrlMlState.READY
        if self._failed is not None:
            return self._failed
        return UrlMlState.NOT_VERIFIED  # nothing injected, or injected but verified lazily on first real use

    # ------------------------------------------------------------------ main entry point
    def assess(self, url: Union[ProcessedUrl, UrlResult]) -> UrlMlOutcome:
        result = url.result if isinstance(url, ProcessedUrl) else url
        if not isinstance(result, UrlResult):
            return UrlMlOutcome(_status(ProviderVerdict.UNKNOWN, "invalid_input"))

        st = self.state()
        if st is UrlMlState.DISABLED:
            return self._unavailable(ProviderVerdict.NOT_CONFIGURED, "url_ml_disabled", result)
        if st is UrlMlState.NO_MODEL_DIR:
            return self._unavailable(ProviderVerdict.NOT_CONFIGURED, "url_ml_no_model_dir", result)
        if st is UrlMlState.MODEL_DIR_INVALID:
            return self._unavailable(ProviderVerdict.NOT_CONFIGURED, "url_ml_model_dir_invalid", result)

        # privacy first: Step 3 decisions are honoured before anything else, even before a model is touched
        if result.share.status == ShareStatus.SKIPPED:
            return UrlMlOutcome(_status(ProviderVerdict.SKIPPED_PRIVACY, "privacy_policy"))
        if not result.sanitized_url or result.scheme not in ("http", "https", "ftp", "ftps"):
            return UrlMlOutcome(_status(ProviderVerdict.UNKNOWN, "unsupported_url"))

        if st in (UrlMlState.NOT_VERIFIED, UrlMlState.LOAD_FAILED):
            runner = self._ensure_runner()
            if runner is None:
                return self._unavailable(
                    ProviderVerdict.UNAVAILABLE,
                    "url_ml_load_failed" if self._failed is UrlMlState.LOAD_FAILED else "url_ml_not_verified",
                    result,
                )
        else:
            runner = self._runner
        return self._predict(runner, result)  # type: ignore[arg-type]

    # ------------------------------------------------------------------ internals
    def _unavailable(self, verdict: ProviderVerdict, detail: str, result: UrlResult) -> UrlMlOutcome:
        log.debug("url_ml unavailable url_id=%s reason=%s", result.url_id, detail)
        return UrlMlOutcome(_status(verdict, detail))

    def _ensure_runner(self) -> Optional[UrlModelRunner]:
        """Verify then build the runner, only if BOTH were injected, only once, only on first real use."""
        if self._runner is not None:
            return self._runner
        if self._failed is not None or self._verifier is None or self._runner_factory is None:
            return None
        model_dir = resolve_model_dir(self.config.model_dir, self.config.ml_project_root)
        if model_dir is None:
            return None
        try:
            verdict = self._verifier.verify(model_dir)
            if not bool(getattr(verdict, "ok", False)):
                log.warning("url_ml verification failed reason=%s", _safe_reason(getattr(verdict, "reason", "")))
                self._failed = UrlMlState.NOT_VERIFIED
                return None
        except Exception as exc:  # noqa: BLE001 - verifier is external code; fail closed
            log.warning("url_ml verifier raised %s", type(exc).__name__)
            self._failed = UrlMlState.NOT_VERIFIED
            return None
        try:
            self._runner = self._runner_factory(model_dir)
        except Exception as exc:  # noqa: BLE001
            log.warning("url_ml loader raised %s", type(exc).__name__)
            self._failed = UrlMlState.LOAD_FAILED
            return None
        return self._runner

    def _predict(self, runner: UrlModelRunner, result: UrlResult) -> UrlMlOutcome:
        # only the Step 3 sanitised URL ever reaches the runner; the original never leaves ProcessedUrl
        try:
            raw = runner.predict_phishing_probability(result.sanitized_url)  # type: ignore[arg-type]
        except Exception as exc:  # noqa: BLE001
            log.warning("url_ml prediction raised %s url_id=%s", type(exc).__name__, result.url_id)
            return UrlMlOutcome(_status(ProviderVerdict.ERROR, "prediction_error"))
        p = _valid_probability(raw)
        if p is None:
            log.warning("url_ml invalid model output url_id=%s", result.url_id)
            return UrlMlOutcome(_status(ProviderVerdict.ERROR, "invalid_model_output"))
        thr = self.config.score_threshold
        if p <= thr:
            # NOT_LISTED, never CLEAN: a low model score is weak negative evidence and is not proof of safety
            return UrlMlOutcome(_status(ProviderVerdict.NOT_LISTED, "model_score_not_elevated"))
        strength = min(1.0, (p - thr) / (1.0 - thr))  # linear, uncalibrated; the engine caps the ML contribution
        signal = Signal(
            source=SignalSource.URL_ML, category=RiskCategory.PHISHING, code=SIGNAL_CODE,
            strength=round(strength, 4), note=f"model_score={p:.2f}",
        )
        return UrlMlOutcome(_status(ProviderVerdict.SUSPICIOUS, "model_score_elevated"), [signal])


def _safe_reason(text: Any) -> str:
    s = str(text)[:60]
    return "".join(c if c.isalnum() or c in "_-. " else "?" for c in s)
