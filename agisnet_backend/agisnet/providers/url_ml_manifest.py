"""Future URL-ML integration architecture (Step 9): the CONTRACTS a real model must satisfy. Nothing here runs a model.

What exists now
  * ``ModelManifest``      a strict, human-reviewed description of ONE model release: file hashes, feature order, class order,
                           training library versions, provenance, approval. It is the evidence that the final Enhancement phase fills in.
  * ``ManifestVerifier``   implements Step 4's ``UrlModelVerifier``. It checks that the files on disk are exactly the files the
                           manifest names (SHA-256) and that the manifest itself matches a hash the OPERATOR supplies from outside
                           the model folder. It reads bytes to hash them. It NEVER deserialises anything: no pickle, joblib or sklearn.
  * ``UrlFeatureExtractor``  the parity contract: the serving extractor must be the research project's own extractor, byte for byte.
  * ``ActivationEvidence`` / ``require_activation``  a closed gate: every item defaults to False and nothing in the backend turns one on.

What does NOT exist (final Enhancement phase)
  * A loader/runner, the real model files, the extractor, pinned ML dependencies, the trailing-slash parity investigation, calibration.
  * Any wiring: the orchestrator and the API never import this module, and a test keeps it that way. ML stays disabled.

Trust model: a manifest stored next to the model proves nothing, because whoever can replace the model can replace the manifest.
The trust anchor is ``expected_manifest_sha256``, which the operator records from a reviewed manifest and keeps OUTSIDE the model folder.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass, fields
from datetime import date
from pathlib import Path
from typing import List, Literal, Optional, Protocol, Sequence

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

MANIFEST_FILENAME = "model_manifest.json"
MAX_MANIFEST_BYTES = 64 * 1024
MAX_ARTIFACT_BYTES = 512 * 1024 * 1024
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,127}$")          # a plain file name: no slash, no backslash, no leading dot
_VERSION = re.compile(r"^\d+(\.\d+){1,3}([A-Za-z0-9.\-+]*)$")

# Every reason the verifier can return. Static strings only: nothing from a file is ever echoed.
REASONS = frozenset({"ok", "bad_model_dir", "manifest_missing", "manifest_unsafe", "manifest_too_large", "manifest_hash_mismatch",
                     "manifest_invalid", "not_approved", "file_missing", "file_unsafe", "file_too_large", "file_hash_mismatch", "io_error"})


class _Strict(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)


class FileRef(_Strict):
    filename: str
    sha256: str

    @field_validator("filename")
    @classmethod
    def _plain_name(cls, v: str) -> str:
        if not _NAME.match(v):
            raise ValueError("filename")
        return v

    @field_validator("sha256")
    @classmethod
    def _hex(cls, v: str) -> str:
        if not _SHA256.match(v):
            raise ValueError("sha256")
        return v


class TrainingEnvironment(_Strict):
    """The library versions the model was trained and pickled with. A pickle is only safe and valid under matching versions."""
    python: str
    scikit_learn: str
    numpy: str
    joblib: str

    @field_validator("python", "scikit_learn", "numpy", "joblib")
    @classmethod
    def _ver(cls, v: str) -> str:
        if not _VERSION.match(v):
            raise ValueError("version")
        return v


class Provenance(_Strict):
    source_project: str = Field(min_length=1, max_length=120)
    trained_on_summary: str = Field(min_length=1, max_length=300)
    reviewed_by: str = Field(min_length=1, max_length=80)
    reviewed_on: date
    review_notes: Optional[str] = Field(default=None, max_length=500)


class ModelManifest(_Strict):
    schema_version: Literal["1"]
    model_id: str
    model_version: str
    model_type: Literal["random_forest", "logistic_regression"]
    artifact: FileRef
    feature_spec: FileRef
    extractor_source: FileRef = Field(description="Hash of the research project's own feature-extractor file: the parity evidence")
    scaler: Optional[FileRef] = None
    feature_names: List[str] = Field(min_length=1, max_length=512)
    class_order: List[str] = Field(min_length=2, max_length=2, description="The model's classes_ order, exactly as trained")
    phishing_class: str
    input_view: Literal["sanitised_url"] = Field(description="The model only ever sees the Step 3 sanitised URL")
    decision_threshold: float = Field(gt=0.0, lt=1.0, description="NOT calibrated until the Enhancement phase says so")
    training_environment: TrainingEnvironment
    provenance: Provenance
    approval: Literal["unapproved", "approved"]

    @field_validator("model_id")
    @classmethod
    def _id(cls, v: str) -> str:
        if not _NAME.match(v):
            raise ValueError("model_id")
        return v

    @field_validator("model_version")
    @classmethod
    def _mv(cls, v: str) -> str:
        if not _VERSION.match(v):
            raise ValueError("model_version")
        return v

    @model_validator(mode="after")
    def _consistent(self) -> "ModelManifest":
        if len(set(self.feature_names)) != len(self.feature_names) or any(not n or len(n) > 80 for n in self.feature_names):
            raise ValueError("feature_names")
        if len(set(self.class_order)) != 2 or self.phishing_class not in self.class_order:
            raise ValueError("class_order")
        return self

    def referenced_files(self) -> List[FileRef]:
        return [f for f in (self.artifact, self.feature_spec, self.extractor_source, self.scaler) if f is not None]


@dataclass(frozen=True)
class ManifestVerification:
    """Satisfies Step 4's VerificationResult protocol (``ok``, ``reason``)."""
    ok: bool
    reason: str
    manifest: Optional[ModelManifest] = None


def _sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


class ManifestVerifier:
    """Integrity check only. Hashes bytes; never deserialises. Fails closed with a static reason code."""

    def __init__(self, expected_manifest_sha256: str) -> None:
        if not isinstance(expected_manifest_sha256, str) or not _SHA256.match(expected_manifest_sha256):
            raise ValueError("expected_manifest_sha256 must be 64 lowercase hex characters, recorded outside the model folder")
        self._expected = expected_manifest_sha256

    def verify(self, model_dir: Path) -> ManifestVerification:
        try:
            return self._verify(Path(model_dir))
        except (OSError, RuntimeError, ValueError):
            return ManifestVerification(False, "io_error")

    @staticmethod
    def _plain_file(directory: Path, name: str, max_bytes: int) -> Optional[str]:
        """None if the file is a regular, non-symlink file directly inside ``directory`` and small enough, else a reason."""
        p = directory / name
        if p.is_symlink():
            return "unsafe"
        if not p.exists():
            return "missing"
        if not p.is_file() or p.resolve().parent != directory:
            return "unsafe"
        if p.stat().st_size > max_bytes:
            return "too_large"
        return None

    def _verify(self, model_dir: Path) -> ManifestVerification:
        if not model_dir.is_dir():
            return ManifestVerification(False, "bad_model_dir")
        directory = model_dir.resolve()
        problem = self._plain_file(directory, MANIFEST_FILENAME, MAX_MANIFEST_BYTES)
        if problem:
            return ManifestVerification(False, {"missing": "manifest_missing", "unsafe": "manifest_unsafe", "too_large": "manifest_too_large"}[problem])
        raw = (directory / MANIFEST_FILENAME).read_bytes()
        if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), self._expected):
            return ManifestVerification(False, "manifest_hash_mismatch")          # the manifest is not the one the operator reviewed
        try:
            manifest = ModelManifest.model_validate(json.loads(raw))
        except (ValueError, ValidationError):
            return ManifestVerification(False, "manifest_invalid")
        if manifest.approval != "approved":
            return ManifestVerification(False, "not_approved")
        for ref in manifest.referenced_files():
            problem = self._plain_file(directory, ref.filename, MAX_ARTIFACT_BYTES)
            if problem:
                return ManifestVerification(False, {"missing": "file_missing", "unsafe": "file_unsafe", "too_large": "file_too_large"}[problem])
            if not hmac.compare_digest(_sha256_of(directory / ref.filename), ref.sha256):
                return ManifestVerification(False, "file_hash_mismatch")
        return ManifestVerification(True, "ok", manifest)


# --------------------------------------------------------------------------------------------- parity contract
class UrlFeatureExtractor(Protocol):
    """Serving-time feature extraction. It must reproduce the research project's extractor EXACTLY.

    * ``feature_names`` must equal ``ModelManifest.feature_names`` (same names, same order).
    * ``extract`` receives the Step 3 SANITISED URL and returns one number per feature, in that order.
    * The training/serving mismatch noted in the audit (trailing slash on bare hosts) and the effect of Step 3 masking on length,
      digit and special-character counts MUST be measured with the original extractor before any model runs. Not done yet.
    """

    feature_names: Sequence[str]

    def extract(self, sanitised_url: str) -> Sequence[float]:  # pragma: no cover - interface only
        ...


# --------------------------------------------------------------------------------------------- activation gate
@dataclass(frozen=True)
class ActivationEvidence:
    """Everything that must be true before URL ML may influence a verdict. ALL default to False; nothing in the backend sets one."""
    provenance_confirmed_by_owner: bool = False         # the model files are the ones the owner trained, from a known dataset
    manifest_verified: bool = False                     # ManifestVerifier returned ok for the exact files in use
    extractor_parity_tested: bool = False               # original extractor vs serving output compared, trailing slash resolved
    masking_effect_measured: bool = False               # accuracy checked on Step 3 sanitised URLs, not only raw ones
    dependencies_pinned_and_matching: bool = False      # pinned versions equal manifest.training_environment
    real_inference_tests_pass: bool = False             # tests with the real model: class order, probabilities, failure paths
    calibration_reviewed: bool = False                  # threshold and strength mapping reviewed on a labelled set
    security_review_done: bool = False                  # unsafe-load review of the model file format
    owner_approved_enablement: bool = False             # an explicit, recorded decision

    def blockers(self) -> List[str]:
        return [f.name for f in fields(self) if not getattr(self, f.name)]

    @property
    def may_enable(self) -> bool:
        return not self.blockers()


class ActivationBlocked(RuntimeError):
    """Raised instead of enabling ML. The message lists blocker NAMES only."""


def require_activation(evidence: ActivationEvidence) -> None:
    """The one door future wiring must pass through. Raises unless every item of evidence is True."""
    blockers = evidence.blockers()
    if blockers:
        raise ActivationBlocked("URL ML cannot be enabled; unmet: " + ", ".join(blockers))


CURRENT_EVIDENCE = ActivationEvidence()   # Step 9: nothing has been verified, so every item is False
