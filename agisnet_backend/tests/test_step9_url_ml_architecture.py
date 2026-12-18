"""Step 9: the FUTURE URL-ML architecture. ML stays disabled; nothing here loads or runs a real model.

The "model" files in these tests are harmless fake bytes (and one deliberately hostile pickle that must NEVER be executed).
"""
import ast
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from agisnet.analyzers.urls import process_url
from agisnet.contracts import ProviderVerdict as V
from agisnet.providers import url_ml_manifest as M
from agisnet.providers.url_ml import UrlMlConfig, UrlMlProvider, UrlMlState
from agisnet.providers.url_ml_manifest import (ActivationBlocked, ActivationEvidence, ManifestVerifier, ModelManifest, require_activation)

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "contracts" / "url_ml_manifest.TEMPLATE.json"
URL = process_url("http://sbi-kyc-update.top/login")


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def make_release(tmp_path, *, approval="approved", artifact=b"FAKE-MODEL-BYTES", tweak=None):
    """A model folder with fake files plus a manifest that matches them. Returns (dir, manifest_sha256, manifest_dict)."""
    d = tmp_path / "model"
    d.mkdir(parents=True)
    files = {"rf_model.joblib": artifact, "feature_spec.json": b'{"features": ["a", "b"]}', "extract_url_features.py": b"# fake extractor\n"}
    for name, data in files.items():
        (d / name).write_bytes(data)
    manifest = {
        "schema_version": "1", "model_id": "url-rf", "model_version": "0.1.0", "model_type": "random_forest",
        "artifact": {"filename": "rf_model.joblib", "sha256": sha(files["rf_model.joblib"])},
        "feature_spec": {"filename": "feature_spec.json", "sha256": sha(files["feature_spec.json"])},
        "extractor_source": {"filename": "extract_url_features.py", "sha256": sha(files["extract_url_features.py"])},
        "scaler": None, "feature_names": ["a", "b"], "class_order": ["0", "1"], "phishing_class": "0", "input_view": "sanitised_url",
        "decision_threshold": 0.5,
        "training_environment": {"python": "3.11.9", "scikit_learn": "1.5.1", "numpy": "1.26.4", "joblib": "1.4.2"},
        "provenance": {"source_project": "FAKE test project", "trained_on_summary": "synthetic", "reviewed_by": "tester",
                       "reviewed_on": "2026-12-13", "review_notes": None},
        "approval": approval}
    if tweak:
        tweak(manifest)
    raw = json.dumps(manifest).encode()
    (d / M.MANIFEST_FILENAME).write_bytes(raw)
    return d, sha(raw), manifest


# ======================================================================== the manifest schema
def valid(tmp_path):
    return make_release(tmp_path)[2]


def test_a_complete_manifest_is_accepted(tmp_path):
    m = ModelManifest.model_validate(valid(tmp_path))
    assert m.phishing_class == "0" and [f.filename for f in m.referenced_files()] == ["rf_model.joblib", "feature_spec.json", "extract_url_features.py"]


@pytest.mark.parametrize("change", [
    {"schema_version": "2"}, {"model_type": "xgboost"}, {"input_view": "raw_url"}, {"approval": "maybe"}, {"decision_threshold": 0.0},
    {"decision_threshold": 1.0}, {"decision_threshold": -0.1}, {"feature_names": []}, {"feature_names": ["a", "a"]}, {"feature_names": [""]},
    {"feature_names": ["f%d" % i for i in range(513)]}, {"class_order": ["0"]}, {"class_order": ["0", "0"]}, {"class_order": ["0", "1", "2"]},
    {"phishing_class": "9"}, {"model_id": "../evil"}, {"model_id": "a b"}, {"model_version": "latest"}, {"surprise": 1},
    {"artifact": {"filename": "../rf.joblib", "sha256": "a" * 64}}, {"artifact": {"filename": "sub/rf.joblib", "sha256": "a" * 64}},
    {"artifact": {"filename": "sub\\rf.joblib", "sha256": "a" * 64}}, {"artifact": {"filename": ".hidden", "sha256": "a" * 64}},
    {"artifact": {"filename": "rf.joblib", "sha256": "A" * 64}}, {"artifact": {"filename": "rf.joblib", "sha256": "a" * 63}},
    {"artifact": {"filename": "rf.joblib"}}, {"extractor_source": None},
    {"training_environment": {"python": "3.11", "scikit_learn": "latest", "numpy": "1.26", "joblib": "1.4"}},
    {"provenance": {"source_project": "", "trained_on_summary": "x", "reviewed_by": "y", "reviewed_on": "2026-01-01"}},
    {"provenance": {"source_project": "p", "trained_on_summary": "x", "reviewed_by": "y", "reviewed_on": "not a date"}},
])
def test_invalid_manifests_are_rejected_without_echoing_the_input(tmp_path, change):
    data = {**valid(tmp_path), **change}
    with pytest.raises(Exception) as e:
        ModelManifest.model_validate(data)
    assert "evil" not in str(e.value) and "not a date" not in str(e.value)


def test_manifest_is_immutable(tmp_path):
    m = ModelManifest.model_validate(valid(tmp_path))
    with pytest.raises(Exception):
        m.approval = "approved"          # type: ignore[misc]


def test_template_has_every_field_and_fails_validation():
    t = json.loads(TEMPLATE.read_text(encoding='utf-8'))
    assert t.pop("_comment")
    assert set(t) == set(ModelManifest.model_fields), "template and schema drifted apart"
    assert t["approval"] == "unapproved"
    with pytest.raises(Exception):
        ModelManifest.model_validate(t)          # placeholders must never validate, so nobody can ship the template by accident
    with pytest.raises(Exception):
        ModelManifest.model_validate(json.loads(TEMPLATE.read_text(encoding='utf-8')))          # and the _comment key alone makes it invalid


# ======================================================================== the verifier
def test_verifier_requires_a_proper_operator_hash():
    for bad in ("", "abc", "Z" * 64, "A" * 64, "a" * 63, None, 123):
        with pytest.raises(ValueError):
            ManifestVerifier(bad)  # type: ignore[arg-type]


def test_a_matching_release_verifies(tmp_path):
    d, h, _ = make_release(tmp_path)
    r = ManifestVerifier(h).verify(d)
    assert r.ok and r.reason == "ok" and r.manifest.model_id == "url-rf"


def check(tmp_path, reason, *, prep=None, **kw):
    d, h, _ = make_release(tmp_path, **kw)
    if prep:
        r0 = prep(d, h)
        h = r0 if isinstance(r0, str) else h               # a prep step may return a replacement operator hash
    r = ManifestVerifier(h).verify(d)
    assert (r.ok, r.reason) == (False, reason), (r.ok, r.reason)
    assert r.reason in M.REASONS and str(d) not in r.reason


def test_every_failure_has_a_static_reason(tmp_path):
    check(tmp_path / "a", "manifest_missing", prep=lambda d, h: (d / M.MANIFEST_FILENAME).unlink())
    check(tmp_path / "b", "manifest_hash_mismatch", prep=lambda d, h: "0" * 64)
    check(tmp_path / "c", "manifest_hash_mismatch", prep=lambda d, h: (d / M.MANIFEST_FILENAME).write_bytes(b'{"approval":"approved"}'))
    check(tmp_path / "d", "not_approved", approval="unapproved")
    check(tmp_path / "e", "file_missing", prep=lambda d, h: (d / "rf_model.joblib").unlink())
    check(tmp_path / "f", "file_hash_mismatch", prep=lambda d, h: (d / "rf_model.joblib").write_bytes(b"TAMPERED"))
    check(tmp_path / "g", "file_hash_mismatch", prep=lambda d, h: (d / "extract_url_features.py").write_bytes(b"# a different extractor\n"))
    check(tmp_path / "h", "file_hash_mismatch", prep=lambda d, h: (d / "feature_spec.json").write_bytes(b"{}"))


def test_invalid_json_and_oversized_manifest_and_bad_dir_fail_closed(tmp_path, monkeypatch):
    d, _, _ = make_release(tmp_path / "x")
    raw = b"{ not json"
    (d / M.MANIFEST_FILENAME).write_bytes(raw)
    assert ManifestVerifier(sha(raw)).verify(d).reason == "manifest_invalid"
    big = b" " * (M.MAX_MANIFEST_BYTES + 1)
    (d / M.MANIFEST_FILENAME).write_bytes(big)
    assert ManifestVerifier(sha(big)).verify(d).reason == "manifest_too_large"
    assert ManifestVerifier("a" * 64).verify(tmp_path / "does-not-exist").reason == "bad_model_dir"
    f = tmp_path / "afile"
    f.write_text("x")
    assert ManifestVerifier("a" * 64).verify(f).reason == "bad_model_dir"
    d2, h2, _ = make_release(tmp_path / "y")
    monkeypatch.setattr(M, "MAX_ARTIFACT_BYTES", 5)
    assert ManifestVerifier(h2).verify(d2).reason == "file_too_large"


def test_symlinks_and_directories_are_refused(tmp_path):
    outside = tmp_path / "outside.joblib"
    outside.write_bytes(b"FAKE-MODEL-BYTES")

    def swap_in_symlink(d, h):
        (d / "rf_model.joblib").unlink()
        (d / "rf_model.joblib").symlink_to(outside)                         # same bytes, same hash: only the symlink is wrong
    check(tmp_path / "s1", "file_unsafe", prep=swap_in_symlink)

    def manifest_symlink(d, h):
        real = tmp_path / "real_manifest.json"
        real.write_bytes((d / M.MANIFEST_FILENAME).read_bytes())
        (d / M.MANIFEST_FILENAME).unlink()
        (d / M.MANIFEST_FILENAME).symlink_to(real)
    check(tmp_path / "s2", "manifest_unsafe", prep=manifest_symlink)

    def dir_instead_of_file(d, h):
        (d / "feature_spec.json").unlink()
        (d / "feature_spec.json").mkdir()
    check(tmp_path / "s3", "file_unsafe", prep=dir_instead_of_file)


def test_the_verifier_never_raises_and_never_echoes_paths(tmp_path, monkeypatch):
    d, h, _ = make_release(tmp_path)
    monkeypatch.setattr(M, "_sha256_of", lambda p: (_ for _ in ()).throw(OSError("disk on fire /secret/path")))
    r = ManifestVerifier(h).verify(d)
    assert (r.ok, r.reason) == (False, "io_error") and "secret" not in r.reason


def test_a_hostile_pickle_with_a_matching_hash_is_verified_but_never_executed(tmp_path):
    """The verifier only hashes. A pickle that would write a marker file if loaded must leave no marker."""
    marker = tmp_path / "EXECUTED"
    hostile = (b"cos\nsystem\n(S'touch " + str(marker).encode() + b"'\ntR.")                    # classic pickle code-execution payload
    d, h, _ = make_release(tmp_path / "rel", artifact=hostile)
    r = ManifestVerifier(h).verify(d)
    assert r.ok and not marker.exists(), "the verifier must never deserialise the model"


# ======================================================================== the seam with Step 4's provider (fakes only)
class FakeRunner:
    def __init__(self, p=0.9):
        self.p, self.seen = p, []

    def predict_phishing_probability(self, sanitised_url):
        self.seen.append(sanitised_url)
        return self.p


def provider(tmp_path, *, verifier, factory, release=None):
    d = release or make_release(tmp_path)[0]
    cfg = UrlMlConfig(enabled=True, model_dir=d, ml_project_root=d.parent)
    return UrlMlProvider(cfg, verifier=verifier, runner_factory=factory)


def test_manifest_verifier_plugs_into_the_provider_and_a_fake_runner_produces_a_capped_signal(tmp_path):
    d, h, _ = make_release(tmp_path)
    runner = FakeRunner(0.9)
    p = provider(tmp_path, verifier=ManifestVerifier(h), factory=lambda dir: runner, release=d)
    out = p.assess(URL)
    assert out.status.verdict == V.SUSPICIOUS and out.signals and out.signals[0].code == "URL_ML_SUSPICIOUS" and p.state() is UrlMlState.READY
    assert runner.seen == [URL.result.sanitized_url] and "parcel" not in "".join(runner.seen)              # only the sanitised URL, once


def test_a_failed_verification_means_no_runner_no_signal_and_a_failure_status(tmp_path):
    d, h, _ = make_release(tmp_path)
    (d / "rf_model.joblib").write_bytes(b"TAMPERED")
    built = []
    p = provider(tmp_path, verifier=ManifestVerifier(h), factory=lambda dir: built.append(dir) or FakeRunner(), release=d)
    out = p.assess(URL)
    assert out.status.verdict == V.UNAVAILABLE and not out.signals and not built, "the runner must not even be built"
    assert out.status.verdict not in (V.CLEAN, V.NOT_LISTED)
    assert p.assess(URL).status.detail == "url_ml_not_verified"               # sticky: a failed verification is not retried per request


def test_a_wrong_operator_hash_blocks_everything(tmp_path):
    d, h, _ = make_release(tmp_path)
    built = []
    p = provider(tmp_path, verifier=ManifestVerifier("f" * 64), factory=lambda dir: built.append(1) or FakeRunner(), release=d)
    assert p.assess(URL).signals == [] and not built


def test_without_a_runner_factory_a_verified_model_still_cannot_run(tmp_path):
    d, h, _ = make_release(tmp_path)
    p = provider(tmp_path, verifier=ManifestVerifier(h), factory=None, release=d)
    out = p.assess(URL)
    assert not out.signals and out.status.verdict != V.CLEAN and p.state() is not UrlMlState.READY


def test_an_unapproved_manifest_cannot_enable_inference(tmp_path):
    d, h, _ = make_release(tmp_path, approval="unapproved")
    built = []
    p = provider(tmp_path, verifier=ManifestVerifier(h), factory=lambda dir: built.append(1) or FakeRunner(), release=d)
    assert not p.assess(URL).signals and not built


# ======================================================================== the closed activation gate
def test_activation_gate_defaults_closed_and_needs_all_nine_items():
    ev = ActivationEvidence()
    names = ev.blockers()
    assert len(names) == 9 and not ev.may_enable
    for n in names:                                                         # any single item is not enough
        assert not ActivationEvidence(**{n: True}).may_enable
    assert ActivationEvidence(**{n: True for n in names}).may_enable
    one_missing = {n: True for n in names[1:]}
    assert ActivationEvidence(**one_missing).blockers() == [names[0]]


def test_require_activation_raises_with_names_only():
    with pytest.raises(ActivationBlocked) as e:
        require_activation(ActivationEvidence(manifest_verified=True))
    assert "manifest_verified" not in str(e.value) and "extractor_parity_tested" in str(e.value) and "owner_approved_enablement" in str(e.value)
    require_activation(ActivationEvidence(**{n: True for n in ActivationEvidence().blockers()}))          # all true: no raise


def test_the_recorded_evidence_for_this_build_is_all_false():
    """Step 9 pin. Flipping any of these is an Enhancement-phase decision with its own evidence, never a test edit."""
    assert M.CURRENT_EVIDENCE == ActivationEvidence() and not M.CURRENT_EVIDENCE.may_enable
    assert set(M.CURRENT_EVIDENCE.blockers()) == {"provenance_confirmed_by_owner", "manifest_verified", "extractor_parity_tested",
                                                  "masking_effect_measured", "dependencies_pinned_and_matching", "real_inference_tests_pass",
                                                  "calibration_reviewed", "security_review_done", "owner_approved_enablement"}


# ======================================================================== ML stays disabled and unwired
def _imports(p):
    out = set()
    for n in ast.walk(ast.parse(p.read_text(encoding='utf-8'))):
        if isinstance(n, ast.Import):
            out |= {a.name for a in n.names}
        elif isinstance(n, ast.ImportFrom) and n.module:
            out.add(("." * n.level) + n.module)
    return out


def test_the_manifest_module_never_imports_anything_that_can_load_a_model_or_reach_a_network():
    banned = {"joblib", "pickle", "cPickle", "dill", "cloudpickle", "sklearn", "numpy", "pandas", "scipy", "torch", "onnx", "onnxruntime", "subprocess",
              "socket", "ssl", "http", "urllib", "urllib.request", "requests", "httpx", "fastapi", "os", "importlib", "ctypes", "marshal", "shelve"}
    assert not ({m.split(".")[0] for m in _imports(ROOT / "agisnet/providers/url_ml_manifest.py")} & banned)
    src = (ROOT / "agisnet/providers/url_ml_manifest.py").read_text(encoding='utf-8')
    assert "load(" not in src.replace("json.loads", "").replace("model_validate", "") and "eval(" not in src and "exec(" not in src


def test_nothing_that_runs_in_production_imports_the_manifest_module():
    names = ("url_ml_manifest", "ManifestVerifier", "require_activation", "ActivationEvidence")
    for pkg in ("agisnet/api", "agisnet/orchestrator", "agisnet/scoring", "agisnet/analyzers", "agisnet/resilience", "agisnet/evaluation"):
        for p in (ROOT / pkg).rglob("*.py"):
            assert not any(n in p.read_text(encoding='utf-8') for n in names), p
    assert "url_ml_manifest" not in (ROOT / "agisnet/providers/__init__.py").read_text(encoding='utf-8')
    for p in (ROOT / "agisnet/providers").glob("*.py"):
        if p.name != "url_ml_manifest.py":
            assert "url_ml_manifest" not in p.read_text(encoding='utf-8'), p


def test_starting_the_whole_backend_with_ml_switched_on_still_loads_no_model_library(tmp_path):
    from ml_isolation import run_isolated
    body = (
        "import pickle\n"                                     # stdlib logging.handlers imports it anyway; what matters is that nothing CALLS it
        "def _boom(*a, **k): raise AssertionError('deserialisation attempted')\n"
        "pickle.load = pickle.loads = pickle.Unpickler = _boom\n"
        "from agisnet.core.settings import Settings\n"
        "from agisnet.api.app import create_app\n"
        "from agisnet.orchestrator import AnalysisService\n"
        "from agisnet.providers import HttpResponse\n"
        "class T:\n"
        "    def send(self, r): return HttpResponse(404, {}, b'{}')\n"
        "s = Settings(_env_file=None, env='dev', app_token_secret='z'*40, url_ml_enabled=True, url_ml_model_dir=%r, ml_project_root=%r)\n"
        "svc = AnalysisService.from_settings(s, T())\n"
        "r = svc.analyze('Pay now at http://parcel-fee-check.top/pay')\n"
        "ml = [x for x in r.provider_statuses if x.provider.value == 'url_ml']\n"
        "print('MLSTATUS', [(x.verdict.value, x.detail) for x in ml], 'SIGNALS', [x.code for x in r.reasons if x.code == 'URL_ML_SUSPICIOUS'])\n"
        % (str(tmp_path), str(tmp_path)))
    r = run_isolated(body, watch_root=ROOT / "agisnet", sys_path=[ROOT])
    assert r["returncode"] == 0, r["stderr"]
    line = [l for l in r["stdout"].splitlines() if l.startswith("MLSTATUS")][0]
    assert r["violations"] == [] and r["loaded"] == [], r
    assert "SIGNALS []" in line and ("not_configured" in line or "unavailable" in line), line


def test_scoring_defaults_that_bound_ml_are_untouched():
    from agisnet.scoring import ScoringConfig
    c = ScoringConfig()
    assert (c.ml_group_cap_points, c.high_requires_non_ml_points, c.url_unverified_floor) == (25, 40, 30)
    with pytest.raises(ValueError):
        ScoringConfig(ml_group_cap_points=65)


def test_plan_document_lists_the_gate_items_and_the_order_of_work():
    doc = (ROOT / "docs" / "URL_ML_INTEGRATION_PLAN.md").read_text(encoding="utf-8")
    for needle in ("DISABLED", "never deserialises", "expected_manifest_sha256", "trailing-slash", "require_activation", "ML alone never produces High".lower(),
                   "joblib and pickle", "extract_url_features.py", "outside the model folder"):
        assert needle.lower() in doc.lower(), needle


def test_a_symlink_that_stays_inside_the_model_folder_is_still_refused(tmp_path):
    """Only the explicit symlink check stops this one: the target is in the same folder and its hash matches."""
    d, h, m = make_release(tmp_path)
    (d / "alias.joblib").symlink_to(d / "rf_model.joblib")
    m["artifact"]["filename"] = "alias.joblib"                                       # hash is still correct: same bytes
    raw = json.dumps(m).encode()
    (d / M.MANIFEST_FILENAME).write_bytes(raw)
    r = ManifestVerifier(sha(raw)).verify(d)
    assert (r.ok, r.reason) == (False, "file_unsafe")


# ======================================================================== the isolation helper itself (so the three checks above cannot rot)
def _probe_package(tmp_path, source):
    pkg = tmp_path / "probe_pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text(source)
    return pkg


def test_isolation_helper_flags_an_ml_import_made_by_watched_code_even_when_the_environment_preloaded_it(tmp_path):
    from ml_isolation import run_isolated
    pkg = _probe_package(tmp_path, "import numpy\n")
    pre = "import types; sys.modules['numpy'] = types.ModuleType('numpy')          # simulate a .pth / sitecustomize pre-load"
    r = run_isolated("import probe_pkg", watch_root=pkg, sys_path=[tmp_path], pre=pre)
    assert r["violations"] == ["numpy"] and r["returncode"] != 0, r


def test_a_preloaded_ml_module_alone_is_not_a_violation(tmp_path):
    """The exact situation that broke the old checks: the interpreter pre-loaded numpy, the backend code did not touch it."""
    from ml_isolation import run_isolated
    pkg = _probe_package(tmp_path, "import json\n")
    pre = "import types; sys.modules['numpy'] = types.ModuleType('numpy')"
    r = run_isolated("import probe_pkg", watch_root=pkg, sys_path=[tmp_path], pre=pre)
    assert r["returncode"] == 0 and r["violations"] == [] and r["loaded"] == [], r


def test_isolation_helper_still_flags_an_import_hidden_in_try_except(tmp_path):
    from ml_isolation import run_isolated
    pkg = _probe_package(tmp_path, "try:\n    import sklearn\nexcept ImportError:\n    sklearn = None\n")
    r = run_isolated("import probe_pkg", watch_root=pkg, sys_path=[tmp_path])
    assert r["returncode"] == 0 and r["violations"] == ["sklearn"], r


def test_isolation_helper_ignores_an_optional_import_made_by_third_party_code(tmp_path):
    from ml_isolation import run_isolated
    pkg = _probe_package(tmp_path, "x = 1\n")
    third = tmp_path / "thirdparty"
    third.mkdir()
    (third / "__init__.py").write_text("try:\n    import numpy\nexcept ImportError:\n    pass\n")
    r = run_isolated("import probe_pkg, thirdparty", watch_root=pkg, sys_path=[tmp_path])
    assert r["returncode"] == 0 and r["violations"] == [] and [a["name"] for a in r["attempts"]] == ["numpy"], r


def test_isolation_helper_reports_clean_code_clean(tmp_path):
    from ml_isolation import run_isolated
    pkg = _probe_package(tmp_path, "import json\n")
    r = run_isolated("import probe_pkg", watch_root=pkg, sys_path=[tmp_path])
    assert r == {**r, "returncode": 0, "violations": [], "attempts": [], "loaded": []}, r
