import re
import subprocess
import sys
from pathlib import Path

import pytest

from agisnet.core.settings import Settings
from agisnet.providers import UrlMlConfig, UrlMlProvider, UrlMlState

ROOT = Path(__file__).resolve().parents[1]
PROVIDER = ROOT / "agisnet/providers/url_ml.py"


def make(**kw):
    return Settings(_env_file=None, **kw)


def test_settings_defaults_off_and_blank_dir_is_none():
    s = make()
    assert s.url_ml_enabled is False and s.url_ml_model_dir is None
    assert make(url_ml_model_dir="").url_ml_model_dir is None


def test_settings_from_env(monkeypatch, tmp_path):
    monkeypatch.setenv("AGISNET_URL_ML_ENABLED", "true")
    monkeypatch.setenv("AGISNET_URL_ML_MODEL_DIR", str(tmp_path / "does-not-exist-yet"))
    s = make()
    assert s.url_ml_enabled is True and s.url_ml_model_dir == tmp_path / "does-not-exist-yet"  # not validated at start-up


def test_bad_flag_value_rejected(monkeypatch):
    monkeypatch.setenv("AGISNET_URL_ML_ENABLED", "maybe")
    with pytest.raises(Exception):
        make()


def test_summary_exposes_flags_only_not_paths(tmp_path):
    s = make(url_ml_enabled=True, url_ml_model_dir=str(tmp_path / "secret-folder-name"))
    summary = s.safe_summary()
    assert summary["url_ml_enabled"] is True and summary["url_ml_model_dir_set"] is True
    assert "secret-folder-name" not in str(summary)


def test_config_from_settings_copies_attributes_only(tmp_path):
    s = make(url_ml_enabled=True, url_ml_model_dir=str(tmp_path))
    cfg = UrlMlConfig.from_settings(s)
    assert cfg.enabled and cfg.model_dir == tmp_path
    assert UrlMlProvider(UrlMlConfig.from_settings(make())).state() == UrlMlState.DISABLED


def test_env_example_documents_disabled_defaults():
    lines = (ROOT / ".env.example").read_text(encoding="utf-8").splitlines()
    vals = {ln.split("=", 1)[0]: ln.split("=", 1)[1] for ln in lines if "=" in ln and not ln.startswith("#")}
    assert vals["AGISNET_URL_ML_ENABLED"] == "false" and vals["AGISNET_URL_ML_MODEL_DIR"] == ""


def test_importing_backend_and_provider_loads_no_ml_libraries():
    """No agisnet code may even ATTEMPT to import an ML/network library. Independent of what the Python install pre-loads (see ml_isolation)."""
    from ml_isolation import run_isolated
    r = run_isolated("import agisnet.providers.url_ml, agisnet.analyzers.urls, agisnet.scoring, agisnet.core.settings",
                     watch_root=ROOT / "agisnet", sys_path=[ROOT])
    assert r["returncode"] == 0, r["stderr"]
    assert r["violations"] == [] and r["loaded"] == [], r


def test_provider_source_has_no_model_loading_network_file_or_env_access():
    import ast
    tree = ast.parse(PROVIDER.read_text(encoding="utf-8"))
    tree.body[0].value.value = ""  # drop the module docstring: it only *describes* what the module avoids
    t = ast.unparse(tree)
    banned_imports = re.compile(r"^\s*(?:import|from)\s+(joblib|pickle|cloudpickle|dill|sklearn|numpy|pandas|scipy|requests|httpx|aiohttp|"
                                r"urllib\.request|http\.client|socket|ssl|subprocess|importlib|runpy|ctypes|shutil|os)\b", re.M)
    assert not banned_imports.search(t)
    for bad in ("open(", "read_bytes", "read_text", "write_", "os.environ", "getenv", "load(", "pickle", "__import__", "eval(", "exec(", "@app.", "APIRouter"):
        assert bad not in t, bad
    assert not re.search(r"ml_project_root[^\n]*\.(write_text|write_bytes|unlink|rmdir|mkdir|rename|replace|touch)\(", t)


def test_no_model_artifacts_or_ml_deps_in_core_backend():
    assert not [p for p in ROOT.rglob("*") if p.suffix in (".joblib", ".pkl", ".pickle", ".onnx") and ".venv" not in p.parts]
    reqs = (ROOT / "requirements.txt").read_text().lower() + (ROOT / "requirements-dev.txt").read_text().lower()
    for heavy in ("scikit-learn", "numpy", "pandas", "scipy", "joblib", "torch", "tensorflow"):
        assert heavy not in reqs
    optional = (ROOT / "requirements-ml.txt").read_text()
    assert all(ln.startswith("#") or not ln.strip() for ln in optional.splitlines())


def test_no_endpoints_and_no_step5_provider_modules():
    assert sorted(p.name for p in (ROOT / "agisnet/providers").glob("*.py")) in (["__init__.py", "url_ml.py"], ["__init__.py", "base.py", "clients.py", "runner.py", "transport.py", "url_ml.py", "url_ml_manifest.py"])
    assert sorted(p.name for p in (ROOT / "agisnet/api").glob("*.py")) in (["__init__.py"], ["__init__.py", "app.py", "auth.py", "contract.py", "errors.py", "middleware.py", "ratelimit.py", "schemas.py", "server.py"])
    assert sorted(p.name for p in (ROOT / "agisnet/resilience").glob("*.py")) in (["__init__.py"], ["__init__.py", "breaker.py", "quota.py", "retry.py"])
