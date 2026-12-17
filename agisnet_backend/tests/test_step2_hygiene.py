"""Step 2 must stay offline, key-free, model-free and endpoint-free."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STEP2_FILES = [
    ROOT / "agisnet/contracts.py", *(ROOT / "agisnet/scoring").glob("*.py"), *(ROOT / "agisnet/explain").glob("*.py"),
    ROOT / "agisnet/tools/fake_signals.py", ROOT / "agisnet/tools/scoring_demo.py",
]


def test_no_network_ml_or_web_framework_imports_in_step2():
    banned = re.compile(r"^\s*(?:import|from)\s+(requests|httpx|aiohttp|urllib\.request|socket|fastapi|starlette|flask|"
                        r"joblib|pickle|sklearn|numpy|pandas|google|vt)\b", re.M)
    for p in STEP2_FILES:
        assert not banned.search(p.read_text(encoding="utf-8")), p


def test_step2_does_not_read_secrets_or_settings():
    for p in STEP2_FILES:
        t = p.read_text(encoding="utf-8")
        assert "get_settings" not in t and "SecretStr" not in t and "os.environ" not in t, p


def test_no_api_endpoints_created():
    assert sorted(p.name for p in (ROOT / "agisnet/api").glob("*.py")) in (["__init__.py"], ["__init__.py", "app.py", "auth.py", "contract.py", "errors.py", "middleware.py", "ratelimit.py", "schemas.py", "server.py"])  # Step 7 adds the API
    for p in STEP2_FILES:
        assert "@app." not in p.read_text(encoding="utf-8") and "APIRouter" not in p.read_text(encoding="utf-8")


def test_no_step3_plus_modules_present():
    assert sorted(p.name for p in (ROOT / "agisnet/providers").glob("*.py")) in (["__init__.py"], ["__init__.py", "url_ml.py"], ["__init__.py", "base.py", "clients.py", "runner.py", "transport.py", "url_ml.py", "url_ml_manifest.py"])
    assert sorted(p.name for p in (ROOT / "agisnet/analyzers").iterdir() if p.name != "__pycache__") in (["__init__.py"], ["__init__.py", "urls"], ["__init__.py", "messages", "urls"])
    assert sorted(p.name for p in (ROOT / "agisnet/resilience").glob("*.py")) in (["__init__.py"], ["__init__.py", "breaker.py", "quota.py", "retry.py"])
