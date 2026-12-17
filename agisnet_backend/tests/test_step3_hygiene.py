"""Step 3 must stay offline, model-free, key-free and endpoint-free."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILES = list((ROOT / "agisnet/analyzers/urls").glob("*.py"))
BANNED = re.compile(
    r"^\s*(?:import|from)\s+(requests|httpx|aiohttp|urllib\.request|http\.client|socket|ssl|ftplib|smtplib|asyncio|subprocess|"
    r"fastapi|starlette|flask|joblib|pickle|sklearn|numpy|pandas|tldextract|google|vt)\b", re.M)


def test_no_network_ml_or_web_framework_imports():
    assert FILES
    for p in FILES:
        assert not BANNED.search(p.read_text(encoding="utf-8")), p


def test_no_secrets_settings_env_or_file_writes():
    for p in FILES:
        t = p.read_text(encoding="utf-8")
        for bad in ("get_settings", "SecretStr", "os.environ", "open(", "write_text", "AGISNET_"):
            assert bad not in t, (p, bad)


def test_no_endpoints_and_no_later_step_modules():
    for p in FILES:
        t = p.read_text(encoding="utf-8")
        assert "@app." not in t and "APIRouter" not in t
    assert sorted(p.name for p in (ROOT / "agisnet/api").glob("*.py")) in (["__init__.py"], ["__init__.py", "app.py", "auth.py", "contract.py", "errors.py", "middleware.py", "ratelimit.py", "schemas.py", "server.py"])
    assert sorted(p.name for p in (ROOT / "agisnet/providers").glob("*.py")) in (["__init__.py"], ["__init__.py", "url_ml.py"], ["__init__.py", "base.py", "clients.py", "runner.py", "transport.py", "url_ml.py", "url_ml_manifest.py"])
    assert sorted(p.name for p in (ROOT / "agisnet/resilience").glob("*.py")) in (["__init__.py"], ["__init__.py", "breaker.py", "quota.py", "retry.py"])
    assert sorted(p.name for p in (ROOT / "agisnet/analyzers").iterdir() if p.name != "__pycache__") in (["__init__.py", "urls"], ["__init__.py", "messages", "urls"])


def test_no_model_files_touched_or_loaded():
    assert not list((ROOT).rglob("*.joblib")) and not list((ROOT).rglob("*.pkl"))
