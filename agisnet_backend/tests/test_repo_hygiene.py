"""Guards against committing secrets or weakening the skeleton."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SECRET_KEYS = [
    "AGISNET_VIRUSTOTAL_API_KEY", "AGISNET_WEB_RISK_API_KEY", "AGISNET_URLHAUS_AUTH_KEY",
    "AGISNET_URLSCAN_API_KEY", "AGISNET_APP_TOKEN_SECRET", "AGISNET_ML_PROJECT_ROOT", "AGISNET_LOG_FILE",
]


def test_env_example_has_blank_secrets_and_covers_every_secret_setting():
    lines = (ROOT / ".env.example").read_text(encoding="utf-8").splitlines()
    values = {ln.split("=", 1)[0]: ln.split("=", 1)[1] for ln in lines if "=" in ln and not ln.startswith("#")}
    for key in SECRET_KEYS:
        assert key in values, key
        assert values[key].strip() == "", f"{key} must be blank in the template"


def test_no_comments_inline_after_values_in_env_example():
    for ln in (ROOT / ".env.example").read_text(encoding="utf-8").splitlines():
        if "=" in ln and not ln.startswith("#"):
            assert "#" not in ln.split("=", 1)[1], ln


def test_gitignore_protects_env_and_logs():
    text = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert ".env" in text and "logs/" in text and "!.env.example" in text


def test_no_key_shaped_strings_in_package_source():
    rx = re.compile(r"AIza[0-9A-Za-z_\-]{35}|\b[0-9a-f]{64}\b")
    for path in (ROOT / "agisnet").rglob("*.py"):
        assert not rx.search(path.read_text(encoding="utf-8")), path


def test_package_never_writes_into_ml_project():
    """Step-1 packages must not contain code that writes/copies/deletes files in an ML project path."""
    banned = re.compile(r"ml_project_root[^\n]*\.(write_text|write_bytes|unlink|rmdir|mkdir|rename|replace|touch)\(|shutil\.(rmtree|move|copy)")
    for path in (ROOT / "agisnet").rglob("*.py"):
        assert not banned.search(path.read_text(encoding="utf-8")), path
