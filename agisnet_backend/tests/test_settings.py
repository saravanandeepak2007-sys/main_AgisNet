import pytest
from pydantic import ValidationError

from agisnet.core.settings import Settings

REAL_LOOKING = "k9Gx2LmQ7vR4tYw8ZpAa"


def make(**kw):
    return Settings(_env_file=None, **kw)


def test_defaults_without_any_configuration():
    s = make()
    assert s.env == "dev" and s.log_level == "INFO" and s.log_format == "text"
    assert s.configured_providers() == {"web_risk": False, "urlhaus": False, "virustotal": False, "urlscan": False}
    assert s.secret_values() == []


def test_secrets_never_appear_in_repr_str_or_dump():
    s = make(virustotal_api_key=REAL_LOOKING, app_token_secret="Qm7vL2xT9pRw4KdZ8nBc1YhJ6sUe3GfA5oXi")
    for rendered in (repr(s), str(s), s.model_dump_json(), str(s.model_dump()), str(s.safe_summary())):
        assert REAL_LOOKING not in rendered
        assert "Qm7vL2xT9pRw4KdZ8nBc1YhJ6sUe3GfA5oXi" not in rendered
    assert s.configured_providers()["virustotal"] is True


def test_blank_secret_means_not_configured():
    s = make(virustotal_api_key="   ", urlscan_api_key="")
    assert s.virustotal_api_key is None and s.urlscan_api_key is None


@pytest.mark.parametrize("bad", ["your_api_key_here", "changeme", "<paste-key>", "xxxxxxxx", "TODO", "..."])
def test_placeholders_are_rejected_without_echoing_value(bad):
    with pytest.raises(ValidationError) as ei:
        make(web_risk_api_key=bad)
    assert bad not in str(ei.value)
    assert "placeholder" in str(ei.value)


@pytest.mark.parametrize("bad", ["has space inside1", "tab\there1234", "line\nbreak1234", "unicodé-key-12345", "short"])
def test_malformed_secrets_rejected_without_echo(bad):
    with pytest.raises(ValidationError) as ei:
        make(urlhaus_auth_key=bad)
    assert bad not in str(ei.value)


def test_environment_variables_are_read(monkeypatch):
    monkeypatch.setenv("AGISNET_URLSCAN_API_KEY", REAL_LOOKING)
    monkeypatch.setenv("AGISNET_LOG_LEVEL", "debug")
    monkeypatch.setenv("agisnet_env", "TEST")
    s = Settings(_env_file=None)
    assert s.urlscan_api_key.get_secret_value() == REAL_LOOKING
    assert s.log_level == "DEBUG" and s.env == "test"


def test_unrelated_environment_variables_are_ignored(monkeypatch):
    monkeypatch.setenv("SOMETHING_ELSE", "1")
    make()


def test_env_file_with_bom_and_crlf(tmp_path):
    f = tmp_path / ".env"
    f.write_bytes(("\ufeffAGISNET_LOG_FORMAT=json\r\nAGISNET_VIRUSTOTAL_API_KEY=" + REAL_LOOKING + "\r\nAGISNET_LOG_FILE=\r\n").encode("utf-8"))
    s = Settings(_env_file=str(f))
    assert s.log_format == "json" and s.log_file is None
    assert s.virustotal_api_key.get_secret_value() == REAL_LOOKING


def test_real_environment_overrides_env_file(tmp_path, monkeypatch):
    f = tmp_path / ".env"
    f.write_text("AGISNET_LOG_LEVEL=ERROR\n", encoding="utf-8")
    monkeypatch.setenv("AGISNET_LOG_LEVEL", "WARNING")
    assert Settings(_env_file=str(f)).log_level == "WARNING"


def test_production_requires_strong_app_secret():
    with pytest.raises(ValidationError):
        make(env="prod")
    with pytest.raises(ValidationError):
        make(env="prod", app_token_secret="s" * 31)
    assert make(env="prod", app_token_secret="s" * 32).env == "prod"


def test_production_forbids_debug_logging():
    with pytest.raises(ValidationError):
        make(env="prod", app_token_secret="s" * 32, log_level="DEBUG")


def test_ml_project_root_must_exist_when_set(tmp_path):
    assert make(ml_project_root="").ml_project_root is None
    assert make(ml_project_root=str(tmp_path)).ml_project_root == tmp_path.resolve()
    with pytest.raises(ValidationError):
        make(ml_project_root=str(tmp_path / "missing"))


@pytest.mark.parametrize("field,value", [
    ("provider_timeout_seconds", 0.1), ("provider_timeout_seconds", 99),
    ("max_urls_per_message", 0), ("max_urls_per_message", 500), ("max_message_chars", 10),
])
def test_numeric_limits_are_bounded(field, value):
    with pytest.raises(ValidationError):
        make(**{field: value})


def test_deadline_must_cover_provider_timeout():
    with pytest.raises(ValidationError):
        make(provider_timeout_seconds=10, total_deadline_seconds=5)


def test_safe_summary_contains_only_booleans_for_secrets():
    s = make(virustotal_api_key=REAL_LOOKING)
    summary = s.safe_summary()
    assert summary["providers_configured"]["virustotal"] is True
    assert REAL_LOOKING not in str(summary)
