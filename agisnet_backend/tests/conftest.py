import logging
import os

import pytest

from agisnet.core.redaction import default_redactor
from agisnet.core.settings import Settings, reset_settings_cache


@pytest.fixture(autouse=True)
def _isolated_environment(monkeypatch):
    """Each test starts with no AGISNET_* env vars, no .env file, an empty secret registry and a clean root logger.

    The .env part matters: Settings reads <project>/.env by absolute path, so a developer's real .env (with a real secret or
    API keys) would otherwise change the outcome of any test that builds settings the way production does. Tests that need a
    .env file pass one explicitly (Settings(_env_file=...)), which still works.
    """
    monkeypatch.setitem(Settings.model_config, "env_file", None)
    for name in list(os.environ):
        if name.upper().startswith("AGISNET_"):
            monkeypatch.delenv(name, raising=False)
    default_redactor.clear_secrets()
    reset_settings_cache()
    root = logging.getLogger()
    saved_handlers, saved_level = list(root.handlers), root.level
    yield
    for h in list(root.handlers):
        if h not in saved_handlers:
            root.removeHandler(h)
            h.close()
    root.setLevel(saved_level)
    default_redactor.clear_secrets()
    reset_settings_cache()
