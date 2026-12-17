import io
import json
import logging
import os
import stat

import pytest

from agisnet.core.logging_setup import configure_logging, get_logger
from agisnet.core.redaction import default_redactor
from agisnet.core.settings import Settings

SECRET = "RealLookingProviderKey_9f8e7d6c5b4a"


def setup_logger(**kw):
    buf = io.StringIO()
    s = Settings(_env_file=None, **kw)
    configure_logging(s, stream=buf)
    return get_logger("test"), buf


def test_registered_secret_never_reaches_text_log_in_message_args_or_exception():
    default_redactor.register_secret(SECRET)
    log, buf = setup_logger()
    log.info("calling provider with %s", SECRET)
    log.info(f"url=https://x.example/check?key={SECRET}&u=1")
    try:
        raise RuntimeError(f"request failed for https://x.example/?api_key={SECRET}")
    except RuntimeError:
        log.exception("provider crashed")
    out = buf.getvalue()
    assert SECRET not in out
    assert "Traceback" in out and "provider crashed" in out


def test_json_format_is_valid_json_and_redacts_extra_fields():
    default_redactor.register_secret(SECRET)
    log, buf = setup_logger(log_format="json")
    log.warning("hello %s", SECRET, extra={"message_body": "x", "body": "Your OTP is 123456",
                                           "api_key": SECRET, "url_fp": "9f2c41ab7d3e0c55", "n": 3})
    try:
        1 / 0
    except ZeroDivisionError:
        log.exception("oops %s", SECRET)
    lines = [ln for ln in buf.getvalue().splitlines() if ln.strip()]
    records = [json.loads(ln) for ln in lines]
    assert SECRET not in buf.getvalue() and "123456" not in buf.getvalue()
    first = records[0]
    assert first["level"] == "WARNING" and first["api_key"] == "[REDACTED]"
    assert first["body"] == "[REDACTED_MESSAGE]"
    assert first["url_fp"] == "9f2c41ab7d3e0c55" and first["n"] == 3
    assert "ZeroDivisionError" in records[1]["exc"]


def test_log_injection_is_neutralised():
    log, buf = setup_logger()
    log.info("user text: %s", "first\nERROR forged line\r\nINFO admin logged in\x1b[31m")
    lines = buf.getvalue().splitlines()
    assert len(lines) == 1
    assert "\\n" in lines[0] and "\x1b" not in lines[0]


def test_message_content_with_otp_and_phone_is_masked_even_if_logged_by_mistake():
    log, buf = setup_logger()
    log.info("received: Your OTP is 482913 call +91 9876543210")
    out = buf.getvalue()
    assert "482913" not in out and "9876543210" not in out


def test_configure_is_idempotent_and_does_not_duplicate_output():
    buf = io.StringIO()
    s = Settings(_env_file=None)
    for _ in range(3):
        configure_logging(s, stream=buf)
    get_logger("dup").info("once")
    assert buf.getvalue().count("once") == 1
    ours = [h for h in logging.getLogger().handlers if getattr(h, "_agisnet_handler", False)]
    assert len(ours) == 1


def test_foreign_handlers_are_replaced_so_nothing_bypasses_redaction():
    raw = io.StringIO()
    foreign = logging.StreamHandler(raw)
    logging.getLogger().addHandler(foreign)
    default_redactor.register_secret(SECRET)
    log, buf = setup_logger()
    log.info("secret %s", SECRET)
    assert raw.getvalue() == ""  # the foreign (unredacted) handler was removed
    assert SECRET not in buf.getvalue()


def test_third_party_http_libraries_are_capped_at_warning():
    setup_logger(log_level="DEBUG")
    assert logging.getLogger("httpx").level == logging.WARNING
    assert logging.getLogger("urllib3").level == logging.WARNING


def test_log_level_is_applied():
    log, buf = setup_logger(log_level="ERROR")
    log.warning("hidden")
    log.error("shown")
    assert "hidden" not in buf.getvalue() and "shown" in buf.getvalue()


def test_file_logging_is_redacted_and_owner_only(tmp_path):
    default_redactor.register_secret(SECRET)
    path = tmp_path / "logs" / "agisnet.log"
    log, _ = setup_logger(log_file=str(path))
    log.info("token leak attempt %s", SECRET)
    for h in logging.getLogger().handlers:
        h.flush()
    text = path.read_text(encoding="utf-8")
    assert "token leak attempt" in text and SECRET not in text
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_third_party_logger_output_is_redacted_too():
    default_redactor.register_secret(SECRET)
    _, buf = setup_logger()
    logging.getLogger("some.library").warning("GET https://api.example/?key=%s", SECRET)
    assert SECRET not in buf.getvalue() and "some.library" in buf.getvalue()


def test_records_are_not_mutated_for_other_handlers():
    log, buf = setup_logger()
    seen = []

    class Capture(logging.Handler):
        def emit(self, record):
            seen.append((record.msg, record.args))

    logging.getLogger().addHandler(Capture())
    log.info("value=%s", 42)
    assert seen[0] == ("value=%s", (42,))
