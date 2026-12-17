"""Secure logging: every handler goes through a redacting formatter.

* Text and JSON formats; both redact secrets/PII from the message, ``extra`` fields and tracebacks.
* Log-injection safe: CR/LF/ANSI/control characters in a message are escaped, so user-supplied
  text cannot forge extra log lines.
* Installed on the ROOT logger, so third-party libraries (httpx, uvicorn, ...) are redacted too.
  Chatty HTTP libraries are capped at WARNING because they log full request URLs.
* Optional rotating file handler (owner-only permissions on POSIX).

Convention for all later steps: never pass a message body, OTP or full URL-with-query to a logger.
Log ``fingerprint(...)`` values and reason codes instead.
"""
from __future__ import annotations

import json
import logging
import logging.handlers
import os
import re
import sys
import time
from datetime import datetime, timezone
from typing import IO, Any, Dict, Optional

from .redaction import Redactor, default_redactor
from .settings import Settings, get_settings

_MARK = "_agisnet_handler"
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_STD_ATTRS = set(logging.LogRecord("n", 0, "p", 0, "m", (), None).__dict__) | {"message", "asctime", "taskName"}
_NOISY = ("httpx", "httpcore", "urllib3", "hpack", "asyncio")


def _escape_control(text: str) -> str:
    text = text.replace("\r", "\\r").replace("\n", "\\n")
    return _CONTROL.sub(lambda m: "\\x%02x" % ord(m.group(0)), text)


class RedactingFormatter(logging.Formatter):
    """Human-readable single-line logs with redaction applied to the FINAL text."""

    converter = time.gmtime

    def __init__(self, redactor: Redactor = default_redactor) -> None:
        super().__init__("%(asctime)s %(levelname)s %(name)s: %(message)s", "%Y-%m-%dT%H:%M:%SZ")
        self._redactor = redactor

    def format(self, record: logging.LogRecord) -> str:
        original_msg, original_args = record.msg, record.args
        try:
            record.msg = _escape_control(record.getMessage())
            record.args = None
            text = super().format(record)
        finally:
            record.msg, record.args = original_msg, original_args
        if record.exc_text:  # cached by Formatter; make sure other handlers never see raw text
            record.exc_text = self._redactor.redact_text(record.exc_text)
        return self._redactor.redact_text(text)


class JsonRedactingFormatter(logging.Formatter):
    """One JSON object per line; every field is redacted individually."""

    def __init__(self, redactor: Redactor = default_redactor) -> None:
        super().__init__()
        self._redactor = redactor

    def format(self, record: logging.LogRecord) -> str:
        r = self._redactor
        payload: Dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
            "level": record.levelname,
            "logger": record.name,
            "msg": r.redact_text(record.getMessage()),
        }
        for key, value in record.__dict__.items():
            if key in _STD_ATTRS or key.startswith("_"):
                continue
            name = key if key not in payload else f"extra_{key}"
            payload[name] = r.redact_value(value, key=key)
        if record.exc_info:
            payload["exc"] = r.redact_text(self.formatException(record.exc_info))
        if record.stack_info:
            payload["stack"] = r.redact_text(record.stack_info)
        return r.scrub_literals(json.dumps(payload, ensure_ascii=False, default=str))


def _restrict_permissions(path: str) -> None:
    if os.name == "posix":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def configure_logging(
    settings: Optional[Settings] = None,
    *,
    stream: Optional[IO[str]] = None,
    replace_existing: bool = True,
) -> logging.Logger:
    """Install redacting handlers on the root logger (idempotent). Returns the 'agisnet' logger."""
    s = settings or get_settings()
    root = logging.getLogger()

    for h in list(root.handlers):
        ours = getattr(h, _MARK, False)
        pytest_handler = type(h).__module__.startswith("_pytest")
        if ours or (replace_existing and not pytest_handler):
            root.removeHandler(h)
            if ours:
                h.close()

    formatter: logging.Formatter = (
        JsonRedactingFormatter() if s.log_format == "json" else RedactingFormatter()
    )
    handlers: list[logging.Handler] = [logging.StreamHandler(stream or sys.stderr)]
    if s.log_file is not None:
        path = s.log_file.expanduser()
        if not path.is_absolute():
            from .settings import BACKEND_ROOT
            path = BACKEND_ROOT / path
        path.parent.mkdir(parents=True, exist_ok=True)
        fh = logging.handlers.RotatingFileHandler(
            path, maxBytes=s.log_max_bytes, backupCount=s.log_backup_count, encoding="utf-8"
        )
        handlers.append(fh)
        _restrict_permissions(str(path))
    for h in handlers:
        setattr(h, _MARK, True)
        h.setFormatter(formatter)
        root.addHandler(h)

    level = getattr(logging, s.log_level)
    root.setLevel(level)
    for name in _NOISY:
        logging.getLogger(name).setLevel(max(level, logging.WARNING))
    logging.captureWarnings(True)
    default_redactor.register_secrets(s.secret_values())
    return logging.getLogger("agisnet")


def get_logger(name: str) -> logging.Logger:
    """Module logger under the 'agisnet' namespace."""
    return logging.getLogger(name if name.startswith("agisnet") else f"agisnet.{name}")
