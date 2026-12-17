"""Keyed fingerprints so logs can reference a message/URL WITHOUT containing it.

HMAC-SHA256 with a server-side key (derived from AGISNET_APP_TOKEN_SECRET). Short SMS texts are
guessable, so a plain hash could be brute-forced from a leaked log; a keyed hash cannot.
Without a configured secret (dev) a random per-process key is used, so fingerprints are stable
inside one run but not across restarts.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
from typing import Optional

from pydantic import SecretStr

_lock = threading.Lock()
_key: bytes = secrets.token_bytes(32)


def configure_fingerprint_key(secret: "SecretStr | str | None") -> None:
    """Derive the HMAC key from the app secret (domain-separated). None keeps the random key."""
    global _key
    if secret is None:
        return
    raw = secret.get_secret_value() if isinstance(secret, SecretStr) else str(secret)
    with _lock:
        _key = hashlib.sha256(b"agisnet-fingerprint-v1|" + raw.encode("utf-8")).digest()


def fingerprint(value: str, *, length: int = 16, key: Optional[bytes] = None) -> str:
    """Return the first ``length`` hex chars of HMAC-SHA256(value). ``length`` is 8..64."""
    if not 8 <= length <= 64:
        raise ValueError("length must be between 8 and 64")
    mac = hmac.new(key or _key, str(value).encode("utf-8"), hashlib.sha256).hexdigest()
    return mac[:length]
