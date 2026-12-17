"""App-token authentication: stateless HMAC-signed bearer tokens.

    token = agt1.<install_id>.<expires_unix>.<signature>
    signature = base64url(HMAC-SHA256(key, "agt1|" + install_id + "|" + expires))     key = SHA-256("agisnet-app-token-v1|" + secret)

* The signing key is derived from AGISNET_APP_TOKEN_SECRET (>= 32 chars); it is never logged or returned.
* Comparison is constant-time. Tokens are length-capped and strictly shaped before any crypto runs.
* Revocation: rotate the secret (revokes everything) or list the 22-character install id in AGISNET_REVOKED_INSTALL_IDS.
* Failure reasons are for server-side logs only; clients always get the same generic 401.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import time
from dataclasses import dataclass
from typing import FrozenSet, Optional, Tuple

from pydantic import SecretStr

PREFIX = "agt1"
MAX_TOKEN_CHARS = 200
MAX_TTL_SECONDS = 400 * 86_400
MIN_SECRET_CHARS = 32
_ID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")
_SIG_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_EXP_RE = re.compile(r"^[0-9]{1,11}$")


class TokenError(Exception):
    """``code`` is a fixed server-side reason (never shown to the client, never contains the token)."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class TokenClaims:
    install_id: str
    expires_at: int


def _raw(secret: "SecretStr | str") -> str:
    return secret.get_secret_value() if isinstance(secret, SecretStr) else str(secret)


def _key(secret: "SecretStr | str") -> bytes:
    raw = _raw(secret)
    if len(raw) < MIN_SECRET_CHARS:
        raise ValueError("token secret must be at least 32 characters")
    return hashlib.sha256(b"agisnet-app-token-v1|" + raw.encode("utf-8")).digest()


def _sign(key: bytes, install_id: str, expires: int) -> str:
    mac = hmac.new(key, f"{PREFIX}|{install_id}|{expires}".encode("ascii"), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).rstrip(b"=").decode("ascii")


def new_install_id() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(16)).rstrip(b"=").decode("ascii")


def issue_token(secret: "SecretStr | str", *, ttl_seconds: int, install_id: Optional[str] = None,
                now: Optional[float] = None) -> Tuple[str, TokenClaims]:
    if not 60 <= ttl_seconds <= MAX_TTL_SECONDS:
        raise ValueError("ttl_seconds must be between 60 seconds and 400 days")
    iid = install_id or new_install_id()
    if not _ID_RE.match(iid):
        raise ValueError("install_id must be 22 URL-safe characters")
    expires = int((time.time() if now is None else now) + ttl_seconds)
    return f"{PREFIX}.{iid}.{expires}.{_sign(_key(secret), iid, expires)}", TokenClaims(iid, expires)


def verify_token(token: str, secret: "SecretStr | str", *, now: Optional[float] = None,
                 revoked: FrozenSet[str] = frozenset()) -> TokenClaims:
    if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_CHARS:
        raise TokenError("malformed")
    parts = token.split(".")
    if len(parts) != 4 or parts[0] != PREFIX:
        raise TokenError("malformed")
    _, iid, exp_s, sig = parts
    if not (_ID_RE.match(iid) and _EXP_RE.match(exp_s) and _SIG_RE.match(sig)):
        raise TokenError("malformed")
    expires = int(exp_s)
    expected = _sign(_key(secret), iid, expires)
    if not hmac.compare_digest(sig.encode("ascii"), expected.encode("ascii")):
        raise TokenError("bad_signature")
    t = time.time() if now is None else now
    if expires <= t:
        raise TokenError("expired")
    if expires - t > MAX_TTL_SECONDS:
        raise TokenError("ttl_too_long")
    if iid in revoked:
        raise TokenError("revoked")
    return TokenClaims(iid, expires)
