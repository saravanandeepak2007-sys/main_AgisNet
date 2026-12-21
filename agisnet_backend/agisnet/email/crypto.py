"""Versioned authenticated encryption for provider tokens and email metadata."""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import re
from typing import Mapping

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


_MAGIC = b"AGISNET-EMAIL-CIPHER\0"
_FORMAT_VERSION = 1
_LEGACY_KEY_ID = "legacy"
_KEY_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,48}$")


class EmailTokenCipher:
    """AES-256-GCM with key IDs and backward-compatible reads of the original format."""

    def __init__(
        self,
        encoded_key: str | None = None,
        *,
        keyring: Mapping[str, str] | None = None,
        active_key_id: str | None = None,
    ) -> None:
        if keyring is None:
            if encoded_key is None:
                raise ValueError("email token encryption key is required")
            keyring = {_LEGACY_KEY_ID: encoded_key}
        elif encoded_key is not None:
            keyring = {**keyring, _LEGACY_KEY_ID: encoded_key}

        if not keyring:
            raise ValueError("email token encryption keyring is empty")

        keys: dict[str, AESGCM] = {}
        key_bytes: dict[str, bytes] = {}
        for key_id, encoded in keyring.items():
            if not isinstance(key_id, str) or not _KEY_ID_PATTERN.fullmatch(key_id):
                raise ValueError("email token encryption key ID is invalid")
            try:
                key = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
            except (ValueError, binascii.Error):
                raise ValueError("email token encryption key is invalid") from None
            if len(key) != 32:
                raise ValueError("email token encryption key must decode to exactly 32 bytes")
            keys[key_id] = AESGCM(key)
            key_bytes[key_id] = key

        active = active_key_id or _LEGACY_KEY_ID
        if active not in keys:
            raise ValueError("active email token encryption key ID is unavailable")
        self._keys = keys
        self._key_bytes = key_bytes
        self.active_key_id = active

    @classmethod
    def from_settings(cls, settings: object) -> "EmailTokenCipher":
        """Build a cipher from Settings without exposing configured key material."""
        key_value = getattr(settings, "email_token_encryption_key", None)
        keyring_value = getattr(settings, "email_token_encryption_keys", None)
        active_key_id = getattr(settings, "email_token_encryption_active_key_id", _LEGACY_KEY_ID)
        single_key = key_value.get_secret_value() if key_value is not None else None
        encoded_ring = keyring_value.get_secret_value() if keyring_value is not None else None
        if not encoded_ring:
            if single_key is None:
                raise ValueError("email token encryption key is required")
            return cls(single_key, active_key_id=active_key_id)

        keys = cls.parse_keyring(encoded_ring)
        if single_key is not None:
            keys.setdefault(_LEGACY_KEY_ID, single_key)
        return cls(keyring=keys, active_key_id=active_key_id)

    @staticmethod
    def parse_keyring(value: str) -> dict[str, str]:
        """Parse ``id=base64,id2=base64``; callers must keep the input secret."""
        if not value:
            raise ValueError("email token encryption keyring is empty")
        result: dict[str, str] = {}
        for item in value.split(","):
            key_id, separator, encoded_key = item.strip().partition("=")
            if not separator or not key_id or not encoded_key or key_id in result:
                raise ValueError("email token encryption keyring is invalid")
            result[key_id] = encoded_key
        return result

    @staticmethod
    def generate_key() -> str:
        return base64.urlsafe_b64encode(os.urandom(32)).decode("ascii").rstrip("=")

    def encrypt(self, value: str, *, associated_data: str) -> bytes:
        if not value:
            raise ValueError("cannot encrypt an empty credential")
        nonce = os.urandom(12)
        key_id = self.active_key_id.encode("ascii")
        aad = self._versioned_aad(key_id, associated_data)
        encrypted = self._keys[self.active_key_id].encrypt(nonce, value.encode("utf-8"), aad)
        return _MAGIC + bytes((_FORMAT_VERSION, len(key_id))) + key_id + nonce + encrypted

    def decrypt(self, ciphertext: bytes, *, associated_data: str) -> str:
        try:
            if ciphertext.startswith(_MAGIC):
                offset = len(_MAGIC)
                if len(ciphertext) < offset + 2:
                    raise ValueError
                version, key_id_length = ciphertext[offset], ciphertext[offset + 1]
                offset += 2
                if version != _FORMAT_VERSION or not 1 <= key_id_length <= 48:
                    raise ValueError
                key_id_bytes = ciphertext[offset:offset + key_id_length]
                offset += key_id_length
                key_id = key_id_bytes.decode("ascii")
                if not _KEY_ID_PATTERN.fullmatch(key_id) or key_id not in self._keys:
                    raise ValueError
                if len(ciphertext) < offset + 12 + 16:
                    raise ValueError
                nonce, encrypted = ciphertext[offset:offset + 12], ciphertext[offset + 12:]
                plaintext = self._keys[key_id].decrypt(nonce, encrypted, self._versioned_aad(key_id_bytes, associated_data))
            else:
                legacy = self._keys.get(_LEGACY_KEY_ID)
                if legacy is None or len(ciphertext) < 12 + 16:
                    raise ValueError
                plaintext = legacy.decrypt(ciphertext[:12], ciphertext[12:], associated_data.encode("utf-8"))
            return plaintext.decode("utf-8")
        except Exception:
            raise ValueError("encrypted credential could not be authenticated") from None

    def key_id_of(self, ciphertext: bytes) -> str:
        """Return a ciphertext's key ID; unversioned historical values use ``legacy``."""
        if not ciphertext.startswith(_MAGIC):
            return _LEGACY_KEY_ID
        offset = len(_MAGIC)
        if len(ciphertext) < offset + 2:
            raise ValueError("encrypted credential is invalid")
        version, key_id_length = ciphertext[offset], ciphertext[offset + 1]
        offset += 2
        if version != _FORMAT_VERSION or not 1 <= key_id_length <= 48:
            raise ValueError("encrypted credential is invalid")
        try:
            key_id = ciphertext[offset:offset + key_id_length].decode("ascii")
        except UnicodeDecodeError:
            raise ValueError("encrypted credential is invalid") from None
        if (len(key_id) != key_id_length or not _KEY_ID_PATTERN.fullmatch(key_id)
                or len(ciphertext) < offset + key_id_length + 12 + 16):
            raise ValueError("encrypted credential is invalid")
        return key_id

    def needs_rotation(self, ciphertext: bytes) -> bool:
        return self.key_id_of(ciphertext) != self.active_key_id

    def fingerprint(self, value: str, *, purpose: str) -> bytes:
        """Keyed lookup fingerprint; prevents offline email-address guessing from DB dumps."""
        key = hashlib.sha256(b"agisnet-email-index-v1|" + self._key_bytes[self.active_key_id]).digest()
        message = purpose.encode("utf-8") + b"\0" + value.casefold().encode("utf-8")
        return hmac.new(key, message, hashlib.sha256).digest()

    @staticmethod
    def _versioned_aad(key_id: bytes, associated_data: str) -> bytes:
        return b"agisnet-email-token\0v1\0" + key_id + b"\0" + associated_data.encode("utf-8")
