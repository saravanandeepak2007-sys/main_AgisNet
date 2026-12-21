import pytest
import base64
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import SecretStr

from agisnet.email.crypto import EmailTokenCipher
from agisnet.core.settings import Settings


def test_email_token_cipher_round_trip_and_context_binding():
    cipher = EmailTokenCipher(EmailTokenCipher.generate_key())
    encrypted = cipher.encrypt("synthetic-refresh-token", associated_data="connection-1")

    assert b"synthetic-refresh-token" not in encrypted
    assert cipher.decrypt(encrypted, associated_data="connection-1") == "synthetic-refresh-token"
    with pytest.raises(ValueError, match="could not be authenticated"):
        cipher.decrypt(encrypted, associated_data="connection-2")


def test_email_token_cipher_rejects_tampering_and_invalid_keys():
    key = EmailTokenCipher.generate_key()
    cipher = EmailTokenCipher(key)
    encrypted = cipher.encrypt("synthetic-refresh-token", associated_data="connection-1")

    with pytest.raises(ValueError, match="could not be authenticated"):
        cipher.decrypt(encrypted[:-1] + bytes([encrypted[-1] ^ 1]), associated_data="connection-1")
    with pytest.raises(ValueError, match="invalid|exactly 32 bytes"):
        EmailTokenCipher("short")


def test_email_token_cipher_rejects_empty_values():
    cipher = EmailTokenCipher(EmailTokenCipher.generate_key())
    with pytest.raises(ValueError, match="empty credential"):
        cipher.encrypt("", associated_data="connection-1")


def test_versioned_ciphertext_uses_active_key_and_reads_legacy_format():
    legacy_key = EmailTokenCipher.generate_key()
    active_key = EmailTokenCipher.generate_key()
    legacy_bytes = base64.urlsafe_b64decode(legacy_key + "=" * (-len(legacy_key) % 4))
    nonce = os.urandom(12)
    old_ciphertext = nonce + AESGCM(legacy_bytes).encrypt(
        nonce, b"synthetic-refresh-token", b"connection-1",
    )
    cipher = EmailTokenCipher(
        keyring={"legacy": legacy_key, "next": active_key}, active_key_id="next",
    )

    assert cipher.decrypt(old_ciphertext, associated_data="connection-1") == "synthetic-refresh-token"
    encrypted = cipher.encrypt("synthetic-new-token", associated_data="connection-1")
    assert cipher.key_id_of(encrypted) == "next"
    assert cipher.needs_rotation(old_ciphertext)
    assert not cipher.needs_rotation(encrypted)
    assert cipher.decrypt(encrypted, associated_data="connection-1") == "synthetic-new-token"


def test_versioned_ciphertext_rejects_unknown_key_and_corrupted_header():
    old_key = EmailTokenCipher.generate_key()
    cipher = EmailTokenCipher(old_key)
    encrypted = cipher.encrypt("synthetic-refresh-token", associated_data="connection-1")
    missing_key_cipher = EmailTokenCipher(
        keyring={"other": EmailTokenCipher.generate_key()}, active_key_id="other",
    )

    with pytest.raises(ValueError, match="could not be authenticated"):
        missing_key_cipher.decrypt(encrypted, associated_data="connection-1")
    with pytest.raises(ValueError, match="invalid"):
        cipher.key_id_of(encrypted[:len(b"AGISNET-EMAIL-CIPHER\0") + 1])


def test_keyring_settings_parser_rejects_duplicate_or_malformed_entries():
    valid = EmailTokenCipher.generate_key()
    assert EmailTokenCipher.parse_keyring(f"legacy={valid},next={valid}") == {
        "legacy": valid,
        "next": valid,
    }
    with pytest.raises(ValueError, match="keyring is invalid"):
        EmailTokenCipher.parse_keyring(f"legacy={valid},legacy={valid}")


def test_cipher_from_settings_keeps_legacy_key_and_uses_configured_active_key():
    legacy = EmailTokenCipher.generate_key()
    active = EmailTokenCipher.generate_key()
    settings = Settings(
        email_token_encryption_key=SecretStr(legacy),
        email_token_encryption_keys=SecretStr(f"next={active}"),
        email_token_encryption_active_key_id="next",
    )
    assert active in settings.secret_values()
    cipher = EmailTokenCipher.from_settings(settings)
    old = EmailTokenCipher(legacy).encrypt("synthetic-old-token", associated_data="connection")
    new = cipher.encrypt("synthetic-new-token", associated_data="connection")

    assert cipher.decrypt(old, associated_data="connection") == "synthetic-old-token"
    assert cipher.key_id_of(new) == "next"
    assert cipher.decrypt(new, associated_data="connection") == "synthetic-new-token"
