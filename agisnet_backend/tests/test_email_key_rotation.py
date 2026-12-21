from __future__ import annotations

from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from agisnet.email.crypto import EmailTokenCipher
from agisnet.email.key_rotation import count_pending_email_reencryption, reencrypt_email_data
from agisnet.email.models import Base, GmailConnection, GmailMessageRecord, GmailOAuthState


def _database():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def _connection(cipher: EmailTokenCipher, connection_id: str, account: str = "synthetic@example.invalid") -> GmailConnection:
    now = datetime.now(timezone.utc)
    return GmailConnection(
        id=connection_id,
        install_id="I" * 22,
        account_email_ciphertext=cipher.encrypt(account, associated_data=f"gmail-connection:{connection_id}:account-email"),
        account_email_fingerprint=cipher.fingerprint(account, purpose="gmail-account"),
        refresh_token_ciphertext=cipher.encrypt(
            f"synthetic-token-{connection_id}", associated_data=f"gmail-connection:{connection_id}:refresh-token",
        ),
        granted_scopes="https://www.googleapis.com/auth/gmail.readonly",
        status="connected",
        sync_status="idle",
        cloud_analysis_consent=False,
        created_at=now,
        updated_at=now,
    )


def test_reencryption_migrates_all_ciphertext_fields_and_is_idempotent():
    engine, sessions = _database()
    try:
        old_key = EmailTokenCipher.generate_key()
        old_cipher = EmailTokenCipher(old_key)
        next_key = EmailTokenCipher.generate_key()
        new_cipher = EmailTokenCipher(keyring={"legacy": old_key, "next": next_key}, active_key_id="next")
        connection_id = "00000000-0000-0000-0000-000000000001"
        state_hash = b"s" * 32
        now = datetime.now(timezone.utc)
        with sessions.begin() as db:
            db.add(_connection(old_cipher, connection_id))
            db.add(GmailOAuthState(
                state_hash=state_hash,
                install_id="I" * 22,
                connection_id=connection_id,
                code_verifier_ciphertext=old_cipher.encrypt("synthetic-verifier", associated_data=f"gmail-oauth:{state_hash.hex()}"),
                created_at=now,
                expires_at=now,
            ))
            db.add(GmailMessageRecord(
                connection_id=connection_id,
                gmail_message_id="synthetic-message",
                sender_ciphertext=old_cipher.encrypt("sender@example.invalid", associated_data=f"gmail-message:{connection_id}:synthetic-message:sender"),
                subject_ciphertext=old_cipher.encrypt("synthetic subject", associated_data=f"gmail-message:{connection_id}:synthetic-message:subject"),
                completeness="metadata_only",
                analysis_status="not_consented",
                seen_at=now,
            ))

        assert sum(count_pending_email_reencryption(sessions, new_cipher).values()) == 5
        result = reencrypt_email_data(sessions, new_cipher, batch_size=1)
        assert result == {"connections": 2, "oauth_states": 1, "message_fields": 2}
        assert count_pending_email_reencryption(sessions, new_cipher) == {
            "connections": 0, "oauth_states": 0, "message_fields": 0,
        }
        assert reencrypt_email_data(sessions, new_cipher, batch_size=1) == {
            "connections": 0, "oauth_states": 0, "message_fields": 0,
        }

        rollback_cipher = EmailTokenCipher(
            keyring={"legacy": old_key, "next": next_key}, active_key_id="legacy",
        )
        assert reencrypt_email_data(sessions, rollback_cipher, batch_size=1) == {
            "connections": 2, "oauth_states": 1, "message_fields": 2,
        }
        legacy_only_reader = EmailTokenCipher(old_key)

        with sessions() as db:
            connection = db.get(GmailConnection, connection_id)
            assert connection is not None
            assert legacy_only_reader.decrypt(connection.refresh_token_ciphertext, associated_data=f"gmail-connection:{connection_id}:refresh-token") == f"synthetic-token-{connection_id}"
            account = legacy_only_reader.decrypt(connection.account_email_ciphertext, associated_data=f"gmail-connection:{connection_id}:account-email")
            assert connection.account_email_fingerprint == legacy_only_reader.fingerprint(account, purpose="gmail-account")
            state = db.get(GmailOAuthState, state_hash)
            assert state is not None
            assert legacy_only_reader.decrypt(state.code_verifier_ciphertext, associated_data=f"gmail-oauth:{state_hash.hex()}") == "synthetic-verifier"
            message = db.scalar(select(GmailMessageRecord))
            assert message is not None
            assert legacy_only_reader.decrypt(message.sender_ciphertext, associated_data=f"gmail-message:{connection_id}:synthetic-message:sender") == "sender@example.invalid"
            assert legacy_only_reader.decrypt(message.subject_ciphertext, associated_data=f"gmail-message:{connection_id}:synthetic-message:subject") == "synthetic subject"
    finally:
        engine.dispose()


def test_reencryption_resumes_after_a_failed_batch_without_losing_prior_commits():
    old_key = EmailTokenCipher.generate_key()
    old_cipher = EmailTokenCipher(old_key)
    new_cipher = EmailTokenCipher(keyring={"legacy": old_key, "next": EmailTokenCipher.generate_key()}, active_key_id="next")
    engine, sessions = _database()
    first_id = "00000000-0000-0000-0000-000000000001"
    second_id = "00000000-0000-0000-0000-000000000002"
    try:
        with sessions.begin() as db:
            db.add(_connection(old_cipher, first_id, "first@example.invalid"))
            db.add(_connection(old_cipher, second_id, "second@example.invalid"))

        class FailSecondConnectionCipher:
            active_key_id = new_cipher.active_key_id

            def needs_rotation(self, value):
                return new_cipher.needs_rotation(value)

            def decrypt(self, value, *, associated_data):
                if second_id in associated_data:
                    raise ValueError("synthetic interrupted rotation")
                return new_cipher.decrypt(value, associated_data=associated_data)

            def encrypt(self, value, *, associated_data):
                return new_cipher.encrypt(value, associated_data=associated_data)

            def fingerprint(self, value, *, purpose):
                return new_cipher.fingerprint(value, purpose=purpose)

        with pytest.raises(ValueError, match="synthetic interrupted rotation"):
            reencrypt_email_data(sessions, FailSecondConnectionCipher(), batch_size=1)  # type: ignore[arg-type]

        with sessions() as db:
            first = db.get(GmailConnection, first_id)
            second = db.get(GmailConnection, second_id)
            assert first is not None and second is not None
            assert not new_cipher.needs_rotation(first.refresh_token_ciphertext)
            assert new_cipher.needs_rotation(second.refresh_token_ciphertext)

        result = reencrypt_email_data(sessions, new_cipher, batch_size=1)
        assert result == {"connections": 2, "oauth_states": 0, "message_fields": 0}
        assert count_pending_email_reencryption(sessions, new_cipher) == {
            "connections": 0, "oauth_states": 0, "message_fields": 0,
        }
    finally:
        engine.dispose()
