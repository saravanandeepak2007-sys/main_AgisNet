"""Opt-in integration test for a disposable local PostgreSQL database.

Set AGISNET_TEST_POSTGRES_URL to a local database named agisnet_gmail_test*.
The test refuses remote hosts and any database name outside that prefix.
"""
from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker

from agisnet.email.crypto import EmailTokenCipher
from agisnet.email.models import GmailConnection, GmailMessageRecord, GmailOAuthState, GmailWebhookEvent


TEST_URL = os.environ.get("AGISNET_TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not TEST_URL, reason="AGISNET_TEST_POSTGRES_URL is not configured")


def test_postgresql_migration_constraints_orm_crypto_and_rollback(monkeypatch):
    assert TEST_URL is not None
    monkeypatch.setenv("AGISNET_DATABASE_URL", TEST_URL)
    url = make_url(TEST_URL)
    assert url.drivername == "postgresql+psycopg", "PostgreSQL test URL must use postgresql+psycopg"
    assert url.host in {"localhost", "127.0.0.1", "::1"}, "PostgreSQL test host must be loopback"
    assert (url.database or "").startswith("agisnet_gmail_test"), "Use a disposable agisnet_gmail_test* database"

    engine = create_engine(TEST_URL, pool_pre_ping=True)
    config = Config("alembic.ini")
    config.attributes["configure_logger"] = False
    config.set_main_option("sqlalchemy.url", TEST_URL.replace("%", "%%"))
    allowed_tables = {
        "alembic_version", "gmail_connections", "gmail_message_records",
        "gmail_oauth_states", "gmail_webhook_events",
    }
    try:
        existing = set(inspect(engine).get_table_names())
        assert not existing - allowed_tables, "Dedicated PostgreSQL test database contains unrelated tables"
        command.downgrade(config, "base")
        command.upgrade(config, "head")

        inspector = inspect(engine)
        assert {"gmail_connections", "gmail_message_records", "gmail_oauth_states", "gmail_webhook_events"} <= set(inspector.get_table_names())
        assert {"ix_gmail_connections_install_id", "ix_gmail_connections_status", "ix_gmail_connections_watch_expiration"} <= {
            index["name"] for index in inspector.get_indexes("gmail_connections")
        }
        assert {"uq_gmail_connection_install_account"} <= {
            constraint["name"] for constraint in inspector.get_unique_constraints("gmail_connections")
        }
        assert {"uq_gmail_message_connection_id"} <= {
            constraint["name"] for constraint in inspector.get_unique_constraints("gmail_message_records")
        }
        assert {"uq_gmail_webhook_pubsub_message"} <= {
            constraint["name"] for constraint in inspector.get_unique_constraints("gmail_webhook_events")
        }
        assert any(key["referred_table"] == "gmail_connections" for key in inspector.get_foreign_keys("gmail_message_records"))
        assert any(key["referred_table"] == "gmail_connections" for key in inspector.get_foreign_keys("gmail_oauth_states"))
        assert any(key["referred_table"] == "gmail_connections" for key in inspector.get_foreign_keys("gmail_webhook_events"))

        sessions = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
        cipher = EmailTokenCipher(EmailTokenCipher.generate_key())
        suffix = uuid.uuid4().hex
        owner = uuid.uuid4().hex[:22]
        connection_id = str(uuid.uuid4())
        account = f"synthetic-{suffix}@example.invalid"
        now = datetime.now(timezone.utc)

        def new_connection(id_: str, fingerprint: bytes) -> GmailConnection:
            return GmailConnection(
                id=id_, install_id=owner,
                account_email_ciphertext=cipher.encrypt(account, associated_data=f"gmail-connection:{id_}:account-email"),
                account_email_fingerprint=fingerprint,
                refresh_token_ciphertext=cipher.encrypt("synthetic-refresh-token", associated_data=f"gmail-connection:{id_}:refresh-token"),
                granted_scopes="https://www.googleapis.com/auth/gmail.readonly",
                history_cursor="100", status="connected", sync_status="idle",
                cloud_analysis_consent=False, created_at=now, updated_at=now,
            )

        fingerprint = cipher.fingerprint(account, purpose="gmail-account")
        with pytest.raises(RuntimeError, match="synthetic rollback"):
            with sessions.begin() as db:
                db.add(new_connection(str(uuid.uuid4()), fingerprint))
                db.flush()
                raise RuntimeError("synthetic rollback")
        with sessions() as db:
            assert db.scalar(select(GmailConnection.id).where(GmailConnection.install_id == owner)) is None

        with sessions.begin() as db:
            db.add(new_connection(connection_id, fingerprint))
            db.add(GmailOAuthState(
                state_hash=os.urandom(32), install_id=owner, connection_id=connection_id,
                code_verifier_ciphertext=cipher.encrypt("synthetic-pkce-verifier", associated_data="synthetic-state"),
                created_at=now, expires_at=now, consumed_at=now,
            ))
            db.add(GmailMessageRecord(
                connection_id=connection_id, gmail_message_id=f"synthetic-{suffix}",
                sender_ciphertext=cipher.encrypt("sender@example.invalid", associated_data=f"gmail-message:{connection_id}:synthetic-{suffix}:sender"),
                subject_ciphertext=cipher.encrypt("synthetic subject", associated_data=f"gmail-message:{connection_id}:synthetic-{suffix}:subject"),
                completeness="metadata_only", analysis_status="not_consented", seen_at=now,
            ))
            db.add(GmailWebhookEvent(
                pubsub_message_id=f"synthetic-{suffix}", connection_id=connection_id,
                history_id="100", received_at=now, status="received",
            ))

        with sessions() as db:
            saved = db.get(GmailConnection, connection_id)
            assert saved is not None
            assert cipher.decrypt(saved.refresh_token_ciphertext, associated_data=f"gmail-connection:{connection_id}:refresh-token") == "synthetic-refresh-token"
            assert b"synthetic-refresh-token" not in saved.refresh_token_ciphertext
            message = db.scalar(select(GmailMessageRecord).where(GmailMessageRecord.connection_id == connection_id))
            assert message is not None and message.sender_ciphertext and b"sender@example.invalid" not in message.sender_ciphertext

        with sessions.begin() as db:
            with pytest.raises(IntegrityError):
                with db.begin_nested():
                    db.add(new_connection(str(uuid.uuid4()), fingerprint))
                    db.flush()
            with pytest.raises(IntegrityError):
                with db.begin_nested():
                    db.add(GmailMessageRecord(
                        connection_id=str(uuid.uuid4()), gmail_message_id=f"orphan-{suffix}", seen_at=now,
                    ))
                    db.flush()

        command.downgrade(config, "base")
        assert not ({"gmail_connections", "gmail_message_records", "gmail_oauth_states", "gmail_webhook_events"} & set(inspect(engine).get_table_names()))
    finally:
        engine.dispose()
