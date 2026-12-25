"""Opt-in integration test for a disposable local PostgreSQL database.

Set AGISNET_TEST_POSTGRES_URL to a local database named agisnet_gmail_test*.
The test refuses remote hosts and any database name outside that prefix.
"""
from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlsplit

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker

from agisnet.email.crypto import EmailTokenCipher
from agisnet.email.models import GmailConnection, GmailMessageRecord, GmailOAuthState, GmailWebhookEvent


TEST_URL = os.environ.get("AGISNET_TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not TEST_URL, reason="AGISNET_TEST_POSTGRES_URL is not configured")


def _exercise_staging_routes(client, app, headers):
    from test_email_service import FakeGoogleTransport

    fake = FakeGoogleTransport()
    service = app.state.gmail_email_service
    service.transport = service.gmail.transport = service.oauth.transport = fake
    root = "/v1/email"
    for _ in range(2):
        start = client.post(root + "/oauth/start", headers=headers, json={"consent": True})
        assert start.status_code == 200
        params = parse_qs(urlsplit(start.json()["authorization_url"]).query)
        assert params["scope"] == ["https://www.googleapis.com/auth/gmail.readonly"]
        assert params["redirect_uri"] == ["https://agisnet.example.test/v1/email/oauth/callback"]
        assert params["code_challenge_method"] == ["S256"]
        fake.expected_code_challenge = params["code_challenge"][0]
        callback = client.get(root + "/oauth/callback", params={"state": params["state"][0], "code": "synthetic"})
        assert callback.status_code == 200
        assert callback.headers["referrer-policy"] == "no-referrer"
        accounts = client.get(root + "/connections", headers=headers).json()["connections"]
        assert len(accounts) == 1 and accounts[0]["full_content_consent"] is False
        path = root + "/connections/" + accounts[0]["id"]
        assert client.post(path + "/sync", headers=headers).status_code == 200
        items = client.get(path + "/messages", headers=headers).json()["messages"]
        assert len(items) == 1 and items[0]["analysis_result"] is None
        consent = client.put(path + "/full-content-consent", headers=headers, json={"enabled": True})
        assert consent.json()["full_content_consent"] is True
        assert not consent.json()["cloud_analysis_consent"] and not consent.json()["external_url_analysis_consent"]
        before = len(fake.calls)
        blocked = client.post(path + "/messages/" + items[0]["id"] + "/analyze", headers=headers)
        assert blocked.status_code == 503 and blocked.json()["error"]["code"] == "gmail_body_analysis_disabled"
        assert len(fake.calls) == before
        assert client.delete(path, headers=headers).json()["status"] == "disconnected"
        assert client.get(root + "/connections", headers=headers).json()["connections"] == []
    assert sum(url.endswith("/users/me/watch") for _, url, _, _ in fake.calls) == 2
    assert all("format=full" not in url and "/attachments/" not in url for _, url, _, _ in fake.calls)


def test_postgresql_migration_constraints_orm_crypto_and_rollback(monkeypatch):
    assert TEST_URL is not None
    monkeypatch.setenv("AGISNET_DATABASE_URL", TEST_URL)
    url = make_url(TEST_URL)
    assert url.drivername == "postgresql+psycopg", "PostgreSQL test URL must use postgresql+psycopg"
    assert url.host in {"localhost", "127.0.0.1", "::1"}, "PostgreSQL test host must be loopback"
    assert not url.query, "Test database URL cannot override the connection target"
    assert (url.database or "").startswith("agisnet_gmail_test"), "Use a disposable agisnet_gmail_test* database"

    engine = create_engine(TEST_URL, pool_pre_ping=True)
    config = Config("alembic.ini")
    config.attributes["configure_logger"] = False
    config.set_main_option("sqlalchemy.url", TEST_URL.replace("%", "%%"))
    try:
        existing = set(inspect(engine).get_table_names())
        assert existing <= {"alembic_version"}, "Use an empty disposable PostgreSQL test database"
        if existing:
            with engine.connect() as db:
                assert not db.execute(text("SELECT 1 FROM alembic_version")).first(), "Database already migrated"
        from agisnet.api.app import create_app
        from agisnet.core.settings import Settings
        from fastapi.testclient import TestClient

        monkeypatch.setenv("AGISNET_ENV", "staging")
        monkeypatch.setenv("AGISNET_STAGING_DATABASE_HOST", url.host)
        monkeypatch.setenv("AGISNET_STAGING_DATABASE_NAME", url.database)
        settings = Settings(
            _env_file=None, app_token_secret=os.urandom(32).hex(), rate_limit_burst=40,
            staging_backend_origin="https://agisnet.example.test", staging_google_project_id="synthetic",
            email_token_encryption_key=EmailTokenCipher.generate_key(),
            google_oauth_client_id="synthetic", google_oauth_client_secret="synthetic",
            google_oauth_redirect_uri="https://agisnet.example.test/v1/email/oauth/callback",
            google_pubsub_topic="projects/synthetic/topics/test",
            google_pubsub_subscription="projects/synthetic/subscriptions/test",
            google_pubsub_audience="https://agisnet.example.test/v1/email/webhooks/gmail",
            google_pubsub_service_account="agisnet@synthetic.iam.gserviceaccount.com",
            email_webhook_public_url="https://agisnet.example.test/v1/email/webhooks/gmail",
        )
        assert settings.env == "staging" and not settings.email_body_analysis_enabled
        command.upgrade(config, "20261221_01")
        with engine.begin() as db:
            db.execute(text("""INSERT INTO gmail_connections
                (id, install_id, account_email_ciphertext, account_email_fingerprint,
                 refresh_token_ciphertext, granted_scopes, created_at, updated_at)
                VALUES ('baseline', 'synthetic', 'a', 'b', 'c', 'test', now(), now())"""))
        app = create_app(settings)
        try:
            with TestClient(app) as client:
                assert client.get("/health").status_code == 200
                assert client.get("/ready").status_code == 503
                command.upgrade(config, "head")
                assert client.get("/ready").status_code == 200
                from agisnet.api.auth import issue_token

                token, _ = issue_token(settings.app_token_secret, ttl_seconds=600)
                headers = {"Authorization": f"Bearer {token}"}
                assert client.get("/v1/email/connections", headers=headers).json() == {"connections": []}
                blocked = client.post("/v1/email/connections/test/messages/test/analyze", headers=headers)
                assert blocked.status_code == 503
                assert blocked.json()["error"]["code"] == "gmail_body_analysis_disabled"
                assert blocked.headers["cache-control"] == "no-store"
                assert blocked.headers["x-agisnet-api-version"] == "1"
                assert token not in blocked.text
                _exercise_staging_routes(client, app, headers)
        finally:
            app.state.gmail_database_engine.dispose()
        with engine.connect() as db:
            assert db.execute(text("""SELECT full_content_consent, external_url_analysis_consent,
                cloud_analysis_consent FROM gmail_connections WHERE id = 'baseline'""")).one() == (False, False, False)
        command.upgrade(config, "head")

        inspector = inspect(engine)
        columns = {col["name"]: col["type"] for col in inspector.get_columns("gmail_connections")}
        assert str(columns["refresh_token_ciphertext"]) == "BYTEA"
        assert columns["watch_expiration_at"].timezone is True
        assert str(columns["full_content_consent"]) == str(columns["external_url_analysis_consent"]) == "BOOLEAN"
        messages = {col["name"]: col["type"] for col in inspector.get_columns("gmail_message_records")}
        assert str(messages["analysis_result"]) == "JSON"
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

        # Verify exactly what a rollback discards, without touching a hosted database.
        with engine.begin() as db:
            db.execute(text("""UPDATE gmail_connections SET full_content_consent = true,
                external_url_analysis_consent = true WHERE id = 'baseline'"""))
        command.downgrade(config, "20261224_01")
        fields = {c["name"] for c in inspect(engine).get_columns("gmail_connections")}
        assert "external_url_analysis_consent" not in fields and "full_content_consent" in fields
        command.downgrade(config, "20261221_01")
        assert "full_content_consent" not in {c["name"] for c in inspect(engine).get_columns("gmail_connections")}
        command.upgrade(config, "head")
        with engine.connect() as db:
            assert db.execute(text("""SELECT full_content_consent, external_url_analysis_consent
                FROM gmail_connections WHERE id = 'baseline'""")).one() == (False, False)
        command.downgrade(config, "base")
        assert not ({"gmail_connections", "gmail_message_records", "gmail_oauth_states", "gmail_webhook_events"} & set(inspect(engine).get_table_names()))
    finally:
        engine.dispose()
