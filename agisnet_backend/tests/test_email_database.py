import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect

from agisnet.email.database import create_database_engine, normalize_database_url


@pytest.mark.parametrize("dsn", [
    "postgresql://db.example.test/mail",
    "postgresql://db.example.test/mail?sslmode=disable",
    "postgresql://db.example.test/mail?sslmode=require&host=other.example.test",
    "postgresql://db.example.test/mail?sslmode=require&service=other",
    "postgresql://db.example.test/other?sslmode=require",
])
def test_staging_database_rejects_unpinned_or_insecure_target(dsn):
    from agisnet.email.database import validate_staging_database

    with pytest.raises(ValueError, match="staging PostgreSQL"):
        validate_staging_database(normalize_database_url(dsn), "db.example.test", "mail")


def test_normalize_database_url_uses_psycopg_for_postgresql_provider_schemes():
    for scheme in ("postgres://", "postgresql://", "postgresql+psycopg://"):
        url = normalize_database_url(
            f"{scheme}agisnet:password%40value@db.example.invalid:5432/agisnet?sslmode=require",
        )

        assert url.drivername == "postgresql+psycopg"
        assert url.username == "agisnet"
        assert url.password == "password@value"
        assert url.host == "db.example.invalid"
        assert url.database == "agisnet"
        assert url.query["sslmode"] == "require"


def test_normalize_database_url_preserves_sqlite_for_isolated_tests():
    url = normalize_database_url("sqlite:///synthetic.db")

    assert url.drivername == "sqlite"
    assert url.database == "synthetic.db"


def test_normalize_database_url_rejects_invalid_urls_without_echoing_credentials():
    with pytest.raises(ValueError, match="database URL is invalid") as error:
        normalize_database_url("postgresql://user:private-secret@db.example.invalid:not-a-port/agisnet")

    assert "private-secret" not in str(error.value)


def test_create_database_engine_uses_normalized_postgresql_driver_without_connecting():
    engine = create_database_engine("postgres://user:private-secret@db.example.invalid/agisnet")

    try:
        assert engine.url.drivername == "postgresql+psycopg"
        assert engine.pool._pre_ping is True
    finally:
        engine.dispose()


def test_gmail_initial_migration_creates_all_tables_and_constraints(tmp_path, monkeypatch):
    database_path = tmp_path / "gmail-migration.sqlite3"
    url = f"sqlite:///{database_path.as_posix()}"
    monkeypatch.setenv("AGISNET_DATABASE_URL", url)
    config = Config("alembic.ini")
    config.attributes["configure_logger"] = False
    config.set_main_option("sqlalchemy.url", url)

    command.upgrade(config, "head")

    engine = create_engine(url)
    inspector = inspect(engine)
    assert set(inspector.get_table_names()) == {
        "alembic_version",
        "gmail_connections",
        "gmail_message_records",
        "gmail_oauth_states",
        "gmail_webhook_events",
    }
    assert {"refresh_token_ciphertext", "account_email_ciphertext", "account_email_fingerprint", "history_cursor", "history_page_token", "initial_page_token", "watch_expiration_at", "full_content_consent", "cloud_analysis_consent"} <= {
        column["name"] for column in inspector.get_columns("gmail_connections")
    }
    assert any(index["name"] == "ix_gmail_connections_watch_expiration" for index in inspector.get_indexes("gmail_connections"))
    assert any(constraint["name"] == "uq_gmail_webhook_pubsub_message" for constraint in inspector.get_unique_constraints("gmail_webhook_events"))


def test_gmail_migration_downgrade_removes_only_gmail_tables(tmp_path, monkeypatch):
    url = f"sqlite:///{(tmp_path / 'gmail-downgrade.sqlite3').as_posix()}"
    monkeypatch.setenv("AGISNET_DATABASE_URL", url)
    config = Config("alembic.ini")
    config.attributes["configure_logger"] = False
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    command.downgrade(config, "base")

    assert inspect(create_engine(url)).get_table_names() == ["alembic_version"]
