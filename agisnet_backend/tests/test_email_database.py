from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect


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
    assert {"refresh_token_ciphertext", "account_email_ciphertext", "account_email_fingerprint", "history_cursor", "history_page_token", "initial_page_token", "watch_expiration_at", "cloud_analysis_consent"} <= {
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
