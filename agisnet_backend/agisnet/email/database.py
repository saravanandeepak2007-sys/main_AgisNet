"""Database engine/session factory for Gmail state. No connections are opened at import time."""
from __future__ import annotations

from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import Engine, URL, make_url
from sqlalchemy.orm import Session, sessionmaker


def normalize_database_url(database_url: str) -> URL:
    """Return a parsed URL using the installed PostgreSQL driver without exposing credentials."""
    if not isinstance(database_url, str) or not database_url.strip():
        raise ValueError("AGISNET_DATABASE_URL is required for Gmail integration")

    try:
        url = make_url(database_url.strip())
    except Exception:
        # SQLAlchemy's parse errors can include the input URL, so replace them with a static message.
        raise ValueError("database URL is invalid") from None

    if url.drivername in {"postgres", "postgresql", "postgresql+psycopg"}:
        return url.set(drivername="postgresql+psycopg")
    if url.drivername in {"sqlite", "sqlite+pysqlite"}:
        return url
    raise ValueError("database URL must use PostgreSQL or SQLite for tests")


def validate_staging_database(url: URL, host: str | None, name: str | None) -> None:
    if (not host or not name or url.drivername != "postgresql+psycopg"
            or url.host != host or url.database != name
            or set(url.query) - {"sslmode", "sslrootcert"}
            or (host not in {"localhost", "127.0.0.1", "::1"}
                and url.query.get("sslmode") not in {"verify-full", "verify-ca", "require"})):
        raise ValueError("Check staging PostgreSQL host, database name and TLS settings")


def check_database_connection(engine: Engine, *, gmail_schema: bool = False) -> None:
    """Perform a read-only probe with bounded PostgreSQL connection and statement waits."""
    with engine.connect() as connection:
        with connection.begin():
            if engine.dialect.name == "postgresql":
                connection.execute(text("SET LOCAL statement_timeout = '5000ms'"))
            connection.execute(text("SELECT 1")).scalar_one()
            if gmail_schema:
                from .models import Base

                if connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one() != "20261224_02":
                    raise ValueError("Gmail migrations are incomplete")
                for table in Base.metadata.sorted_tables:
                    connection.execute(select(table).limit(0)).close()


def create_database_engine(database_url: str) -> Engine:
    url = normalize_database_url(database_url)
    options = {"pool_pre_ping": True}
    if url.drivername == "postgresql+psycopg":
        options.update(
            pool_size=5,
            max_overflow=5,
            pool_recycle=1800,
            pool_timeout=5,
            connect_args={"connect_timeout": 5},
        )
    return create_engine(url, **options)


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
