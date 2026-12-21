"""Database engine/session factory for Gmail state. No connections are opened at import time."""
from __future__ import annotations

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker


def create_database_engine(database_url: str) -> Engine:
    if not database_url:
        raise ValueError("AGISNET_DATABASE_URL is required for Gmail integration")
    if not database_url.startswith(("postgresql+psycopg://", "sqlite:///", "sqlite+pysqlite:///")):
        raise ValueError("database URL must use PostgreSQL or SQLite for tests")
    options = {"pool_pre_ping": True}
    if database_url.startswith("postgresql+"):
        options.update(pool_size=5, max_overflow=5, pool_recycle=1800)
    return create_engine(database_url, **options)


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
