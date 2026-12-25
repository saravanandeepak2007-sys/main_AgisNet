from logging.config import fileConfig
import os

from alembic import context
from sqlalchemy import engine_from_config, pool

from agisnet.email.models import Base
from agisnet.email.database import normalize_database_url, validate_staging_database

config = context.config
if config.config_file_name is not None and config.attributes.get("configure_logger", True):
    # Alembic's fileConfig replaces root handlers and can close pytest's capture
    # handlers. Programmatic migration tests set configure_logger=False.
    fileConfig(config.config_file_name, disable_existing_loggers=False)
database_url = os.environ.get("AGISNET_DATABASE_URL")
staging = os.getenv("AGISNET_ENV", "").strip().lower() == "staging"
if not staging and (os.getenv("AGISNET_STAGING_DATABASE_HOST") or os.getenv("AGISNET_STAGING_DATABASE_NAME")):
    raise ValueError("Explicit staging environment required for these database settings")
if staging and not database_url:
    raise ValueError("Staging migrations require an explicit database URL")
if not database_url:
    # Load the same ignored local .env file as the application; no values are printed.
    from agisnet.core.settings import Settings
    local_settings = Settings()
    if local_settings.env == "staging":
        raise ValueError("Export staging settings explicitly before running migrations")
    if local_settings.database_url is not None:
        database_url = local_settings.database_url.get_secret_value()
if database_url:
    url = normalize_database_url(database_url)
    if staging:
        validate_staging_database(url, os.environ.get("AGISNET_STAGING_DATABASE_HOST"),
                                  os.environ.get("AGISNET_STAGING_DATABASE_NAME"))
    database_url = url.render_as_string(hide_password=False)
    # Alembic's ConfigParser treats percent as interpolation syntax.
    config.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))
target_metadata = Base.metadata


def run_migrations_offline() -> None:
    context.configure(url=config.get_main_option("sqlalchemy.url"), target_metadata=target_metadata,
                      literal_binds=True, dialect_opts={"paramstyle": "named"}, compare_type=True)
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connectable = engine_from_config(config.get_section(config.config_ini_section, {}), prefix="sqlalchemy.",
                                     poolclass=pool.NullPool, pool_pre_ping=True)
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
