"""Shared Alembic async environment helper enforcing SET ROLE <db>_owner and sslmode mapping."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from logging.config import fileConfig
from typing import Any

from alembic import context
from sqlalchemy import Connection, pool, text
from sqlalchemy.engine import URL
from sqlalchemy.ext.asyncio import create_async_engine

from src.shared.config import AppConfig, load_config, validate_required_env
from src.shared.db_pool import SSLMODE_TO_ASYNCPG


@dataclass(frozen=True, slots=True)
class MigrationTarget:
    """Declarative specification for one isolated PostgreSQL database migration unit."""

    db_key: str
    owner_role: str
    app_roles: tuple[str, ...]


MIGRATION_TARGETS: dict[str, MigrationTarget] = {
    "tickets": MigrationTarget(
        db_key="tickets",
        owner_role="tickets_owner",
        app_roles=("tickets_app",),
    ),
    "gateway": MigrationTarget(
        db_key="gateway",
        owner_role="gateway_owner",
        app_roles=("gateway_app",),
    ),
    "audit": MigrationTarget(
        db_key="audit",
        owner_role="audit_owner",
        app_roles=("audit_writer", "audit_reader"),
    ),
    "scheduler": MigrationTarget(
        db_key="scheduler",
        owner_role="scheduler_owner",
        app_roles=("scheduler_app",),
    ),
}

def resolve_db_name(cfg: AppConfig, db_key: str) -> str:
    """Resolve physical database name from AppConfig.services.postgres.databases."""
    db_map = {
        "tickets": cfg.services.postgres.databases.tickets,
        "gateway": cfg.services.postgres.databases.gateway,
        "audit": cfg.services.postgres.databases.audit,
        "scheduler": cfg.services.postgres.databases.scheduler,
    }
    if db_key not in db_map:
        raise ValueError(f"Unknown migration database key: {db_key!r}")
    return db_map[db_key]


def build_async_migration_url(cfg: AppConfig, db_key: str, postgres_password: str) -> URL:
    """Build SQLAlchemy asyncpg URL using bootstrap_user without embedding sslmode in query string."""
    pg = cfg.services.postgres
    return URL.create(
        drivername="postgresql+asyncpg",
        username=pg.bootstrap_user,
        password=postgres_password,
        host=pg.host,
        port=pg.port,
        database=resolve_db_name(cfg, db_key),
    )


def build_asyncpg_connect_args(sslmode: str) -> dict[str, Any]:
    """Map PostgreSQL sslmode config string to asyncpg `connect_args`."""
    if sslmode not in SSLMODE_TO_ASYNCPG:
        raise ValueError(f"Unsupported PostgreSQL sslmode: {sslmode!r}")
    return {"ssl": SSLMODE_TO_ASYNCPG[sslmode]}


def _run_sync_migrations(connection: Connection) -> None:
    context.configure(connection=connection, target_metadata=None)
    with context.begin_transaction():
        context.run_migrations()


async def _run_async_migrations(
    target: MigrationTarget,
    cfg: AppConfig,
    postgres_password: str,
) -> None:
    url = build_async_migration_url(cfg, target.db_key, postgres_password)
    connect_args = build_asyncpg_connect_args(cfg.services.postgres.sslmode)
    connectable = create_async_engine(
        url,
        poolclass=pool.NullPool,
        connect_args=connect_args,
    )
    try:
        async with connectable.connect() as connection:
            # Persist SET ROLE at session level so alembic_version and all DDL belong to <db>_owner.
            await connection.execute(text(f'SET ROLE "{target.owner_role}"'))
            await connection.commit()

            await connection.run_sync(_run_sync_migrations)

            revokes = ", ".join(
                "PUBLIC" if role == "PUBLIC" else f'"{role}"'
                for role in ("PUBLIC", *target.app_roles)
            )
            await connection.execute(
                text(
                    f"DO $$ BEGIN "
                    f"IF to_regclass('public.alembic_version') IS NOT NULL THEN "
                    f"REVOKE ALL ON TABLE alembic_version FROM {revokes}; "
                    f"END IF; END $$;"
                )
            )
            await connection.commit()
    finally:
        await connectable.dispose()


def run_migrations_for_db(db_key: str) -> None:
    """Entrypoint invoked by `migrations/<db>/env.py`."""
    if db_key not in MIGRATION_TARGETS:
        raise ValueError(f"Unknown migration target: {db_key!r}")
    target = MIGRATION_TARGETS[db_key]

    alembic_cfg = context.config
    if alembic_cfg.config_file_name is not None and alembic_cfg.attributes.get("configure_logger", True):
        fileConfig(alembic_cfg.config_file_name, disable_existing_loggers=False)

    app_cfg: AppConfig | None = alembic_cfg.attributes.get("app_cfg")
    if app_cfg is None:
        app_cfg = load_config()

    postgres_password: str | None = alembic_cfg.attributes.get("postgres_password")
    if not postgres_password:
        postgres_password = validate_required_env(["POSTGRES_PASSWORD"])["POSTGRES_PASSWORD"]

    if context.is_offline_mode():
        url = build_async_migration_url(app_cfg, target.db_key, "")
        context.configure(url=url, target_metadata=None, literal_binds=True)
        with context.begin_transaction():
            context.run_migrations()
        return

    asyncio.run(_run_async_migrations(target, app_cfg, postgres_password))
