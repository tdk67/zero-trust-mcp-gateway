"""Programmatic and CLI Alembic runner for all isolated ZeroTrustMCPGateway databases."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from alembic import command
from alembic.config import Config

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from migrations.base_env import MIGRATION_TARGETS  # noqa: E402
from src.shared.config import AppConfig, load_config, validate_required_env  # noqa: E402

MIGRATIONS_DIR = Path(__file__).resolve().parent


def build_alembic_config(
    db_key: str,
    *,
    app_cfg: AppConfig | None = None,
    postgres_password: str | None = None,
) -> Config:
    """Load `migrations/<db_key>/alembic.ini` and attach runtime config/credentials."""
    if db_key not in MIGRATION_TARGETS:
        raise ValueError(f"Unknown migration database key: {db_key!r}")
    ini_path = MIGRATIONS_DIR / db_key / "alembic.ini"
    if not ini_path.exists():
        raise FileNotFoundError(f"Missing Alembic config: {ini_path}")
    cfg = Config(str(ini_path))
    cfg.attributes["configure_logger"] = False
    if app_cfg is not None:
        cfg.attributes["app_cfg"] = app_cfg
    if postgres_password is not None:
        cfg.attributes["postgres_password"] = postgres_password
    return cfg


def upgrade_database(
    db_key: str,
    cfg: AppConfig,
    postgres_password: str,
    *,
    revision: str = "head",
) -> None:
    """Run Alembic upgrade on one database (`tickets`, `gateway`, or `audit`)."""
    alembic_cfg = build_alembic_config(
        db_key,
        app_cfg=cfg,
        postgres_password=postgres_password,
    )
    command.upgrade(alembic_cfg, revision)


def upgrade_all_databases(
    cfg: AppConfig,
    postgres_password: str,
    *,
    revision: str = "head",
) -> list[str]:
    """Run Alembic upgrades sequentially across `tickets`, `gateway`, and `audit`."""
    upgraded: list[str] = []
    for db_key in ("tickets", "gateway", "audit"):
        upgrade_database(db_key, cfg, postgres_password, revision=revision)
        upgraded.append(db_key)
    return upgraded


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", default=None, help="Optional config.json profile override.")
    parser.add_argument(
        "--db",
        choices=("all", "tickets", "gateway", "audit"),
        default="all",
        help="Target database to migrate (default: all).",
    )
    parser.add_argument("--revision", default="head", help="Target Alembic revision (default: head).")
    args = parser.parse_args(argv)

    cfg = load_config(profile=args.profile)
    env_vals = validate_required_env(["POSTGRES_PASSWORD"])
    pg_password = env_vals["POSTGRES_PASSWORD"]

    if args.db == "all":
        upgraded = upgrade_all_databases(cfg, pg_password, revision=args.revision)
    else:
        upgrade_database(args.db, cfg, pg_password, revision=args.revision)
        upgraded = [args.db]

    print(
        f"Alembic upgrade complete (profile={cfg.profile}, revision={args.revision}, "
        f"databases={','.join(upgraded)})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
