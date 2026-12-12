"""Alembic environment for the isolated `tickets` database."""

from __future__ import annotations

from migrations.base_env import run_migrations_for_db

run_migrations_for_db("tickets")
