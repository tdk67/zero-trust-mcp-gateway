"""Enforce at most one unfinished run per schedule and index finished_at for pruning.

Revision ID: 0003_one_inflight_run
Revises: 0002_nullable_run_outcome
Create Date: 2026-12-19
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_one_inflight_run"
down_revision: str | Sequence[str] | None = "0002_nullable_run_outcome"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SCHEMA = "scheduler"


def upgrade() -> None:
    op.create_index(
        "uq_runs_one_inflight_per_schedule",
        "runs",
        ["schedule_id"],
        unique=True,
        schema=SCHEMA,
        postgresql_where=sa.text("schedule_id IS NOT NULL AND finished_at IS NULL"),
    )
    op.create_index(
        "ix_runs_finished_at",
        "runs",
        ["finished_at"],
        schema=SCHEMA,
        postgresql_where=sa.text("finished_at IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("ix_runs_finished_at", table_name="runs", schema=SCHEMA)
    op.drop_index("uq_runs_one_inflight_per_schedule", table_name="runs", schema=SCHEMA)
