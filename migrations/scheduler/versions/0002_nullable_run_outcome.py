"""Allow NULL outcome on in-flight runs and coalesced = 0 on run_now triggers.

Revision ID: 0002_nullable_run_outcome
Revises: 0001_initial_scheduler
Create Date: 2026-12-19
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_nullable_run_outcome"
down_revision: str | Sequence[str] | None = "0001_initial_scheduler"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SCHEMA = "scheduler"


def upgrade() -> None:
    op.alter_column(
        "runs",
        "outcome",
        existing_type=sa.Text(),
        nullable=True,
        schema=SCHEMA,
    )
    op.drop_constraint("ck_runs_outcome", "runs", schema=SCHEMA, type_="check")
    op.create_check_constraint(
        "ck_runs_outcome",
        "runs",
        "outcome IS NULL OR outcome IN ('EXECUTED', 'SKIPPED_OVERLAP', 'FAILED', 'CANCELLED')",
        schema=SCHEMA,
    )
    op.drop_constraint("ck_runs_coalesced_positive", "runs", schema=SCHEMA, type_="check")
    op.create_check_constraint(
        "ck_runs_coalesced_non_negative",
        "runs",
        "coalesced >= 0",
        schema=SCHEMA,
    )


def downgrade() -> None:
    op.execute(f"UPDATE {SCHEMA}.runs SET coalesced = 1 WHERE coalesced < 1")
    op.drop_constraint("ck_runs_coalesced_non_negative", "runs", schema=SCHEMA, type_="check")
    op.create_check_constraint(
        "ck_runs_coalesced_positive",
        "runs",
        "coalesced >= 1",
        schema=SCHEMA,
    )
    op.execute(f"UPDATE {SCHEMA}.runs SET outcome = 'FAILED' WHERE outcome IS NULL")
    op.drop_constraint("ck_runs_outcome", "runs", schema=SCHEMA, type_="check")
    op.create_check_constraint(
        "ck_runs_outcome",
        "runs",
        "outcome IN ('EXECUTED', 'SKIPPED_OVERLAP', 'FAILED', 'CANCELLED')",
        schema=SCHEMA,
    )
    op.alter_column(
        "runs",
        "outcome",
        existing_type=sa.Text(),
        nullable=False,
        schema=SCHEMA,
    )
