"""Add Milestone D audit attribution columns (trigger_type, grant_id, schedule_id, run_id).

Revision ID: 0002_milestone_d_audit_columns
Revises: 0001_initial_audit
Create Date: 2026-12-19
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_milestone_d_audit_columns"
down_revision: str | Sequence[str] | None = "0001_initial_audit"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "audit_events",
        sa.Column(
            "trigger_type",
            sa.Text(),
            nullable=False,
            server_default=sa.text("'interactive'"),
        ),
    )
    op.add_column(
        "audit_events",
        sa.Column("grant_id", sa.Text(), nullable=True),
    )
    op.add_column(
        "audit_events",
        sa.Column("schedule_id", sa.Text(), nullable=True),
    )
    op.add_column(
        "audit_events",
        sa.Column("run_id", sa.Text(), nullable=True),
    )
    op.create_check_constraint(
        "ck_audit_events_trigger_type",
        "audit_events",
        "trigger_type IN ('interactive', 'scheduled', 'run_now')",
    )


def downgrade() -> None:
    op.drop_constraint("ck_audit_events_trigger_type", "audit_events", type_="check")
    op.drop_column("audit_events", "run_id")
    op.drop_column("audit_events", "schedule_id")
    op.drop_column("audit_events", "grant_id")
    op.drop_column("audit_events", "trigger_type")
