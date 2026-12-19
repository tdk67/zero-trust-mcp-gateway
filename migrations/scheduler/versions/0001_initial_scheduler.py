"""Initial scheduler database schema (scheduler.grants, scheduler.schedules, scheduler.runs).

Revision ID: 0001_initial_scheduler
Revises:
Create Date: 2026-12-19
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_scheduler"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SCHEMA = "scheduler"


def upgrade() -> None:
    op.create_table(
        "grants",
        sa.Column("grant_id", sa.Text(), nullable=False),
        sa.Column("owner_sub", sa.Text(), nullable=False),
        sa.Column("action", sa.Text(), nullable=False),
        sa.Column("scopes", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("offline_sid", sa.Text(), nullable=True),
        sa.Column("refresh_token_ciphertext", sa.Text(), nullable=True),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by_sub", sa.Text(), nullable=True),
        sa.Column("consent_state", sa.Text(), nullable=True),
        sa.Column("pkce_verifier_ciphertext", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("grant_id", name="pk_grants"),
        sa.CheckConstraint(
            "status IN ('PENDING_CONSENT', 'ACTIVE', 'REVOKED', 'EXPIRED', 'INVALIDATED')",
            name="ck_grants_status",
        ),
        sa.CheckConstraint(
            "expires_at > created_at",
            name="ck_grants_expires_after_created",
        ),
        schema=SCHEMA,
    )
    op.create_index(
        "uq_grants_active_owner_action",
        "grants",
        ["owner_sub", "action"],
        unique=True,
        schema=SCHEMA,
        postgresql_where=sa.text("status = 'ACTIVE'"),
    )

    op.create_table(
        "schedules",
        sa.Column("schedule_id", sa.Text(), nullable=False),
        sa.Column("grant_id", sa.Text(), nullable=False),
        sa.Column("interval_seconds", sa.Integer(), nullable=False),
        sa.Column("approval_window_seconds", sa.Integer(), nullable=False),
        sa.Column("next_due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "pending_late",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("FALSE"),
        ),
        sa.Column("active_run_id", sa.Text(), nullable=True),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column(
            "consecutive_failures",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.PrimaryKeyConstraint("schedule_id", name="pk_schedules"),
        sa.ForeignKeyConstraint(
            ["grant_id"],
            [f"{SCHEMA}.grants.grant_id"],
            name="fk_schedules_grant_id_grants",
        ),
        sa.CheckConstraint(
            "interval_seconds >= 1",
            name="ck_schedules_interval_seconds_positive",
        ),
        sa.CheckConstraint(
            "approval_window_seconds >= 1",
            name="ck_schedules_approval_window_seconds_positive",
        ),
        sa.CheckConstraint(
            "status IN ('ACTIVE', 'PAUSED', 'PAUSED_ERRORS', 'ENDED')",
            name="ck_schedules_status",
        ),
        sa.CheckConstraint(
            "consecutive_failures >= 0",
            name="ck_schedules_consecutive_failures_non_negative",
        ),
        schema=SCHEMA,
    )
    op.create_index(
        "ix_schedules_status_next_due_at",
        "schedules",
        ["status", "next_due_at"],
        schema=SCHEMA,
    )

    op.create_table(
        "runs",
        sa.Column("run_id", sa.Text(), nullable=False),
        sa.Column("schedule_id", sa.Text(), nullable=True),
        sa.Column("grant_id", sa.Text(), nullable=False),
        sa.Column("trigger_type", sa.Text(), nullable=False),
        sa.Column("slot", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "late",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("FALSE"),
        ),
        sa.Column(
            "coalesced",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("1"),
        ),
        sa.Column("outcome", sa.Text(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("report", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.PrimaryKeyConstraint("run_id", name="pk_runs"),
        sa.ForeignKeyConstraint(
            ["schedule_id"],
            [f"{SCHEMA}.schedules.schedule_id"],
            name="fk_runs_schedule_id_schedules",
        ),
        sa.ForeignKeyConstraint(
            ["grant_id"],
            [f"{SCHEMA}.grants.grant_id"],
            name="fk_runs_grant_id_grants",
        ),
        sa.CheckConstraint(
            "trigger_type IN ('scheduled', 'run_now')",
            name="ck_runs_trigger_type",
        ),
        sa.CheckConstraint(
            "coalesced >= 1",
            name="ck_runs_coalesced_positive",
        ),
        sa.CheckConstraint(
            "outcome IN ('EXECUTED', 'SKIPPED_OVERLAP', 'FAILED', 'CANCELLED')",
            name="ck_runs_outcome",
        ),
        schema=SCHEMA,
    )
    op.create_index(
        "ix_runs_schedule_id_slot",
        "runs",
        ["schedule_id", "slot"],
        schema=SCHEMA,
    )
    op.create_index(
        "ix_runs_grant_id",
        "runs",
        ["grant_id"],
        schema=SCHEMA,
    )


def downgrade() -> None:
    op.drop_index("ix_runs_grant_id", table_name="runs", schema=SCHEMA)
    op.drop_index("ix_runs_schedule_id_slot", table_name="runs", schema=SCHEMA)
    op.drop_table("runs", schema=SCHEMA)
    op.drop_index("ix_schedules_status_next_due_at", table_name="schedules", schema=SCHEMA)
    op.drop_table("schedules", schema=SCHEMA)
    op.drop_index("uq_grants_active_owner_action", table_name="grants", schema=SCHEMA)
    op.drop_table("grants", schema=SCHEMA)
