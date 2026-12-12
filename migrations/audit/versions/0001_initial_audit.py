"""Initial audit database schema (lab_epochs + append-only audit_events).

Revision ID: 0001_initial_audit
Revises:
Create Date: 2026-12-12
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_audit"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "lab_epochs",
        sa.Column(
            "lab_run_id",
            sa.Integer(),
            sa.Identity(always=False),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.PrimaryKeyConstraint("lab_run_id", name="pk_lab_epochs"),
    )
    op.execute("INSERT INTO lab_epochs (lab_run_id) VALUES (1);")
    op.execute("SELECT setval(pg_get_serial_sequence('lab_epochs', 'lab_run_id'), 1, true);")
    # audit_writer needs SELECT on lab_epochs only (current_lab_run_id & INSERT ... RETURNING),
    # while audit_events remains strictly INSERT-only for audit_writer.
    op.execute("GRANT SELECT ON TABLE lab_epochs TO audit_writer;")

    op.create_table(
        "audit_events",
        sa.Column("event_id", sa.Text(), nullable=False),
        sa.Column("lab_run_id", sa.Integer(), nullable=False),
        sa.Column("correlation_id", sa.Text(), nullable=False),
        sa.Column("timestamp_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("human_sub", sa.Text(), nullable=False),
        sa.Column("agent_client_id", sa.Text(), nullable=False),
        sa.Column("source_layer", sa.Text(), nullable=False),
        sa.Column("server_id", sa.Text(), nullable=True),
        sa.Column("tool_or_route", sa.Text(), nullable=False),
        sa.Column("args_hmac_sha256", sa.Text(), nullable=False),
        sa.Column("token_summary", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("decision", sa.Text(), nullable=False),
        sa.Column("reason_code", sa.Text(), nullable=False),
        sa.Column(
            "injection_flags",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "pii_redacted_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "latency_ms",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.PrimaryKeyConstraint("event_id", name="pk_audit_events"),
        sa.CheckConstraint(
            "decision IN ('ALLOW', 'DENY', 'HITL_PENDING', 'HITL_APPROVED', 'HITL_REJECTED', 'RATE_LIMITED', 'RUG_PULL_BLOCKED')",
            name="ck_audit_events_decision",
        ),
        sa.CheckConstraint(
            "pii_redacted_count >= 0",
            name="ck_audit_events_pii_redacted_count",
        ),
        sa.CheckConstraint(
            "latency_ms >= 0",
            name="ck_audit_events_latency_ms",
        ),
    )
    op.create_index("ix_audit_events_lab_run_id", "audit_events", ["lab_run_id"])
    op.create_index("ix_audit_events_correlation_id", "audit_events", ["correlation_id"])
    op.create_index(
        "ix_audit_events_lab_run_sub_ts",
        "audit_events",
        ["lab_run_id", "human_sub", "timestamp_utc"],
    )


def downgrade() -> None:
    op.drop_index("ix_audit_events_lab_run_sub_ts", table_name="audit_events")
    op.drop_index("ix_audit_events_correlation_id", table_name="audit_events")
    op.drop_index("ix_audit_events_lab_run_id", table_name="audit_events")
    op.drop_table("audit_events")
    op.drop_table("lab_epochs")
