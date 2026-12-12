"""Initial gateway database schema (mcp_servers, tool_pins, hitl_approvals, rate_limit_counters).

Revision ID: 0001_initial_gateway
Revises:
Create Date: 2026-12-12
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001_initial_gateway"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "mcp_servers",
        sa.Column("server_id", sa.Text(), nullable=False),
        sa.Column("base_url", sa.Text(), nullable=False),
        sa.Column(
            "allowlisted",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("FALSE"),
        ),
        sa.Column(
            "lab_only",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("FALSE"),
        ),
        sa.PrimaryKeyConstraint("server_id", name="pk_mcp_servers"),
    )

    op.create_table(
        "tool_pins",
        sa.Column("server_id", sa.Text(), nullable=False),
        sa.Column("tool_name", sa.Text(), nullable=False),
        sa.Column("sha256_digest", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.PrimaryKeyConstraint("server_id", "tool_name", name="pk_tool_pins"),
        sa.CheckConstraint(
            "status IN ('PINNED', 'QUARANTINED')",
            name="ck_tool_pins_status",
        ),
    )

    op.create_table(
        "hitl_approvals",
        sa.Column("approval_id", sa.Text(), nullable=False),
        sa.Column("human_sub", sa.Text(), nullable=False),
        sa.Column("sid", sa.Text(), nullable=False),
        sa.Column("agent_client_id", sa.Text(), nullable=False),
        sa.Column("ticket_id", sa.Text(), nullable=False),
        sa.Column("amount_cents", sa.Integer(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("params_hash", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("approver_sub", sa.Text(), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("approval_id", name="pk_hitl_approvals"),
        sa.CheckConstraint("amount_cents >= 1", name="ck_hitl_approvals_amount_cents"),
        sa.CheckConstraint(
            "status IN ('PENDING', 'APPROVED', 'EXECUTING', 'EXECUTED', 'FAILED', 'REJECTED', 'EXPIRED')",
            name="ck_hitl_approvals_status",
        ),
    )
    op.create_index(
        "ix_hitl_approvals_status_expires_at",
        "hitl_approvals",
        ["status", "expires_at"],
    )
    op.create_index(
        "uq_hitl_approvals_pending_dedup",
        "hitl_approvals",
        ["human_sub", "sid", "agent_client_id", "params_hash"],
        unique=True,
        postgresql_where=sa.text("status = 'PENDING'"),
    )

    op.create_table(
        "rate_limit_counters",
        sa.Column("human_sub", sa.Text(), nullable=False),
        sa.Column("agent_client_id", sa.Text(), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "request_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.PrimaryKeyConstraint(
            "human_sub", "agent_client_id", "window_start", name="pk_rate_limit_counters"
        ),
        sa.CheckConstraint("request_count >= 0", name="ck_rate_limit_counters_count"),
    )


def downgrade() -> None:
    op.drop_table("rate_limit_counters")
    op.drop_index("uq_hitl_approvals_pending_dedup", table_name="hitl_approvals")
    op.drop_index("ix_hitl_approvals_status_expires_at", table_name="hitl_approvals")
    op.drop_table("hitl_approvals")
    op.drop_table("tool_pins")
    op.drop_table("mcp_servers")
