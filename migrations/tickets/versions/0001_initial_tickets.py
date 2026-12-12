"""Initial tickets database schema (tickets + consumed_hitl_jtis).

Revision ID: 0001_initial_tickets
Revises:
Create Date: 2026-12-12
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001_initial_tickets"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "tickets",
        sa.Column("ticket_id", sa.Text(), nullable=False),
        sa.Column("owner_sub", sa.Text(), nullable=False),
        sa.Column("owner_email", sa.Text(), nullable=False),
        sa.Column("subject", sa.Text(), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("category", sa.Text(), nullable=True),
        sa.Column("internal_note", sa.Text(), nullable=True),
        sa.Column("draft_reply", sa.Text(), nullable=True),
        sa.Column("refund_amount_cents", sa.Integer(), nullable=True),
        sa.Column("refunded_by_sub", sa.Text(), nullable=True),
        sa.Column("refunded_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.PrimaryKeyConstraint("ticket_id", name="pk_tickets"),
        sa.CheckConstraint(
            "status IN ('OPEN', 'TRIAGED', 'REFUNDED')",
            name="ck_tickets_status",
        ),
        sa.CheckConstraint(
            "category IS NULL OR category IN ('BUG', 'BILLING', 'FEATURE', 'GENERAL')",
            name="ck_tickets_category",
        ),
        sa.CheckConstraint(
            "refund_amount_cents IS NULL OR refund_amount_cents >= 1",
            name="ck_tickets_refund_amount_cents",
        ),
    )
    op.create_index("ix_tickets_owner_sub", "tickets", ["owner_sub"])
    op.create_index("ix_tickets_created_at_desc", "tickets", [sa.text("created_at DESC")])
    op.create_index("ix_tickets_status", "tickets", ["status"])

    op.create_table(
        "consumed_hitl_jtis",
        sa.Column("jti", sa.Text(), nullable=False),
        sa.Column("human_sub", sa.Text(), nullable=False),
        sa.Column(
            "consumed_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.PrimaryKeyConstraint("jti", name="pk_consumed_hitl_jtis"),
    )


def downgrade() -> None:
    op.drop_table("consumed_hitl_jtis")
    op.drop_index("ix_tickets_status", table_name="tickets")
    op.drop_index("ix_tickets_created_at_desc", table_name="tickets")
    op.drop_index("ix_tickets_owner_sub", table_name="tickets")
    op.drop_table("tickets")
