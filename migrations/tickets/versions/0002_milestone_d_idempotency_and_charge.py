"""Milestone D: charge_amount_cents column and idempotency_keys table.

Revision ID: 0002_milestone_d_idempotency_and_charge
Revises: 0001_initial_tickets
Create Date: 2026-12-18
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002_milestone_d_idempotency_and_charge"
down_revision: str | Sequence[str] | None = "0001_initial_tickets"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_SEED_CHARGES: tuple[tuple[str, int], ...] = (
    ("T-001", 2500),
    ("T-002", 4000),
    ("T-004", 2500),
)


def upgrade() -> None:
    op.add_column(
        "tickets",
        sa.Column(
            "charge_amount_cents",
            sa.Integer(),
            nullable=False,
            server_default="0",
        ),
    )
    op.create_check_constraint(
        "ck_tickets_charge_amount_cents",
        "tickets",
        "charge_amount_cents >= 0",
    )

    tickets_table = sa.table(
        "tickets",
        sa.column("ticket_id", sa.Text()),
        sa.column("charge_amount_cents", sa.Integer()),
    )
    for ticket_id, charge_cents in _SEED_CHARGES:
        op.execute(
            tickets_table.update()
            .where(tickets_table.c.ticket_id == ticket_id)
            .values(charge_amount_cents=charge_cents)
        )

    op.create_table(
        "idempotency_keys",
        sa.Column("key", sa.Text(), nullable=False),
        sa.Column("principal_sub", sa.Text(), nullable=False),
        sa.Column("azp", sa.Text(), nullable=False),
        sa.Column("request_sha256", sa.Text(), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=False),
        sa.Column("response_body", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.PrimaryKeyConstraint("key", "principal_sub", "azp", name="pk_idempotency_keys"),
    )
    op.create_index("ix_idempotency_keys_created_at", "idempotency_keys", ["created_at"])


def downgrade() -> None:
    op.drop_index("ix_idempotency_keys_created_at", table_name="idempotency_keys")
    op.drop_table("idempotency_keys")
    op.drop_constraint("ck_tickets_charge_amount_cents", "tickets", type_="check")
    op.drop_column("tickets", "charge_amount_cents")
