"""Milestone D remediation: atomic IN_PROGRESS/COMPLETED idempotency reservation.

Revision ID: 0003_idempotency_atomic_status
Revises: 0002_idempotency_and_charge
Create Date: 2026-12-19
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_idempotency_atomic_status"
down_revision: str | Sequence[str] | None = "0002_idempotency_and_charge"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "idempotency_keys",
        sa.Column(
            "status",
            sa.Text(),
            nullable=False,
            server_default="COMPLETED",
        ),
    )
    op.create_check_constraint(
        "ck_idempotency_keys_status",
        "idempotency_keys",
        "status IN ('IN_PROGRESS', 'COMPLETED')",
    )
    op.alter_column(
        "idempotency_keys",
        "status_code",
        existing_type=sa.Integer(),
        nullable=True,
    )


def downgrade() -> None:
    op.execute("DELETE FROM idempotency_keys WHERE status_code IS NULL")
    op.alter_column(
        "idempotency_keys",
        "status_code",
        existing_type=sa.Integer(),
        nullable=False,
    )
    op.drop_constraint("ck_idempotency_keys_status", "idempotency_keys", type_="check")
    op.drop_column("idempotency_keys", "status")
