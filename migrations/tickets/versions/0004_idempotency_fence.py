"""Add reservation_id fence column to idempotency_keys for safe IN_PROGRESS reclaim.

Revision ID: 0004_idempotency_fence
Revises: 0003_idempotency_atomic_status
Create Date: 2026-12-19
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004_idempotency_fence"
down_revision: str | Sequence[str] | None = "0003_idempotency_atomic_status"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "idempotency_keys",
        sa.Column("reservation_id", sa.Text(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("idempotency_keys", "reservation_id")
