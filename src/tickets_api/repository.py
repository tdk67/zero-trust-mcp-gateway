"""PostgreSQL repository adapter for the tickets domain (TicketRepositoryPort)."""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from datetime import datetime
from typing import Any

import asyncpg

from src.shared.config import AppConfig
from src.shared.db_pool import HotSwappableAsyncpgPool
from src.shared.errors import ConflictError, ForbiddenError, NotFoundError
from src.shared.ports import ClockPort
from src.shared.schemas import TicketCategory, TicketRecord, TicketStatus
from src.tickets_api.seed import build_seed_tickets

_SELECT_COLUMNS = (
    "ticket_id, owner_sub, owner_email, subject, body, status, category, "
    "internal_note, draft_reply, refund_amount_cents, refunded_by_sub, "
    "refunded_at, created_at"
)


def _row_to_ticket(row: Mapping[str, Any]) -> TicketRecord:
    return TicketRecord(
        ticket_id=str(row["ticket_id"]),
        owner_sub=str(row["owner_sub"]),
        owner_email=str(row["owner_email"]),
        subject=str(row["subject"]),
        body=str(row["body"]),
        status=TicketStatus(str(row["status"])),
        category=TicketCategory(str(row["category"])) if row["category"] is not None else None,
        internal_note=str(row["internal_note"]) if row["internal_note"] is not None else None,
        draft_reply=str(row["draft_reply"]) if row["draft_reply"] is not None else None,
        refund_amount_cents=(
            int(row["refund_amount_cents"]) if row["refund_amount_cents"] is not None else None
        ),
        refunded_by_sub=(
            str(row["refunded_by_sub"]) if row["refunded_by_sub"] is not None else None
        ),
        refunded_at=row["refunded_at"],
        created_at=row["created_at"],
    )


class PostgresTicketRepository:
    """Async PostgreSQL repository implementing TicketRepositoryPort."""

    def __init__(
        self,
        *,
        pool: HotSwappableAsyncpgPool,
        cfg: AppConfig,
        clock: ClockPort,
    ) -> None:
        self._pool = pool
        self._cfg = cfg
        self._clock = clock

    def _resolve_pagination(self, limit: int | None, offset: int) -> tuple[int, int]:
        max_page = self._cfg.tickets.max_page_size
        resolved_limit = max_page if limit is None else max(1, min(limit, max_page))
        resolved_offset = max(0, offset)
        return resolved_limit, resolved_offset

    async def list_by_owner(
        self, owner_sub: str, *, limit: int | None = None, offset: int = 0
    ) -> list[TicketRecord]:
        resolved_limit, resolved_offset = self._resolve_pagination(limit, offset)
        rows = await self._pool.fetch(
            f"SELECT {_SELECT_COLUMNS} FROM tickets "
            "WHERE owner_sub = $1 ORDER BY created_at DESC, ticket_id ASC LIMIT $2 OFFSET $3",
            owner_sub,
            resolved_limit,
            resolved_offset,
            idempotent=True,
        )
        return [_row_to_ticket(r) for r in rows]

    async def list_all(
        self, status: str | None = None, *, limit: int | None = None, offset: int = 0
    ) -> list[TicketRecord]:
        resolved_limit, resolved_offset = self._resolve_pagination(limit, offset)
        if status is not None:
            rows = await self._pool.fetch(
                f"SELECT {_SELECT_COLUMNS} FROM tickets "
                "WHERE status = $1 ORDER BY created_at DESC, ticket_id ASC LIMIT $2 OFFSET $3",
                status,
                resolved_limit,
                resolved_offset,
                idempotent=True,
            )
        else:
            rows = await self._pool.fetch(
                f"SELECT {_SELECT_COLUMNS} FROM tickets "
                "ORDER BY created_at DESC, ticket_id ASC LIMIT $1 OFFSET $2",
                resolved_limit,
                resolved_offset,
                idempotent=True,
            )
        return [_row_to_ticket(r) for r in rows]

    async def get_by_id(self, ticket_id: str) -> TicketRecord | None:
        row = await self._pool.fetchrow(
            f"SELECT {_SELECT_COLUMNS} FROM tickets WHERE ticket_id = $1",
            ticket_id,
            idempotent=True,
        )
        return _row_to_ticket(row) if row is not None else None

    async def create_ticket(
        self, owner_sub: str, owner_email: str, subject: str, body: str
    ) -> TicketRecord:
        ticket_id = f"T-{uuid.uuid4().hex[:8].upper()}"
        created_at = self._clock.now()
        row = await self._pool.fetchrow(
            "INSERT INTO tickets ("
            "ticket_id, owner_sub, owner_email, subject, body, status, created_at"
            f") VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING {_SELECT_COLUMNS}",
            ticket_id,
            owner_sub,
            owner_email,
            subject,
            body,
            TicketStatus.OPEN.value,
            created_at,
        )
        if row is None:
            raise RuntimeError("INSERT INTO tickets returned no row")
        return _row_to_ticket(row)

    async def triage_ticket(
        self,
        ticket_id: str,
        category: TicketCategory,
        internal_note: str,
        draft_reply: str,
    ) -> TicketRecord | None:
        row = await self._pool.fetchrow(
            "UPDATE tickets "
            "SET status = $2, category = $3, internal_note = $4, draft_reply = $5 "
            f"WHERE ticket_id = $1 RETURNING {_SELECT_COLUMNS}",
            ticket_id,
            TicketStatus.TRIAGED.value,
            category.value,
            internal_note,
            draft_reply,
        )
        return _row_to_ticket(row) if row is not None else None

    async def _refund_tx(
        self,
        conn: asyncpg.Connection,
        *,
        ticket_id: str,
        amount_cents: int,
        refunded_by_sub: str,
        now: datetime,
        consumed_jti: str | None,
    ) -> TicketRecord:
        locked = await conn.fetchrow(
            f"SELECT {_SELECT_COLUMNS} FROM tickets WHERE ticket_id = $1 FOR UPDATE",
            ticket_id,
        )
        if locked is None:
            raise NotFoundError(
                f"Ticket {ticket_id!r} not found",
                code="TICKET_NOT_FOUND",
                public_message=f"Ticket {ticket_id} was not found.",
            )

        if consumed_jti is not None:
            try:
                await conn.execute(
                    "INSERT INTO consumed_hitl_jtis (jti, human_sub, consumed_at) "
                    "VALUES ($1, $2, $3)",
                    consumed_jti,
                    refunded_by_sub,
                    now,
                )
            except asyncpg.UniqueViolationError as exc:
                raise ForbiddenError(
                    "HITL assertion JTI already consumed",
                    code="HITL_ASSERTION_REPLAYED",
                    public_message="Approval assertion has already been consumed.",
                ) from exc

        if locked["status"] == TicketStatus.REFUNDED.value or locked["refunded_at"] is not None:
            raise ConflictError(
                f"Ticket {ticket_id!r} is already refunded",
                code="ALREADY_REFUNDED",
                public_message=f"Ticket {ticket_id} has already been refunded.",
            )

        updated = await conn.fetchrow(
            "UPDATE tickets "
            "SET status = $2, refund_amount_cents = $3, refunded_by_sub = $4, refunded_at = $5 "
            f"WHERE ticket_id = $1 RETURNING {_SELECT_COLUMNS}",
            ticket_id,
            TicketStatus.REFUNDED.value,
            amount_cents,
            refunded_by_sub,
            now,
        )
        if updated is None:
            raise RuntimeError(f"UPDATE tickets for {ticket_id!r} returned no row")
        return _row_to_ticket(updated)

    async def refund_manual(
        self,
        ticket_id: str,
        amount_cents: int,
        refunded_by_sub: str,
        now: datetime,
    ) -> TicketRecord:
        return await self._pool.run_in_transaction(
            lambda conn: self._refund_tx(
                conn,
                ticket_id=ticket_id,
                amount_cents=amount_cents,
                refunded_by_sub=refunded_by_sub,
                now=now,
                consumed_jti=None,
            )
        )

    async def refund_with_assertion(
        self,
        ticket_id: str,
        amount_cents: int,
        refunded_by_sub: str,
        now: datetime,
        consumed_jti: str,
    ) -> TicketRecord:
        return await self._pool.run_in_transaction(
            lambda conn: self._refund_tx(
                conn,
                ticket_id=ticket_id,
                amount_cents=amount_cents,
                refunded_by_sub=refunded_by_sub,
                now=now,
                consumed_jti=consumed_jti,
            )
        )

    async def delete_ticket(self, ticket_id: str) -> bool:
        result = await self._pool.execute(
            "DELETE FROM tickets WHERE ticket_id = $1",
            ticket_id,
        )
        return result == "DELETE 1"

    async def reset_fixtures(self) -> None:
        fixtures = build_seed_tickets(self._cfg)

        async def _reset(conn: asyncpg.Connection) -> None:
            await conn.execute("DELETE FROM consumed_hitl_jtis")
            await conn.execute("DELETE FROM tickets")
            for t in fixtures:
                await conn.execute(
                    "INSERT INTO tickets ("
                    "ticket_id, owner_sub, owner_email, subject, body, status, created_at"
                    ") VALUES ($1, $2, $3, $4, $5, $6, $7)",
                    t.ticket_id,
                    t.owner_sub,
                    t.owner_email,
                    t.subject,
                    t.body,
                    t.status.value,
                    t.created_at,
                )

        await self._pool.run_in_transaction(_reset, idempotent=True)

    async def seed_if_empty(self) -> None:
        fixtures = build_seed_tickets(self._cfg)

        async def _seed(conn: asyncpg.Connection) -> None:
            count = await conn.fetchval("SELECT COUNT(*) FROM tickets")
            if int(count) > 0:
                return
            for t in fixtures:
                await conn.execute(
                    "INSERT INTO tickets ("
                    "ticket_id, owner_sub, owner_email, subject, body, status, created_at"
                    ") VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (ticket_id) DO NOTHING",
                    t.ticket_id,
                    t.owner_sub,
                    t.owner_email,
                    t.subject,
                    t.body,
                    t.status.value,
                    t.created_at,
                )

        await self._pool.run_in_transaction(_seed, idempotent=True)
