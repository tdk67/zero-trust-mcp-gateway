"""PostgreSQL repository adapter for the tickets domain (TicketRepositoryPort)."""

from __future__ import annotations

import json
import uuid
from collections.abc import Awaitable, Callable, Mapping
from contextvars import ContextVar
from datetime import datetime, timedelta
from typing import Any

import asyncpg

from src.shared.config import AppConfig
from src.shared.db_pool import HotSwappableAsyncpgPool
from src.shared.errors import (
    ConflictError,
    ForbiddenError,
    NotFoundError,
    UnprocessableEntityError,
)
from src.shared.ports import ClockPort
from src.shared.schemas import (
    IdempotencyRecord,
    IdempotencyStatus,
    TicketCategory,
    TicketRecord,
    TicketStatus,
)
from src.tickets_api.seed import build_seed_tickets

_SELECT_COLUMNS = (
    "ticket_id, owner_sub, owner_email, subject, body, status, category, "
    "charge_amount_cents, internal_note, draft_reply, refund_amount_cents, "
    "refunded_by_sub, refunded_at, created_at"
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
        charge_amount_cents=int(row["charge_amount_cents"]),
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
        self._tx_conn: ContextVar[asyncpg.Connection | None] = ContextVar(
            "tickets_repo_tx_conn", default=None
        )

    async def _fetch(self, query: str, *args: Any, idempotent: bool = False) -> list[Any]:
        conn = self._tx_conn.get()
        if conn is not None:
            return list(await conn.fetch(query, *args))
        return list(await self._pool.fetch(query, *args, idempotent=idempotent))

    async def _fetchrow(self, query: str, *args: Any, idempotent: bool = False) -> Any:
        conn = self._tx_conn.get()
        if conn is not None:
            return await conn.fetchrow(query, *args)
        return await self._pool.fetchrow(query, *args, idempotent=idempotent)

    async def _execute(self, query: str, *args: Any, idempotent: bool = False) -> str:
        conn = self._tx_conn.get()
        if conn is not None:
            return str(await conn.execute(query, *args))
        return str(await self._pool.execute(query, *args, idempotent=idempotent))

    def _resolve_pagination(self, limit: int | None, offset: int) -> tuple[int, int]:
        """Apply the configured default page size; bounds are validated by the service."""
        resolved_limit = self._cfg.tickets.default_page_size if limit is None else limit
        return resolved_limit, offset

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
        row = await self._fetchrow(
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
        row = await self._fetchrow(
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

        charge_amount_cents = int(locked["charge_amount_cents"])
        if amount_cents > charge_amount_cents:
            raise UnprocessableEntityError(
                f"Refund amount {amount_cents} exceeds charge {charge_amount_cents}",
                code="REFUND_EXCEEDS_CHARGE",
                public_message="Refund amount exceeds the ticket charge amount.",
                details={
                    "amount_cents": amount_cents,
                    "charge_amount_cents": charge_amount_cents,
                },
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
        active_conn = self._tx_conn.get()
        if active_conn is not None:
            return await self._refund_tx(
                active_conn,
                ticket_id=ticket_id,
                amount_cents=amount_cents,
                refunded_by_sub=refunded_by_sub,
                now=now,
                consumed_jti=None,
            )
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
        active_conn = self._tx_conn.get()
        if active_conn is not None:
            return await self._refund_tx(
                active_conn,
                ticket_id=ticket_id,
                amount_cents=amount_cents,
                refunded_by_sub=refunded_by_sub,
                now=now,
                consumed_jti=consumed_jti,
            )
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
        result = await self._execute(
            "DELETE FROM tickets WHERE ticket_id = $1",
            ticket_id,
        )
        return result == "DELETE 1"

    @staticmethod
    def _row_to_idempotency(row: Mapping[str, Any]) -> IdempotencyRecord:
        raw_body = row["response_body"]
        parsed_body: dict[str, Any] | None
        if raw_body is None:
            parsed_body = None
        elif isinstance(raw_body, str):
            parsed_body = json.loads(raw_body)
        else:
            parsed_body = dict(raw_body)
        return IdempotencyRecord(
            key=str(row["key"]),
            principal_sub=str(row["principal_sub"]),
            azp=str(row["azp"]),
            request_sha256=str(row["request_sha256"]),
            status=IdempotencyStatus(str(row["status"])),
            status_code=(
                int(row["status_code"]) if row["status_code"] is not None else None
            ),
            response_body=parsed_body,
            reservation_id=(
                str(row["reservation_id"])
                if row.get("reservation_id") is not None
                else None
            ),
            created_at=row["created_at"],
        )

    async def reserve_idempotency_key(
        self,
        *,
        key: str,
        principal_sub: str,
        azp: str,
        request_sha256: str,
        reservation_id: str,
        now: datetime,
        retention_seconds: int,
        in_progress_timeout_seconds: int,
    ) -> tuple[bool, IdempotencyRecord | None]:
        cutoff = now - timedelta(seconds=retention_seconds)
        in_progress_cutoff = now - timedelta(seconds=in_progress_timeout_seconds)

        async def _reserve(
            conn: asyncpg.Connection,
        ) -> tuple[bool, IdempotencyRecord | None]:
            await conn.execute(
                "DELETE FROM idempotency_keys "
                "WHERE key = $1 AND principal_sub = $2 AND azp = $3 "
                "AND (created_at < $4 OR (status = $5 AND created_at < $6))",
                key,
                principal_sub,
                azp,
                cutoff,
                IdempotencyStatus.IN_PROGRESS.value,
                in_progress_cutoff,
            )
            inserted = await conn.fetchrow(
                "INSERT INTO idempotency_keys ("
                "key, principal_sub, azp, request_sha256, status, status_code, response_body, reservation_id, created_at"
                ") VALUES ($1, $2, $3, $4, $5, NULL, NULL, $6, $7) "
                "ON CONFLICT (key, principal_sub, azp) DO NOTHING "
                "RETURNING key",
                key,
                principal_sub,
                azp,
                request_sha256,
                IdempotencyStatus.IN_PROGRESS.value,
                reservation_id,
                now,
            )
            if inserted is not None:
                return True, None
            row = await conn.fetchrow(
                "SELECT key, principal_sub, azp, request_sha256, status, status_code, response_body, reservation_id, created_at "
                "FROM idempotency_keys "
                "WHERE key = $1 AND principal_sub = $2 AND azp = $3",
                key,
                principal_sub,
                azp,
            )
            if row is None:
                return False, None
            return False, self._row_to_idempotency(row)

        return await self._pool.run_in_transaction(_reserve)

    async def _finalize_on_conn(
        self,
        conn: asyncpg.Connection,
        *,
        key: str,
        principal_sub: str,
        azp: str,
        request_sha256: str,
        reservation_id: str,
        status_code: int,
        response_body: dict[str, Any] | None,
        now: datetime,
        allow_missing_reservation: bool,
    ) -> None:
        encoded_body = json.dumps(response_body) if response_body is not None else None
        status = await conn.execute(
            "UPDATE idempotency_keys "
            "SET status = $4, status_code = $5, response_body = $6::jsonb "
            "WHERE key = $1 AND principal_sub = $2 AND azp = $3 "
            "AND status = $7 AND reservation_id = $8",
            key,
            principal_sub,
            azp,
            IdempotencyStatus.COMPLETED.value,
            status_code,
            encoded_body,
            IdempotencyStatus.IN_PROGRESS.value,
            reservation_id,
        )
        if status == "UPDATE 0":
            if allow_missing_reservation:
                # Only admin_reset clears idempotency_keys inside the same transaction.
                await conn.execute(
                    "INSERT INTO idempotency_keys ("
                    "key, principal_sub, azp, request_sha256, status, status_code, response_body, reservation_id, created_at"
                    ") VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9) "
                    "ON CONFLICT (key, principal_sub, azp) DO NOTHING",
                    key,
                    principal_sub,
                    azp,
                    request_sha256,
                    IdempotencyStatus.COMPLETED.value,
                    status_code,
                    encoded_body,
                    reservation_id,
                    now,
                )
                return
            raise ConflictError(
                "Idempotency reservation was lost or reclaimed; rolling back mutation",
                code="IDEMPOTENCY_RESERVATION_LOST",
                public_message="Request reservation expired before completion; please retry.",
            )

    async def release_idempotency_key(
        self,
        *,
        key: str,
        principal_sub: str,
        azp: str,
        reservation_id: str,
    ) -> None:
        await self._execute(
            "DELETE FROM idempotency_keys "
            "WHERE key = $1 AND principal_sub = $2 AND azp = $3 "
            "AND status = $4 AND reservation_id = $5",
            key,
            principal_sub,
            azp,
            IdempotencyStatus.IN_PROGRESS.value,
            reservation_id,
        )

    async def run_in_idempotent_transaction(
        self,
        *,
        key: str,
        principal_sub: str,
        azp: str,
        request_sha256: str,
        reservation_id: str,
        now: datetime,
        statement_timeout_seconds: int,
        allow_missing_reservation: bool = False,
        action: Callable[[], Awaitable[tuple[int, dict[str, Any] | None]]],
    ) -> tuple[int, dict[str, Any] | None]:
        if statement_timeout_seconds < 1:
            raise ValueError("statement_timeout_seconds must be >= 1")
        timeout_ms = int(statement_timeout_seconds) * 1000

        async def _tx(conn: asyncpg.Connection) -> tuple[int, dict[str, Any] | None]:
            token = self._tx_conn.set(conn)
            try:
                await conn.execute(f"SET LOCAL statement_timeout = {timeout_ms}")
                status_code, response_body = await action()
                await self._finalize_on_conn(
                    conn,
                    key=key,
                    principal_sub=principal_sub,
                    azp=azp,
                    request_sha256=request_sha256,
                    reservation_id=reservation_id,
                    status_code=status_code,
                    response_body=response_body,
                    now=now,
                    allow_missing_reservation=allow_missing_reservation,
                )
                return status_code, response_body
            finally:
                self._tx_conn.reset(token)

        return await self._pool.run_in_transaction(_tx)

    async def prune_expired_idempotency_keys(
        self,
        *,
        now: datetime,
        retention_seconds: int,
        in_progress_timeout_seconds: int | None = None,
    ) -> int:
        cutoff = now - timedelta(seconds=retention_seconds)
        if in_progress_timeout_seconds is not None:
            in_progress_cutoff = now - timedelta(seconds=in_progress_timeout_seconds)
            result = await self._pool.execute(
                "DELETE FROM idempotency_keys "
                "WHERE created_at < $1 OR (status = $2 AND created_at < $3)",
                cutoff,
                IdempotencyStatus.IN_PROGRESS.value,
                in_progress_cutoff,
                idempotent=True,
            )
        else:
            result = await self._pool.execute(
                "DELETE FROM idempotency_keys WHERE created_at < $1",
                cutoff,
                idempotent=True,
            )
        parts = str(result).split()
        if len(parts) == 2 and parts[0] == "DELETE" and parts[1].isdigit():
            return int(parts[1])
        return 0

    async def reset_fixtures(self) -> None:
        fixtures = build_seed_tickets(self._cfg)

        async def _reset(conn: asyncpg.Connection) -> None:
            await conn.execute("DELETE FROM idempotency_keys")
            await conn.execute("DELETE FROM consumed_hitl_jtis")
            await conn.execute("DELETE FROM tickets")
            for t in fixtures:
                await conn.execute(
                    "INSERT INTO tickets ("
                    "ticket_id, owner_sub, owner_email, subject, body, status, charge_amount_cents, created_at"
                    ") VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                    t.ticket_id,
                    t.owner_sub,
                    t.owner_email,
                    t.subject,
                    t.body,
                    t.status.value,
                    t.charge_amount_cents,
                    t.created_at,
                )

        active_conn = self._tx_conn.get()
        if active_conn is not None:
            await _reset(active_conn)
        else:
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
                    "ticket_id, owner_sub, owner_email, subject, body, status, charge_amount_cents, created_at"
                    ") VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (ticket_id) DO NOTHING",
                    t.ticket_id,
                    t.owner_sub,
                    t.owner_email,
                    t.subject,
                    t.body,
                    t.status.value,
                    t.charge_amount_cents,
                    t.created_at,
                )

        await self._pool.run_in_transaction(_seed, idempotent=True)
