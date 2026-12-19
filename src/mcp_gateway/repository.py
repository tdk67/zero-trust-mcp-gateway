"""Gateway persistence repositories for HITL approvals (Postgres + In-Memory)."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Mapping
from datetime import datetime, timedelta
from typing import Any

import asyncpg

from src.shared.db_pool import HotSwappableAsyncpgPool
from src.shared.errors import ConflictError, ForbiddenError, NotFoundError, ServiceError
from src.shared.ports import ClockPort
from src.shared.schemas import HitlApprovalRecord, HitlStatus

__all__ = [
    "InMemoryHitlRepository",
    "PostgresHitlRepository",
]

_HITL_COLUMNS = (
    "approval_id, human_sub, sid, agent_client_id, ticket_id, amount_cents, "
    "reason, params_hash, status, approver_sub, decided_at, created_at, expires_at, executed_at"
)


def _row_to_hitl(row: Mapping[str, Any]) -> HitlApprovalRecord:
    return HitlApprovalRecord(
        approval_id=str(row["approval_id"]),
        human_sub=str(row["human_sub"]),
        sid=str(row["sid"]),
        agent_client_id=str(row["agent_client_id"]),
        ticket_id=str(row["ticket_id"]),
        amount_cents=int(row["amount_cents"]),
        reason=str(row["reason"]),
        params_hash=str(row["params_hash"]),
        status=HitlStatus(str(row["status"])),
        approver_sub=str(row["approver_sub"]) if row["approver_sub"] is not None else None,
        decided_at=row["decided_at"],
        created_at=row["created_at"],
        expires_at=row["expires_at"],
        executed_at=row["executed_at"],
    )


def _check_approver_policy(
    *,
    requester_sub: str,
    approver_sub: str,
    require_distinct: bool,
) -> ServiceError | None:
    if require_distinct and approver_sub == requester_sub:
        return ForbiddenError(
            "Requester cannot approve or reject their own HITL request",
            code="HITL_DISTINCT_APPROVER_REQUIRED",
            public_message="A distinct support manager must decide this approval request.",
        )
    if not require_distinct and approver_sub != requester_sub:
        return ForbiddenError(
            "HITL approval belongs to another manager",
            code="HITL_OWNER_MISMATCH",
            public_message="You may only decide your own approval requests.",
        )
    return None


class PostgresHitlRepository:
    """Async PostgreSQL implementation of HitlRepositoryPort using SELECT ... FOR UPDATE."""

    def __init__(
        self,
        *,
        pool: HotSwappableAsyncpgPool,
        clock: ClockPort,
        executing_timeout_seconds: int = 30,
    ) -> None:
        self._pool = pool
        self._clock = clock
        self._executing_timeout = timedelta(seconds=executing_timeout_seconds)

    async def create_or_get_pending(
        self,
        human_sub: str,
        sid: str,
        agent_client_id: str,
        ticket_id: str,
        amount_cents: int,
        reason: str,
        params_hash: str,
        expires_at: datetime,
    ) -> HitlApprovalRecord:
        new_id = f"hitl-{uuid.uuid4().hex}"

        async def _tx(conn: asyncpg.Connection) -> HitlApprovalRecord:
            for _ in range(3):
                now = self._clock.now()
                existing = await conn.fetchrow(
                    f"SELECT {_HITL_COLUMNS} FROM hitl_approvals "
                    "WHERE human_sub = $1 AND sid = $2 AND agent_client_id = $3 "
                    "AND params_hash = $4 AND status = 'PENDING' FOR UPDATE",
                    human_sub,
                    sid,
                    agent_client_id,
                    params_hash,
                )
                if existing is not None:
                    if now <= existing["expires_at"]:
                        return _row_to_hitl(existing)
                    await conn.execute(
                        "UPDATE hitl_approvals SET status = 'EXPIRED' WHERE approval_id = $1",
                        existing["approval_id"],
                    )

                try:
                    async with conn.transaction():
                        inserted = await conn.fetchrow(
                            "INSERT INTO hitl_approvals ("
                            "approval_id, human_sub, sid, agent_client_id, ticket_id, "
                            "amount_cents, reason, params_hash, status, created_at, expires_at"
                            f") VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'PENDING', $9, $10) "
                            f"RETURNING {_HITL_COLUMNS}",
                            new_id,
                            human_sub,
                            sid,
                            agent_client_id,
                            ticket_id,
                            amount_cents,
                            reason,
                            params_hash,
                            now,
                            expires_at,
                        )
                        if inserted is None:
                            raise RuntimeError(
                                "PostgreSQL INSERT RETURNING returned no row for hitl_approvals"
                            )
                        return _row_to_hitl(inserted)
                except asyncpg.UniqueViolationError:
                    winner = await conn.fetchrow(
                        f"SELECT {_HITL_COLUMNS} FROM hitl_approvals "
                        "WHERE human_sub = $1 AND sid = $2 AND agent_client_id = $3 "
                        "AND params_hash = $4 AND status = 'PENDING' FOR UPDATE",
                        human_sub,
                        sid,
                        agent_client_id,
                        params_hash,
                    )
                    if winner is not None and now <= winner["expires_at"]:
                        return _row_to_hitl(winner)
                    if winner is not None:
                        await conn.execute(
                            "UPDATE hitl_approvals SET status = 'EXPIRED' WHERE approval_id = $1",
                            winner["approval_id"],
                        )
            raise ConflictError(
                "Concurrent HITL approval creation conflict",
                code="HITL_INVALID_STATE",
                public_message="Approval creation conflicted with a concurrent state change; retry.",
            )

        return await self._pool.run_in_transaction(_tx)

    async def list_pending(
        self,
        approver_sub: str,
        now: datetime,
        exclude_requester_sub: str | None = None,
    ) -> list[HitlApprovalRecord]:
        if exclude_requester_sub is not None:
            rows = await self._pool.fetch(
                f"SELECT {_HITL_COLUMNS} FROM hitl_approvals "
                "WHERE status = 'PENDING' AND expires_at >= $1 AND human_sub != $2 "
                "ORDER BY created_at DESC, approval_id ASC",
                now,
                exclude_requester_sub,
                idempotent=True,
            )
        else:
            rows = await self._pool.fetch(
                f"SELECT {_HITL_COLUMNS} FROM hitl_approvals "
                "WHERE status = 'PENDING' AND expires_at >= $1 AND human_sub = $2 "
                "ORDER BY created_at DESC, approval_id ASC",
                now,
                approver_sub,
                idempotent=True,
            )
        return [_row_to_hitl(r) for r in rows]

    async def get_by_id(self, approval_id: str) -> HitlApprovalRecord | None:
        row = await self._pool.fetchrow(
            f"SELECT {_HITL_COLUMNS} FROM hitl_approvals WHERE approval_id = $1",
            approval_id,
            idempotent=True,
        )
        return _row_to_hitl(row) if row is not None else None

    async def _decide(
        self,
        *,
        approval_id: str,
        approver_sub: str,
        now: datetime,
        require_distinct: bool,
        target_status: HitlStatus,
    ) -> HitlApprovalRecord:
        async def _tx(
            conn: asyncpg.Connection,
        ) -> tuple[HitlApprovalRecord | None, ServiceError | None]:
            row = await conn.fetchrow(
                f"SELECT {_HITL_COLUMNS} FROM hitl_approvals WHERE approval_id = $1 FOR UPDATE",
                approval_id,
            )
            if row is None:
                return None, NotFoundError(
                    f"HITL approval {approval_id!r} not found",
                    code="HITL_NOT_FOUND",
                    public_message="Approval request was not found.",
                )

            policy_err = _check_approver_policy(
                requester_sub=str(row["human_sub"]),
                approver_sub=approver_sub,
                require_distinct=require_distinct,
            )
            if policy_err is not None:
                return None, policy_err

            status = HitlStatus(str(row["status"]))
            if status == HitlStatus.EXPIRED:
                return None, ForbiddenError(
                    f"HITL approval {approval_id!r} has expired",
                    code="HITL_EXPIRED",
                    public_message="Approval request has expired.",
                )

            if status == HitlStatus.PENDING and now > row["expires_at"]:
                # Commit EXPIRED status cleanly by returning error outside transaction.
                await conn.execute(
                    "UPDATE hitl_approvals SET status = 'EXPIRED' WHERE approval_id = $1",
                    approval_id,
                )
                return None, ForbiddenError(
                    f"HITL approval {approval_id!r} has expired",
                    code="HITL_EXPIRED",
                    public_message="Approval request has expired.",
                )

            if status != HitlStatus.PENDING:
                return None, ConflictError(
                    f"HITL approval {approval_id!r} is in state {status.value}",
                    code="HITL_INVALID_STATE",
                    public_message=f"Approval request cannot be modified from state {status.value}.",
                    details={"status": status.value},
                )

            updated = await conn.fetchrow(
                "UPDATE hitl_approvals "
                "SET status = $2, approver_sub = $3, decided_at = $4 "
                f"WHERE approval_id = $1 RETURNING {_HITL_COLUMNS}",
                approval_id,
                target_status.value,
                approver_sub,
                now,
            )
            if updated is None:
                raise RuntimeError("PostgreSQL UPDATE RETURNING returned no row for hitl_approvals")
            return _row_to_hitl(updated), None

        record, err = await self._pool.run_in_transaction(_tx)
        if err is not None:
            raise err
        if record is None:
            raise RuntimeError("HITL decision transaction returned neither record nor error")
        return record

    async def approve(
        self, approval_id: str, approver_sub: str, now: datetime, require_distinct: bool
    ) -> HitlApprovalRecord:
        return await self._decide(
            approval_id=approval_id,
            approver_sub=approver_sub,
            now=now,
            require_distinct=require_distinct,
            target_status=HitlStatus.APPROVED,
        )

    async def reject(
        self,
        approval_id: str,
        approver_sub: str,
        now: datetime,
        require_distinct: bool,
    ) -> HitlApprovalRecord:
        return await self._decide(
            approval_id=approval_id,
            approver_sub=approver_sub,
            now=now,
            require_distinct=require_distinct,
            target_status=HitlStatus.REJECTED,
        )

    async def claim_for_execution(
        self, approval_id: str, human_sub: str, sid: str, agent_client_id: str, now: datetime
    ) -> HitlApprovalRecord:
        async def _tx(
            conn: asyncpg.Connection,
        ) -> tuple[HitlApprovalRecord | None, ServiceError | None]:
            row = await conn.fetchrow(
                f"SELECT {_HITL_COLUMNS} FROM hitl_approvals WHERE approval_id = $1 FOR UPDATE",
                approval_id,
            )
            if (
                row is None
                or str(row["human_sub"]) != human_sub
                or str(row["sid"]) != sid
                or str(row["agent_client_id"]) != agent_client_id
            ):
                return None, ForbiddenError(
                    "HITL approval missing or bound to a different subject, session, or agent",
                    code="HITL_OWNER_OR_SESSION_MISMATCH",
                    public_message="Approval reference is invalid for this session or agent.",
                )

            status = HitlStatus(str(row["status"]))
            if status == HitlStatus.EXPIRED or (
                status in (HitlStatus.PENDING, HitlStatus.APPROVED) and now > row["expires_at"]
            ):
                if status != HitlStatus.EXPIRED:
                    await conn.execute(
                        "UPDATE hitl_approvals SET status = 'EXPIRED' WHERE approval_id = $1",
                        approval_id,
                    )
                return None, ForbiddenError(
                    f"HITL approval {approval_id!r} has expired",
                    code="HITL_EXPIRED",
                    public_message="Approval request has expired.",
                )

            if (
                status == HitlStatus.EXECUTING
                and row["executed_at"] is not None
                and (now - row["executed_at"]) > self._executing_timeout
            ):
                await conn.execute(
                    "UPDATE hitl_approvals SET status = 'FAILED', executed_at = $2 "
                    "WHERE approval_id = $1",
                    approval_id,
                    now,
                )
                return None, ConflictError(
                    f"HITL approval {approval_id!r} execution timed out and was marked FAILED",
                    code="HITL_INVALID_STATE",
                    public_message="Approval request is in state FAILED, expected APPROVED.",
                    details={"status": HitlStatus.FAILED.value},
                )

            if status != HitlStatus.APPROVED:
                return None, ConflictError(
                    f"HITL approval {approval_id!r} is in state {status.value}",
                    code="HITL_INVALID_STATE",
                    public_message=f"Approval request is in state {status.value}, expected APPROVED.",
                    details={"status": status.value},
                )

            updated = await conn.fetchrow(
                "UPDATE hitl_approvals SET status = 'EXECUTING', executed_at = $2 "
                f"WHERE approval_id = $1 RETURNING {_HITL_COLUMNS}",
                approval_id,
                now,
            )
            if updated is None:
                raise RuntimeError("PostgreSQL UPDATE RETURNING returned no row for hitl_approvals")
            return _row_to_hitl(updated), None

        record, err = await self._pool.run_in_transaction(_tx)
        if err is not None:
            raise err
        if record is None:
            raise RuntimeError("HITL claim transaction returned neither record nor error")
        return record

    async def mark_executed(self, approval_id: str, now: datetime) -> None:
        await self._pool.execute(
            "UPDATE hitl_approvals SET status = 'EXECUTED', executed_at = $2 "
            "WHERE approval_id = $1 AND status = 'EXECUTING'",
            approval_id,
            now,
            idempotent=True,
        )

    async def mark_failed(self, approval_id: str, now: datetime) -> None:
        await self._pool.execute(
            "UPDATE hitl_approvals SET status = 'FAILED', executed_at = $2 "
            "WHERE approval_id = $1 AND status = 'EXECUTING'",
            approval_id,
            now,
            idempotent=True,
        )

    async def clear_all(self) -> None:
        await self._pool.execute("DELETE FROM hitl_approvals", idempotent=True)


class InMemoryHitlRepository:
    """Asyncio-locked in-memory HitlRepositoryPort for deterministic Tier 1 unit tests."""

    def __init__(self, *, clock: ClockPort, executing_timeout_seconds: int = 30) -> None:
        self._clock = clock
        self._executing_timeout = timedelta(seconds=executing_timeout_seconds)
        self._lock = asyncio.Lock()
        self._rows: dict[str, HitlApprovalRecord] = {}

    async def create_or_get_pending(
        self,
        human_sub: str,
        sid: str,
        agent_client_id: str,
        ticket_id: str,
        amount_cents: int,
        reason: str,
        params_hash: str,
        expires_at: datetime,
    ) -> HitlApprovalRecord:
        async with self._lock:
            now = self._clock.now()
            for aid, rec in list(self._rows.items()):
                if (
                    rec.status == HitlStatus.PENDING
                    and rec.human_sub == human_sub
                    and rec.sid == sid
                    and rec.agent_client_id == agent_client_id
                    and rec.params_hash == params_hash
                ):
                    if now <= rec.expires_at:
                        return rec
                    self._rows[aid] = rec.model_copy(update={"status": HitlStatus.EXPIRED})

            new_id = f"hitl-{uuid.uuid4().hex}"
            created = HitlApprovalRecord(
                approval_id=new_id,
                human_sub=human_sub,
                sid=sid,
                agent_client_id=agent_client_id,
                ticket_id=ticket_id,
                amount_cents=amount_cents,
                reason=reason,
                params_hash=params_hash,
                status=HitlStatus.PENDING,
                created_at=now,
                expires_at=expires_at,
            )
            self._rows[new_id] = created
            return created

    async def list_pending(
        self,
        approver_sub: str,
        now: datetime,
        exclude_requester_sub: str | None = None,
    ) -> list[HitlApprovalRecord]:
        async with self._lock:
            matches = [
                r
                for r in self._rows.values()
                if r.status == HitlStatus.PENDING
                and r.expires_at >= now
                and (
                    r.human_sub != exclude_requester_sub
                    if exclude_requester_sub is not None
                    else r.human_sub == approver_sub
                )
            ]
            return sorted(
                matches,
                key=lambda r: (-r.created_at.timestamp(), r.approval_id),
            )

    async def get_by_id(self, approval_id: str) -> HitlApprovalRecord | None:
        async with self._lock:
            return self._rows.get(approval_id)

    async def _decide(
        self,
        *,
        approval_id: str,
        approver_sub: str,
        now: datetime,
        require_distinct: bool,
        target_status: HitlStatus,
    ) -> HitlApprovalRecord:
        async with self._lock:
            rec = self._rows.get(approval_id)
            if rec is None:
                raise NotFoundError(
                    f"HITL approval {approval_id!r} not found",
                    code="HITL_NOT_FOUND",
                    public_message="Approval request was not found.",
                )

            policy_err = _check_approver_policy(
                requester_sub=rec.human_sub,
                approver_sub=approver_sub,
                require_distinct=require_distinct,
            )
            if policy_err is not None:
                raise policy_err

            if rec.status == HitlStatus.EXPIRED:
                raise ForbiddenError(
                    f"HITL approval {approval_id!r} has expired",
                    code="HITL_EXPIRED",
                    public_message="Approval request has expired.",
                )

            if rec.status == HitlStatus.PENDING and now > rec.expires_at:
                self._rows[approval_id] = rec.model_copy(update={"status": HitlStatus.EXPIRED})
                raise ForbiddenError(
                    f"HITL approval {approval_id!r} has expired",
                    code="HITL_EXPIRED",
                    public_message="Approval request has expired.",
                )

            if rec.status != HitlStatus.PENDING:
                raise ConflictError(
                    f"HITL approval {approval_id!r} is in state {rec.status.value}",
                    code="HITL_INVALID_STATE",
                    public_message=f"Approval request cannot be modified from state {rec.status.value}.",
                    details={"status": rec.status.value},
                )

            updated = rec.model_copy(
                update={
                    "status": target_status,
                    "approver_sub": approver_sub,
                    "decided_at": now,
                }
            )
            self._rows[approval_id] = updated
            return updated

    async def approve(
        self, approval_id: str, approver_sub: str, now: datetime, require_distinct: bool
    ) -> HitlApprovalRecord:
        return await self._decide(
            approval_id=approval_id,
            approver_sub=approver_sub,
            now=now,
            require_distinct=require_distinct,
            target_status=HitlStatus.APPROVED,
        )

    async def reject(
        self,
        approval_id: str,
        approver_sub: str,
        now: datetime,
        require_distinct: bool,
    ) -> HitlApprovalRecord:
        return await self._decide(
            approval_id=approval_id,
            approver_sub=approver_sub,
            now=now,
            require_distinct=require_distinct,
            target_status=HitlStatus.REJECTED,
        )

    async def claim_for_execution(
        self, approval_id: str, human_sub: str, sid: str, agent_client_id: str, now: datetime
    ) -> HitlApprovalRecord:
        async with self._lock:
            rec = self._rows.get(approval_id)
            if (
                rec is None
                or rec.human_sub != human_sub
                or rec.sid != sid
                or rec.agent_client_id != agent_client_id
            ):
                raise ForbiddenError(
                    "HITL approval missing or bound to a different subject, session, or agent",
                    code="HITL_OWNER_OR_SESSION_MISMATCH",
                    public_message="Approval reference is invalid for this session or agent.",
                )

            if rec.status == HitlStatus.EXPIRED or (
                rec.status in (HitlStatus.PENDING, HitlStatus.APPROVED) and now > rec.expires_at
            ):
                if rec.status != HitlStatus.EXPIRED:
                    self._rows[approval_id] = rec.model_copy(update={"status": HitlStatus.EXPIRED})
                raise ForbiddenError(
                    f"HITL approval {approval_id!r} has expired",
                    code="HITL_EXPIRED",
                    public_message="Approval request has expired.",
                )

            if (
                rec.status == HitlStatus.EXECUTING
                and rec.executed_at is not None
                and (now - rec.executed_at) > self._executing_timeout
            ):
                self._rows[approval_id] = rec.model_copy(
                    update={"status": HitlStatus.FAILED, "executed_at": now}
                )
                raise ConflictError(
                    f"HITL approval {approval_id!r} execution timed out and was marked FAILED",
                    code="HITL_INVALID_STATE",
                    public_message="Approval request is in state FAILED, expected APPROVED.",
                    details={"status": HitlStatus.FAILED.value},
                )

            if rec.status != HitlStatus.APPROVED:
                raise ConflictError(
                    f"HITL approval {approval_id!r} is in state {rec.status.value}",
                    code="HITL_INVALID_STATE",
                    public_message=f"Approval request is in state {rec.status.value}, expected APPROVED.",
                    details={"status": rec.status.value},
                )

            updated = rec.model_copy(
                update={"status": HitlStatus.EXECUTING, "executed_at": now}
            )
            self._rows[approval_id] = updated
            return updated

    async def mark_executed(self, approval_id: str, now: datetime) -> None:
        async with self._lock:
            rec = self._rows.get(approval_id)
            if rec is not None and rec.status == HitlStatus.EXECUTING:
                self._rows[approval_id] = rec.model_copy(
                    update={"status": HitlStatus.EXECUTED, "executed_at": now}
                )

    async def mark_failed(self, approval_id: str, now: datetime) -> None:
        async with self._lock:
            rec = self._rows.get(approval_id)
            if rec is not None and rec.status == HitlStatus.EXECUTING:
                self._rows[approval_id] = rec.model_copy(
                    update={"status": HitlStatus.FAILED, "executed_at": now}
                )

    async def clear_all(self) -> None:
        async with self._lock:
            self._rows.clear()

    def get_snapshot(self, approval_id: str) -> HitlApprovalRecord | None:
        """Read-only helper for unit test assertions."""
        return self._rows.get(approval_id)
