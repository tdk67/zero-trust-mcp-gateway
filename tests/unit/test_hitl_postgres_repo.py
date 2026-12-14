"""Unit tests for JCS canonicalization and PostgresHitlRepository SQL/FOR UPDATE semantics."""

from __future__ import annotations

import asyncio
import math
from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

import asyncpg
import pytest

from src.mcp_gateway.repository import PostgresHitlRepository
from src.shared.errors import ConflictError, ForbiddenError, NotFoundError
from src.shared.jcs import (
    compute_hitl_params_hash,
    compute_tool_pin_digest,
    jcs_canonical_json,
)
from src.shared.schemas import HitlStatus, ToolDescriptor
from tests.support.clocks import FrozenClock


def test_jcs_canonicalization_pin_digest_and_params_hash() -> None:
    nested = {"z": 1, "a": {"d": "ütf8", "b": [2, 1]}}
    assert jcs_canonical_json(nested) == '{"a":{"b":[2,1],"d":"ütf8"},"z":1}'

    with pytest.raises(ValueError):
        jcs_canonical_json({"bad": math.nan})
    with pytest.raises(ValueError):
        jcs_canonical_json({"bad": math.inf})
    with pytest.raises(ValueError, match="positive integer"):
        compute_hitl_params_hash(
            human_sub="b",
            sid="s",
            agent_client_id="a",
            ticket_id="T-1",
            amount_cents=True,  # type: ignore[arg-type]
            reason="r",
        )

    d1 = ToolDescriptor(
        server_id="tickets-mcp-server",
        name="list_my_tickets",
        title="List",
        description="List own tickets",
        input_schema={"type": "object", "properties": {}, "additionalProperties": False},
        annotations={"readOnlyHint": True},
    )
    d2 = d1.model_copy(update={"description": "List own tickets!"})
    assert len(compute_tool_pin_digest(d1)) == 64
    assert compute_tool_pin_digest(d1) != compute_tool_pin_digest(d2)

    base = compute_hitl_params_hash(
        human_sub="bob-sub",
        sid="sid-1",
        agent_client_id="ai-agent",
        ticket_id="T-002",
        amount_cents=4000,
        reason="Duplicate",
    )
    assert (
        compute_hitl_params_hash(
            human_sub="bob-sub",
            sid="sid-1",
            agent_client_id="ai-agent",
            ticket_id="T-002",
            amount_cents=4000,
            reason="Duplicate",
        )
        == base
    )
    for override in (
        {"human_sub": "other-sub"},
        {"sid": "sid-2"},
        {"agent_client_id": "other-agent"},
        {"ticket_id": "T-003"},
        {"amount_cents": 4001},
        {"reason": "Duplicate "},
    ):
        kwargs: dict[str, Any] = {
            "human_sub": "bob-sub",
            "sid": "sid-1",
            "agent_client_id": "ai-agent",
            "ticket_id": "T-002",
            "amount_cents": 4000,
            "reason": "Duplicate",
            **override,
        }
        assert compute_hitl_params_hash(**kwargs) != base


def test_postgres_hitl_repository_all_methods_sql_for_update_and_race_dedup() -> None:
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    created_at = clock.now()
    expires_at = created_at + timedelta(seconds=10)

    def _make_row(approval_id: str, status: str = "PENDING") -> dict[str, Any]:
        return {
            "approval_id": approval_id,
            "human_sub": "bob-sub",
            "sid": "sid-1",
            "agent_client_id": "ai-agent",
            "ticket_id": "T-002",
            "amount_cents": 4000,
            "reason": "Dup",
            "params_hash": "abc",
            "status": status,
            "approver_sub": None,
            "decided_at": None,
            "created_at": created_at,
            "expires_at": expires_at,
            "executed_at": None,
        }

    class _TxCtx:
        def __init__(self, conn: _FakeConn, is_nested: bool = False) -> None:
            self._conn = conn
            self._is_nested = is_nested

        async def __aenter__(self) -> None:
            self._conn.tx_events.append("enter_nested" if self._is_nested else "enter")

        async def __aexit__(self, exc_type: Any, _exc: Any, _tb: Any) -> None:
            tag = "nested_" if self._is_nested else ""
            self._conn.tx_events.append(f"{tag}{'rollback' if exc_type else 'commit'}")

    class _FakeConn:
        def __init__(self) -> None:
            self.queries: list[tuple[str, tuple[Any, ...]]] = []
            self.tx_events: list[str] = []
            self.rows: dict[str, dict[str, Any]] = {"hitl-pg-1": _make_row("hitl-pg-1")}
            self.concurrent_winner_on_insert: dict[str, Any] | None = None

        def transaction(self) -> _TxCtx:
            return _TxCtx(self, is_nested=True)

        async def fetchrow(self, query: str, *args: Any) -> Mapping[str, Any] | None:
            self.queries.append((query, args))
            if "INSERT INTO hitl_approvals" in query:
                if self.concurrent_winner_on_insert is not None:
                    winner = self.concurrent_winner_on_insert
                    self.concurrent_winner_on_insert = None
                    self.rows[winner["approval_id"]] = winner
                    raise asyncpg.UniqueViolationError("uq_hitl_approvals_pending_dedup")
                new_row = {
                    "approval_id": args[0],
                    "human_sub": args[1],
                    "sid": args[2],
                    "agent_client_id": args[3],
                    "ticket_id": args[4],
                    "amount_cents": args[5],
                    "reason": args[6],
                    "params_hash": args[7],
                    "status": "PENDING",
                    "approver_sub": None,
                    "decided_at": None,
                    "created_at": args[8],
                    "expires_at": args[9],
                    "executed_at": None,
                }
                self.rows[args[0]] = new_row
                return dict(new_row)

            if "UPDATE hitl_approvals" in query and "RETURNING" in query:
                aid = args[0]
                row = self.rows.get(aid)
                if row is None:
                    return None
                if "SET status = 'EXECUTING'" in query:
                    row["status"] = "EXECUTING"
                    row["executed_at"] = args[1]
                else:
                    row["status"] = args[1]
                    row["approver_sub"] = args[2]
                    row["decided_at"] = args[3]
                return dict(row)

            if "WHERE approval_id = $1" in query:
                row = self.rows.get(args[0])
                return dict(row) if row is not None else None

            if "AND status = 'PENDING'" in query:
                hsub, sid, ag, phash = args[0], args[1], args[2], args[3]
                for row in self.rows.values():
                    if (
                        row["human_sub"] == hsub
                        and row["sid"] == sid
                        and row["agent_client_id"] == ag
                        and row["params_hash"] == phash
                        and row["status"] == "PENDING"
                    ):
                        return dict(row)
                return None
            return None

        async def execute(self, query: str, *args: Any) -> str:
            self.queries.append((query, args))
            if "SET status = 'EXPIRED'" in query and args[0] in self.rows:
                self.rows[args[0]]["status"] = "EXPIRED"
            elif "SET status = 'FAILED'" in query and args[0] in self.rows:
                self.rows[args[0]]["status"] = "FAILED"
                self.rows[args[0]]["executed_at"] = args[1]
            return "UPDATE 1"

    class _FakePool:
        def __init__(self, conn: _FakeConn) -> None:
            self.conn = conn
            self.executed: list[tuple[str, tuple[Any, ...], bool]] = []
            self.fetched: list[tuple[str, tuple[Any, ...]]] = []

        async def run_in_transaction(
            self, fn: Callable[[Any], Awaitable[Any]], *, idempotent: bool = False
        ) -> Any:
            del idempotent
            async with _TxCtx(self.conn):
                return await fn(self.conn)

        async def execute(self, query: str, *args: Any, idempotent: bool = False) -> str:
            self.executed.append((query, args, idempotent))
            if "DELETE FROM hitl_approvals" in query:
                self.conn.rows.clear()
            elif "SET status = 'EXECUTED'" in query and args[0] in self.conn.rows:
                if self.conn.rows[args[0]]["status"] == "EXECUTING":
                    self.conn.rows[args[0]]["status"] = "EXECUTED"
                    self.conn.rows[args[0]]["executed_at"] = args[1]
            elif "SET status = 'FAILED'" in query and args[0] in self.conn.rows:
                if self.conn.rows[args[0]]["status"] == "EXECUTING":
                    self.conn.rows[args[0]]["status"] = "FAILED"
                    self.conn.rows[args[0]]["executed_at"] = args[1]
            return "UPDATE 1"

        async def fetch(
            self, query: str, *args: Any, idempotent: bool = False
        ) -> list[Mapping[str, Any]]:
            self.fetched.append((query, (*args, idempotent)))
            now_arg, sub_arg = args[0], args[1]
            exclude = "human_sub != $2" in query
            return [
                dict(r)
                for r in self.conn.rows.values()
                if r["status"] == "PENDING"
                and r["expires_at"] >= now_arg
                and (r["human_sub"] != sub_arg if exclude else r["human_sub"] == sub_arg)
            ]

    conn = _FakeConn()
    pool = _FakePool(conn)
    repo = PostgresHitlRepository(pool=pool, clock=clock)  # type: ignore[arg-type]

    # 1. list_pending both self and distinct modes
    self_rows = asyncio.run(repo.list_pending("bob-sub", clock.now()))
    assert [r.approval_id for r in self_rows] == ["hitl-pg-1"]
    assert "expires_at >= $1" in pool.fetched[-1][0]
    assert "ORDER BY created_at DESC, approval_id ASC" in pool.fetched[-1][0]
    assert asyncio.run(repo.list_pending("bob-sub", clock.now(), exclude_requester_sub="bob-sub")) == []
    assert [
        r.approval_id
        for r in asyncio.run(repo.list_pending("bob2-sub", clock.now(), exclude_requester_sub="bob2-sub"))
    ] == ["hitl-pg-1"]

    # 2. Missing approval raises NotFoundError
    with pytest.raises(NotFoundError) as exc_nf:
        asyncio.run(repo.approve("missing-id", "bob-sub", clock.now(), False))
    assert exc_nf.value.code == "HITL_NOT_FOUND"

    # 3. Approve + claim_for_execution + mark_executed SQL path
    approved = asyncio.run(repo.approve("hitl-pg-1", "bob-sub", clock.now(), False))
    assert approved.status == HitlStatus.APPROVED
    claimed = asyncio.run(
        repo.claim_for_execution("hitl-pg-1", "bob-sub", "sid-1", "ai-agent", clock.now())
    )
    assert claimed.status == HitlStatus.EXECUTING
    assert any("FOR UPDATE" in q for q, _ in conn.queries)
    asyncio.run(repo.mark_executed("hitl-pg-1", clock.now()))
    assert conn.rows["hitl-pg-1"]["status"] == "EXECUTED"

    # 4. Reject + mark_failed paths
    conn.rows["hitl-pg-2"] = _make_row("hitl-pg-2")
    rejected = asyncio.run(repo.reject("hitl-pg-2", "bob-sub", clock.now(), False))
    assert rejected.status == HitlStatus.REJECTED

    conn.rows["hitl-pg-3"] = _make_row("hitl-pg-3", status="EXECUTING")
    asyncio.run(repo.mark_failed("hitl-pg-3", clock.now()))
    assert conn.rows["hitl-pg-3"]["status"] == "FAILED"

    # 5. Concurrent UniqueViolationError during create_or_get_pending returns the winning PENDING row
    conn.rows.clear()
    conn.tx_events.clear()
    conn.concurrent_winner_on_insert = _make_row("hitl-concurrent-winner", status="PENDING")
    deduped = asyncio.run(
        repo.create_or_get_pending(
            "bob-sub", "sid-1", "ai-agent", "T-002", 4000, "Dup", "abc", expires_at
        )
    )
    assert deduped.approval_id == "hitl-concurrent-winner"
    assert deduped.status == HitlStatus.PENDING

    # 6. Lazy expiry on claim_for_execution commits EXPIRED cleanly before raising ForbiddenError
    conn.rows["hitl-pg-exp"] = _make_row("hitl-pg-exp", status="APPROVED")
    conn.tx_events.clear()
    clock.advance(20.0)
    with pytest.raises(ForbiddenError) as exc_claim_exp:
        asyncio.run(
            repo.claim_for_execution("hitl-pg-exp", "bob-sub", "sid-1", "ai-agent", clock.now())
        )
    assert exc_claim_exp.value.code == "HITL_EXPIRED"
    assert conn.rows["hitl-pg-exp"]["status"] == "EXPIRED"
    assert conn.tx_events == ["enter", "commit"]

    # 7. Stale EXECUTING row past executing_timeout_seconds is reaped to FAILED
    conn.rows["hitl-stale"] = _make_row("hitl-stale", status="EXECUTING")
    conn.rows["hitl-stale"]["executed_at"] = clock.now()
    stale_repo = PostgresHitlRepository(
        pool=pool, clock=clock, executing_timeout_seconds=10  # type: ignore[arg-type]
    )
    clock.advance(11.0)
    with pytest.raises(ConflictError) as exc_stale:
        asyncio.run(
            stale_repo.claim_for_execution("hitl-stale", "bob-sub", "sid-1", "ai-agent", clock.now())
        )
    assert exc_stale.value.code == "HITL_INVALID_STATE"
    assert exc_stale.value.details == {"status": "FAILED"}
    assert conn.rows["hitl-stale"]["status"] == "FAILED"

    # 8. clear_all empties table
    asyncio.run(repo.clear_all())
    assert conn.rows == {}
