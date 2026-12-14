"""Unit tests for Step 2 hardening: single-flight TokenExchangeCache, DB pool recovery, and MCP client."""

from __future__ import annotations

import asyncio
import gc
import json
import secrets
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import asyncpg
import httpx
import mcp.types as mcp_types
import pytest

from src.shared.audit_client import AsyncpgAuditPool
from src.shared.config import load_config
from src.shared.db_pool import HotSwappableAsyncpgPool
from src.shared.mcp_session import StreamableHttpMcpClient
from src.shared.schemas import DbLease, ExchangedToken
from src.shared.token_cache import TokenExchangeCache
from tests.support.clocks import FrozenClock


def test_token_cache_single_flight_parallel_users_and_eviction() -> None:
    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 13, 0, 0, 0, tzinfo=UTC))
    cache = TokenExchangeCache(
        scopes_config=cfg.active_scopes(),
        safety_margin_seconds=10,
        clock=clock,
        max_entries=3,
    )

    async def _run() -> None:
        calls: list[str] = []

        async def _slow_fetch(user: str) -> ExchangedToken:
            calls.append(user)
            await asyncio.sleep(0.1)
            return ExchangedToken(
                access_token=f"tok-{user}-{len(calls)}",
                expires_at=clock.now() + timedelta(seconds=60),
                scope="tickets:read_all",
            )

        # P2: 10 distinct users miss concurrently -> run in parallel (~0.1s, not 1.0s)
        t0 = time.monotonic()
        results = await asyncio.gather(
            *[
                cache.get_or_exchange(
                    sub=f"user-{i}",
                    sid=f"sid-{i}",
                    azp="ai-agent",
                    audience="mcp-gateway",
                    scope="aud-mcp-gateway tickets:read_all",
                    fetcher=lambda u=f"user-{i}": _slow_fetch(u),
                )
                for i in range(10)
            ]
        )
        elapsed = time.monotonic() - t0
        assert len(results) == 10
        assert elapsed < 0.45, f"Expected parallel execution, took {elapsed:.3f}s"
        assert len(cache._entries) <= 3

        # Same-key concurrent misses coalesce onto one upstream fetch
        calls.clear()
        same_key_results = await asyncio.gather(
            *[
                cache.get_or_exchange(
                    sub="coalesced-user",
                    sid="sid-c",
                    azp="ai-agent",
                    audience="mcp-gateway",
                    scope="aud-mcp-gateway tickets:read_all",
                    fetcher=lambda: _slow_fetch("coalesced"),
                )
                for _ in range(5)
            ]
        )
        assert calls == ["coalesced"]
        assert len({r.access_token for r in same_key_results}) == 1

    asyncio.run(_run())


def test_db_pool_splits_pre_send_and_post_send_recovery(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = load_config(profile="test")

    class _FakeConn:
        def __init__(self, fail_drop: bool) -> None:
            self.fail_drop = fail_drop

        def transaction(self) -> Any:
            class _Tx:
                async def __aenter__(self) -> None:
                    return None

                async def __aexit__(self, *_a: object) -> None:
                    return None

            return _Tx()

    class _FakePool:
        def __init__(self, *, fail_acquire_pw: bool = False, fail_drop: bool = False) -> None:
            self.fail_acquire_pw = fail_acquire_pw
            self.fail_drop = fail_drop

        def acquire(self) -> Any:
            pool_ref = self

            class _Acq:
                async def __aenter__(self) -> _FakeConn:
                    if pool_ref.fail_acquire_pw:
                        raise asyncpg.InvalidPasswordError("password authentication failed")
                    return _FakeConn(pool_ref.fail_drop)

                async def __aexit__(self, *_a: object) -> None:
                    return None

            return _Acq()

        async def fetchval(self, _q: str, *_args: Any) -> Any:
            if self.fail_acquire_pw:
                raise asyncpg.InvalidPasswordError("password authentication failed")
            if self.fail_drop:
                raise asyncpg.ConnectionDoesNotExistError("connection was closed")
            return 42

        async def execute(self, _q: str, *_args: Any) -> str:
            if self.fail_drop:
                raise asyncpg.ConnectionDoesNotExistError("connection was closed")
            return "UPDATE 1"

        async def close(self) -> None:
            return None

        def terminate(self) -> None:
            return None

    async def _run() -> None:
        refresh_calls = 0
        pools = [
            _FakePool(fail_drop=True),  # initial
            _FakePool(fail_acquire_pw=True),  # refreshed for read-only -> raises InvalidPasswordError
            _FakePool(fail_drop=True),  # explicit swap for non-idempotent fetchval test
            _FakePool(fail_drop=False),  # refreshed after non-idempotent ConnectionDoesNotExistError
            _FakePool(fail_drop=True),  # explicit swap for tx acquire fail
            _FakePool(fail_drop=False),  # final clean pool after tx failure
        ]

        async def _fake_create_pool(**_kwargs: Any) -> Any:
            return pools.pop(0)

        monkeypatch.setattr(asyncpg, "create_pool", _fake_create_pool)

        async def _refresh() -> DbLease:
            nonlocal refresh_calls
            refresh_calls += 1
            return DbLease(
                username=f"v-{refresh_calls}",
                password=secrets.token_urlsafe(8),
                lease_id=f"lease-{refresh_calls}",
                ttl_seconds=180,
            )

        pool = HotSwappableAsyncpgPool.from_config(cfg, database="tickets", lease_refresher=_refresh)
        await pool.swap_lease(await _refresh())

        # Explicit idempotent=True read retries on ConnectionDoesNotExistError -> refreshes lease
        with pytest.raises(asyncpg.InvalidPasswordError):
            await pool.fetchval("SELECT 1", idempotent=True)

        # Default idempotent=False refuses to silently replay failed reads/queries
        await pool.swap_lease(await _refresh())
        with pytest.raises(asyncpg.ConnectionDoesNotExistError):
            await pool.fetchval("SELECT 1")

        # Next idempotent read sees refreshed clean pool directly
        assert await pool.fetchval("SELECT 1", idempotent=True) == 42

        # Inject drop pool[3]: non-idempotent run_in_transaction refreshes lease but does NOT re-run fn
        await pool.swap_lease(await _refresh())
        fn_invocations = 0

        async def _mutating_tx(conn: _FakeConn) -> str:
            nonlocal fn_invocations
            fn_invocations += 1
            if conn.fail_drop:
                raise asyncpg.ConnectionDoesNotExistError("dropped mid-tx")
            return "committed"

        with pytest.raises(asyncpg.ConnectionDoesNotExistError):
            await pool.run_in_transaction(_mutating_tx, idempotent=False)
        assert fn_invocations == 1  # Never re-executed after sql sent!
        # Next call automatically sees refreshed clean pool[4]
        assert await pool.run_in_transaction(_mutating_tx, idempotent=False) == "committed"

        # Verify AsyncpgAuditPool subclasses HotSwappableAsyncpgPool cleanly
        audit_pool = AsyncpgAuditPool.from_config(cfg, lease_refresher=_refresh)
        assert isinstance(audit_pool, HotSwappableAsyncpgPool)

    asyncio.run(_run())


def test_streamable_http_mcp_client_shares_httpx_client_with_isolated_headers() -> None:
    seen_auth_headers: list[str | None] = []
    seen_corr_headers: list[str | None] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_auth_headers.append(request.headers.get("authorization"))
        seen_corr_headers.append(request.headers.get("x-correlation-id"))
        body = json.loads(request.content.decode("utf-8"))
        method = body.get("method")
        req_id = body.get("id")
        if method == "initialize":
            res: dict[str, Any] = {
                "protocolVersion": "2025-11-25",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "test-srv", "version": "1.0"},
            }
        elif method == "tools/list":
            t = mcp_types.Tool(
                name="list_my_tickets",
                description="list",
                inputSchema={"type": "object", "properties": {}},
            )
            res = {"tools": [t.model_dump(by_alias=True, exclude_none=True)]}
        else:
            return httpx.Response(202)
        return httpx.Response(
            200,
            json={"jsonrpc": "2.0", "id": req_id, "result": res},
            headers={"content-type": "application/json"},
        )

    async def _run() -> None:
        from src.shared.mcp_session import inject_context_headers

        # Verify default internal httpx2 client construction used by services at startup.
        default_client = StreamableHttpMcpClient(timeout_seconds=5.0)
        await default_client.aclose()

        hc = httpx.AsyncClient(
            transport=httpx.MockTransport(_handler),
            auth=inject_context_headers,
            headers={"Accept": "application/json, text/event-stream"},
        )
        client = StreamableHttpMcpClient(timeout_seconds=5.0, http_client=hc)
        try:
            res_a, res_b = await asyncio.gather(
                client.list_tools(
                    "http://tickets-mcp-server:8002/mcp",
                    "tickets-mcp-server",
                    {"Authorization": "Bearer tok-alpha", "X-Correlation-Id": "corr-a"},
                ),
                client.list_tools(
                    "http://tickets-mcp-server:8002/mcp",
                    "tickets-mcp-server",
                    {"Authorization": "Bearer tok-beta", "X-Correlation-Id": "corr-b"},
                ),
            )
            assert [d.name for d in res_a] == ["list_my_tickets"]
            assert [d.name for d in res_b] == ["list_my_tickets"]
            assert "Bearer tok-alpha" in seen_auth_headers
            assert "Bearer tok-beta" in seen_auth_headers
            assert "corr-a" in seen_corr_headers
            assert "corr-b" in seen_corr_headers
        finally:
            await hc.aclose()

    asyncio.run(_run())


def test_token_exchange_cache_failed_future_retrieves_exception() -> None:
    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 13, 0, 0, 0, tzinfo=UTC))
    cache = TokenExchangeCache(
        scopes_config=cfg.active_scopes(),
        safety_margin_seconds=30,
        clock=clock,
        max_entries=16,
    )

    async def _run() -> None:
        loop = asyncio.get_running_loop()
        loop_errors: list[dict[str, Any]] = []
        loop.set_exception_handler(lambda _loop, ctx: loop_errors.append(ctx))

        async def _boom() -> ExchangedToken:
            await asyncio.sleep(0)
            raise RuntimeError("idp outage")

        with pytest.raises(RuntimeError, match="idp outage"):
            await cache.get_or_exchange(
                sub="alice",
                sid="sid-1",
                azp="ai-agent",
                audience="tickets-mcp-server",
                scope="tickets:read_own",
                fetcher=_boom,
            )

        gc.collect()
        await asyncio.sleep(0)
        assert loop_errors == []

        # Key evicted from both cache and inflight so a subsequent healthy call recovers.
        recovered = await cache.get_or_exchange(
            sub="alice",
            sid="sid-1",
            azp="ai-agent",
            audience="tickets-mcp-server",
            scope="tickets:read_own",
            fetcher=lambda: asyncio.sleep(
                0,
                result=ExchangedToken(
                    access_token="ok-tok",
                    expires_at=clock.now() + timedelta(seconds=120),
                    scope="tickets:read_own",
                ),
            ),
        )
        assert recovered.access_token == "ok-tok"

    asyncio.run(_run())
