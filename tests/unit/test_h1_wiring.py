"""H-1 wiring: rate limiter producer, Retry-After mapping, telemetry route mounted."""

from __future__ import annotations

import asyncio

from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.mcp_gateway.rules.rate_limit import RateLimiter, RateLimitRule
from src.shared.errors import RateLimitExceededError
from src.shared.ports import PolicyContext
from src.shared.schemas import VerifiedPrincipal
from src.shared.service_runtime import register_service_error_handler


class _FixedRowPool:
    """Returns a fixed request_count from the upsert, simulating one window's counter."""

    def __init__(self, request_count: int) -> None:
        self._n = request_count
        self.prune_called = False
        self.prune_query: str | None = None
        self.prune_args: tuple[object, ...] = ()
        self.prune_kw: dict[str, object] = {}

    async def fetchrow(self, *_args: object, **__kw: object) -> dict[str, int]:
        return {"request_count": self._n}

    async def execute(self, *args: object, **kw: object) -> str:
        self.prune_called = True
        self.prune_query = str(args[0]) if args else None
        self.prune_args = args[1:] if len(args) > 1 else ()
        self.prune_kw = dict(kw)
        return "DELETE 0"


class _FailingPrunePool:
    """Returns a fixed count but raises on prune."""

    def __init__(self, request_count: int) -> None:
        self._n = request_count

    async def fetchrow(self, *_args: object, **__kw: object) -> dict[str, int]:
        return {"request_count": self._n}

    async def execute(self, *_args: object, **_kw: object) -> str:
        raise RuntimeError("DB unavailable")


def test_policy_registry_rejects_none_rules() -> None:
    """PolicyRegistry must reject None request_rules."""
    import pytest

    from src.mcp_gateway.policy_registry import PolicyRegistry

    with pytest.raises(TypeError):
        PolicyRegistry(request_rules=None)  # type: ignore[arg-type]


def test_rate_limit_rule_blocks_at_limit_with_429() -> None:
    """RateLimitRule returns denied decision when request_count > count."""
    from datetime import UTC, datetime
    from tests.support.clocks import FrozenClock

    async def _run() -> None:
        clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 59, 500000, tzinfo=UTC))
        pool = _FixedRowPool(6)
        limiter = RateLimiter(
            pool=pool, clock=clock, count=5, time_window_seconds=60
        )
        rule = RateLimitRule(limiter=limiter)
        principal = VerifiedPrincipal(
            sub="u-alice",
            azp="ai-agent",
            aud=["mcp-gateway"],
            email_verified=True,
            roles=frozenset(),
            scopes=frozenset({"tickets:read"}),
            effective_permissions=frozenset({"tickets:read"}),
            exp=0,
        )
        ctx = PolicyContext(
            correlation_id="corr-1",
            method="tools/call",
            server_id="tickets-mcp-server",
            tool_name="list_tickets",
            arguments={},
            principal=principal,
        )
        decision = await rule.evaluate(ctx)
        assert decision is not None
        assert decision.allowed is False
        assert decision.http_status == 429
        assert decision.reason_code == "RATE_LIMITED"
        assert decision.details["retry_after_seconds"] >= 0

    asyncio.run(_run())


def test_rate_limited_error_maps_to_429_with_retry_after_header() -> None:
    app = FastAPI()
    register_service_error_handler(app)

    @app.get("/boom")
    async def boom() -> None:
        raise RateLimitExceededError(
            "limited",
            code="RATE_LIMITED",
            public_message="Rate limit exceeded.",
            details={"retry_after_seconds": 17},
        )

    resp = TestClient(app).get("/boom", headers={"X-Correlation-Id": "corr-test-1"})
    assert resp.status_code == 429
    assert resp.headers["Retry-After"] == "17"
    assert resp.headers["X-Correlation-Id"] == "corr-test-1"


def test_rate_limit_ceil_ensures_positive_retry_after() -> None:
    """Verify that ceil prevents retry_after_seconds=0 when within the last second of a window."""
    from datetime import UTC, datetime
    from tests.support.clocks import FrozenClock

    async def _run() -> None:
        clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 59, 500000, tzinfo=UTC))
        pool = _FixedRowPool(6)
        limiter = RateLimiter(
            pool=pool, clock=clock, count=5, time_window_seconds=60
        )
        denied = await limiter.check(human_sub="u-alice", agent_client_id="ai-agent")
        assert denied.allowed is False
        # With int floor, 60s window ends at 12:01:00, now=12:00:59.5 -> 0.5s floor -> 0
        # With ceil -> 1
        assert denied.retry_after_seconds == 1, (
            f"Expected ceil(0.5)=1, got {denied.retry_after_seconds}"
        )

    asyncio.run(_run())


def test_rate_limit_prune_called_on_check() -> None:
    """Verify that _prune_stale (DELETE old windows) runs on first check and is throttled."""
    from datetime import UTC, datetime
    from tests.support.clocks import FrozenClock

    async def _run() -> None:
        clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
        pool = _FixedRowPool(1)
        limiter = RateLimiter(
            pool=pool, clock=clock, count=5, time_window_seconds=60
        )
        # First check triggers prune
        assert pool.prune_called is False
        await limiter.check(human_sub="u-alice", agent_client_id="ai-agent")
        assert pool.prune_called is True
        assert pool.prune_query is not None
        assert "DELETE FROM rate_limit_counters" in pool.prune_query
        assert "window_start < $1" in pool.prune_query
        assert pool.prune_kw.get("idempotent") is True
        # Verify cutoff is before the current window (two windows back)
        cutoff_dt = pool.prune_args[0]
        assert cutoff_dt < datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC)
        # Second check in the same window: prune is throttled
        pool.prune_called = False
        await limiter.check(human_sub="u-alice", agent_client_id="ai-agent")
        assert pool.prune_called is False, "Prune should be throttled within same window"

    asyncio.run(_run())


def test_rate_limit_prune_failure_does_not_break_check() -> None:
    """Verify that an exception from _prune_stale still returns a valid RateLimitCheck."""
    from datetime import UTC, datetime
    from tests.support.clocks import FrozenClock

    async def _run() -> None:
        clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
        pool = _FailingPrunePool(3)
        limiter = RateLimiter(
            pool=pool, clock=clock, count=5, time_window_seconds=60
        )
        # Even though execute raises, check should return a valid RateLimitCheck
        result = await limiter.check(human_sub="u-alice", agent_client_id="ai-agent")
        assert result.allowed is True
        assert result.request_count == 3

    asyncio.run(_run())
