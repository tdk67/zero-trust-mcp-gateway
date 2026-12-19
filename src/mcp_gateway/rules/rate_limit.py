"""Fixed-window PostgreSQL-backed rate limiter for mcp-gateway (FR-9, ADR-9).

Key: ``(human_sub, agent_client_id)``. Requests within a fixed wall-clock window
(``time_window_seconds``) are counted atomically in ``rate_limit_counters`` via a
single ``INSERT ... ON CONFLICT DO UPDATE ... RETURNING`` statement, avoiding the
check-then-increment race under concurrency. When the configured quota is exceeded
the caller receives a ``PolicyDecision`` with ``http_status=429`` and a
``retry_after_seconds`` value (ceil) so the API can emit a ``Retry-After`` header.

Stale counter windows are pruned best-effort on each upsert to keep the table size
bounded.
"""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass
from datetime import UTC, datetime
from collections.abc import Mapping
from typing import Any, Protocol, runtime_checkable

from src.shared.ports import ClockPort, PolicyContext
from src.shared.schemas import AuditDecision, PolicyDecision

log = logging.getLogger(__name__)

__all__ = ["RateLimitCheck", "RateLimiter", "RateLimiterPort", "RateLimitRule"]


@runtime_checkable
class RateLimitDbPort(Protocol):
    """Async DB boundary with a single-row upsert fetch used by the limiter.

    Matches ``HotSwappableAsyncpgPool.fetchrow`` signature so the concrete
    production pool satisfies the protocol directly.
    """

    async def fetchrow(
        self, query: str, *args: Any, idempotent: bool = False
    ) -> Mapping[str, Any] | None: ...

    async def execute(self, query: str, *args: Any, idempotent: bool = False) -> str: ...


@dataclass(frozen=True, slots=True)
class RateLimitCheck:
    """Outcome of a single rate-limit evaluation for one ``(human_sub, agent_client_id)``."""

    allowed: bool
    retry_after_seconds: int = 0
    request_count: int = 0


@runtime_checkable
class RateLimiterPort(Protocol):
    """Fixed-window quota check keyed on ``(human_sub, agent_client_id)``."""

    @property
    def count(self) -> int: ...

    @property
    def time_window_seconds(self) -> int: ...

    async def check(self, *, human_sub: str, agent_client_id: str) -> RateLimitCheck: ...


class RateLimiter:
    """Atomic fixed-window counter keyed on ``(human_sub, agent_client_id)``."""

    def __init__(
        self,
        *,
        pool: RateLimitDbPort,
        clock: ClockPort,
        count: int,
        time_window_seconds: int,
    ) -> None:
        if count < 1:
            raise ValueError("count must be >= 1")
        if time_window_seconds < 1:
            raise ValueError("time_window_seconds must be >= 1")
        self._pool = pool
        self._clock = clock
        self._count = count
        self._time_window_seconds = time_window_seconds
        self._last_prune_ts: float = 0.0

    @property
    def count(self) -> int:
        return self._count

    @property
    def time_window_seconds(self) -> int:
        return self._time_window_seconds

    async def _prune_stale(self, now_ts: float) -> None:
        """Best-effort, non-blocking removal of counter rows older than two windows.

        Pruning is throttled to at most once per ``time_window_seconds`` to avoid a
        synchronous DELETE round-trip on every single request.
        """
        if now_ts - self._last_prune_ts < self._time_window_seconds:
            return
        self._last_prune_ts = now_ts
        try:
            cutoff = now_ts - self._time_window_seconds * 2
            cutoff_dt = datetime.fromtimestamp(cutoff, tz=UTC)
            await self._pool.execute(
                "DELETE FROM rate_limit_counters WHERE window_start < $1",
                cutoff_dt,
                idempotent=True,
            )
        except Exception:
            log.warning("rate_limit_counters prune failed (non-blocking)", exc_info=True)

    async def check(self, *, human_sub: str, agent_client_id: str) -> RateLimitCheck:
        """Atomically increment the current window counter and enforce the quota."""
        now_ts = self._clock.now().timestamp()
        window = float(self._time_window_seconds)
        bucket = int(now_ts // window) * window
        window_start = datetime.fromtimestamp(bucket, tz=UTC)
        row = await self._pool.fetchrow(
            "INSERT INTO rate_limit_counters "
            "(human_sub, agent_client_id, window_start, request_count) "
            "VALUES ($1, $2, $3, 1) "
            "ON CONFLICT (human_sub, agent_client_id, window_start) "
            "DO UPDATE SET request_count = rate_limit_counters.request_count + 1 "
            "RETURNING request_count",
            human_sub,
            agent_client_id,
            window_start,
        )
        if row is None or row.get("request_count") is None:
            raise RuntimeError("rate_limit_counters upsert returned no request_count")
        request_count = int(row["request_count"])
        window_ends_ts = bucket + self._time_window_seconds
        # Best-effort prune (throttled) to keep the table bounded.
        await self._prune_stale(now_ts)
        if request_count > self._count:
            # Use ceil so clients in the last second of a window get a positive wait.
            # Never emit retry_after=0 on a 429; floor to 1 at minimum.
            retry_after = max(1, math.ceil(window_ends_ts - now_ts))
            return RateLimitCheck(
                allowed=False,
                retry_after_seconds=retry_after,
                request_count=request_count,
            )
        return RateLimitCheck(
            allowed=True,
            retry_after_seconds=0,
            request_count=request_count,
        )


class RateLimitRule:
    """PolicyRule enforcing the mcp-gateway fixed-window quota on every request."""

    name = "rate_limit"

    def __init__(
        self,
        *,
        limiter: RateLimiterPort,
        unattended_limiter: RateLimiterPort | None = None,
        unattended_azp: str | None = None,
    ) -> None:
        self._limiter = limiter
        self._unattended_limiter = unattended_limiter
        self._unattended_azp = unattended_azp

    async def evaluate(self, ctx: PolicyContext) -> PolicyDecision | None:
        # Count tool executions only: a tools/call also passes the chain once for its
        # server/connect check, which must not consume a second quota unit.
        if ctx.principal is None or ctx.method != "tools/call":
            return None
        active_limiter = (
            self._unattended_limiter
            if (
                self._unattended_limiter is not None
                and self._unattended_azp is not None
                and ctx.principal.azp == self._unattended_azp
            )
            else self._limiter
        )
        result = await active_limiter.check(
            human_sub=ctx.principal.sub,
            agent_client_id=ctx.principal.azp,
        )
        if result.allowed:
            return None
        return PolicyDecision(
            allowed=False,
            decision=AuditDecision.RATE_LIMITED,
            reason_code="RATE_LIMITED",
            http_status=429,
            message="Rate limit exceeded for this subject and agent.",
            details={
                "retry_after_seconds": result.retry_after_seconds,
                "request_count": result.request_count,
                "quota": active_limiter.count,
                "window_seconds": active_limiter.time_window_seconds,
            },
        )
