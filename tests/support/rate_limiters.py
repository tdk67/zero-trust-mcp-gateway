"""Explicit RateLimiterPort test doubles for gateway apps built without a Postgres pool."""

from __future__ import annotations

from collections import Counter

from src.mcp_gateway.rules.rate_limit import RateLimitCheck


class UnlimitedRateLimiter:
    """Never limits: for tests that exercise other rules, not FR-9 quotas."""

    count = 1_000_000
    time_window_seconds = 60

    async def check(self, *, human_sub: str, agent_client_id: str) -> RateLimitCheck:
        del human_sub, agent_client_id
        return RateLimitCheck(allowed=True)


class InMemoryRateLimiter:
    """Single fixed window counted in memory (FR-9 tests without a database)."""

    def __init__(self, *, count: int, time_window_seconds: int) -> None:
        self.count = count
        self.time_window_seconds = time_window_seconds
        self._hits: Counter[tuple[str, str]] = Counter()

    async def check(self, *, human_sub: str, agent_client_id: str) -> RateLimitCheck:
        key = (human_sub, agent_client_id)
        self._hits[key] += 1
        if self._hits[key] > self.count:
            return RateLimitCheck(
                allowed=False,
                retry_after_seconds=self.time_window_seconds,
                request_count=self._hits[key],
            )
        return RateLimitCheck(allowed=True, request_count=self._hits[key])
