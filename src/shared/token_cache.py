"""Per-(sub, sid, azp, audience, scope) token-exchange cache honoring cacheable=false."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping
from datetime import datetime, timedelta

from src.shared.config import AppConfig, OidcScopeConfig
from src.shared.ports import ClockPort
from src.shared.schemas import ExchangedToken

_CacheKey = tuple[str, str, str, str, str]


class TokenExchangeCache:
    """Short-lived downstream token cache with single-flight misses, eviction, and safety margin."""

    def __init__(
        self,
        *,
        scopes_config: Mapping[str, OidcScopeConfig],
        safety_margin_seconds: int,
        clock: ClockPort,
        max_entries: int = 1024,
    ) -> None:
        if safety_margin_seconds < 0:
            raise ValueError("safety_margin_seconds must be >= 0")
        if max_entries < 1:
            raise ValueError("max_entries must be >= 1")
        self._scopes_config = dict(scopes_config)
        self._safety_margin = timedelta(seconds=safety_margin_seconds)
        self._clock = clock
        self._max_entries = int(max_entries)
        self._entries: dict[_CacheKey, ExchangedToken] = {}
        self._inflight: dict[_CacheKey, asyncio.Future[ExchangedToken]] = {}

    @classmethod
    def from_config(cls, cfg: AppConfig, *, clock: ClockPort) -> TokenExchangeCache:
        """Construct TokenExchangeCache strictly from validated AppConfig."""
        return cls(
            scopes_config=cfg.active_scopes(),
            safety_margin_seconds=cfg.oidc.cache_safety_margin_seconds,
            clock=clock,
            max_entries=cfg.oidc.token_cache_max_entries,
        )

    def is_cacheable(self, scope: str) -> bool:
        """Return True iff every operation scope in `scope` is explicitly marked cacheable."""
        tokens = [tok for tok in scope.split() if not tok.startswith("aud-")]
        if not tokens:
            return False
        for tok in tokens:
            sc_cfg = self._scopes_config.get(tok)
            if sc_cfg is None or not sc_cfg.cacheable:
                return False
        return True

    def _prune(self, now: datetime) -> None:
        expired = [
            k for k, v in self._entries.items() if (v.expires_at - self._safety_margin) <= now
        ]
        for k in expired:
            del self._entries[k]
        while len(self._entries) > self._max_entries:
            oldest_key = min(self._entries, key=lambda k: self._entries[k].expires_at)
            del self._entries[oldest_key]

    async def get_or_exchange(
        self,
        *,
        sub: str,
        sid: str | None,
        azp: str,
        audience: str,
        scope: str,
        fetcher: Callable[[], Awaitable[ExchangedToken]],
    ) -> ExchangedToken:
        """Return cached token if valid for safety margin; coalesce concurrent misses per key."""
        normalized_scope = " ".join(sorted(scope.split()))
        if not self.is_cacheable(normalized_scope):
            return await fetcher()

        key: _CacheKey = (sub, sid or "", azp, audience, normalized_scope)
        now = self._clock.now()
        cached = self._entries.get(key)
        if cached is not None and (cached.expires_at - self._safety_margin) > now:
            return cached

        inflight = self._inflight.get(key)
        if inflight is not None:
            return await asyncio.shield(inflight)

        loop = asyncio.get_running_loop()
        fut: asyncio.Future[ExchangedToken] = loop.create_future()
        self._inflight[key] = fut
        try:
            fresh = await fetcher()
            insert_now = self._clock.now()
            self._prune(insert_now)
            if (fresh.expires_at - self._safety_margin) > insert_now:
                if len(self._entries) >= self._max_entries and key not in self._entries:
                    oldest_key = min(self._entries, key=lambda k: self._entries[k].expires_at)
                    del self._entries[oldest_key]
                self._entries[key] = fresh
            if not fut.done():
                fut.set_result(fresh)
            return fresh
        except BaseException as exc:
            if not fut.done():
                fut.set_exception(exc)
                # Retrieve exception when no concurrent shield waiter consumed it so asyncio never warns.
                fut.add_done_callback(lambda f: None if f.cancelled() else f.exception())
            raise
        finally:
            self._inflight.pop(key, None)

    def clear(self) -> None:
        self._entries.clear()
