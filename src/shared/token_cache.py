"""Per-(sub, sid, azp, audience, scope) token-exchange cache honoring cacheable=false."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping
from datetime import timedelta

from src.shared.config import AppConfig, OidcScopeConfig
from src.shared.ports import ClockPort
from src.shared.schemas import ExchangedToken

_CacheKey = tuple[str, str, str, str, str]


class TokenExchangeCache:
    """Short-lived downstream token cache with strict safety margin and non-cacheable bypass."""

    def __init__(
        self,
        *,
        scopes_config: Mapping[str, OidcScopeConfig],
        safety_margin_seconds: int,
        clock: ClockPort,
    ) -> None:
        if safety_margin_seconds < 0:
            raise ValueError("safety_margin_seconds must be >= 0")
        self._scopes_config = dict(scopes_config)
        self._safety_margin = timedelta(seconds=safety_margin_seconds)
        self._clock = clock
        self._entries: dict[_CacheKey, ExchangedToken] = {}
        self._lock = asyncio.Lock()

    @classmethod
    def from_config(cls, cfg: AppConfig, *, clock: ClockPort) -> TokenExchangeCache:
        """Construct TokenExchangeCache strictly from validated AppConfig."""
        return cls(
            scopes_config=cfg.active_scopes(),
            safety_margin_seconds=cfg.oidc.cache_safety_margin_seconds,
            clock=clock,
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
        """Return cached token if valid for safety margin, otherwise invoke `fetcher`."""
        normalized_scope = " ".join(sorted(scope.split()))
        if not self.is_cacheable(normalized_scope):
            return await fetcher()

        key: _CacheKey = (sub, sid or "", azp, audience, normalized_scope)
        now = self._clock.now()
        cached = self._entries.get(key)
        if cached is not None and (cached.expires_at - self._safety_margin) > now:
            return cached

        async with self._lock:
            now = self._clock.now()
            cached = self._entries.get(key)
            if cached is not None and (cached.expires_at - self._safety_margin) > now:
                return cached
            fresh = await fetcher()
            if (fresh.expires_at - self._safety_margin) > now:
                self._entries[key] = fresh
            return fresh

    def clear(self) -> None:
        self._entries.clear()
