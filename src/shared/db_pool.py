"""Hot-swappable asyncpg connection pool with serialized lease-refresh on revocation."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

import asyncpg

from src.shared.config import AppConfig
from src.shared.errors import SecretsUnavailable
from src.shared.schemas import DbLease

log = logging.getLogger(__name__)

_SSLMODE_TO_ASYNCPG: dict[str, bool | str] = {
    "disable": False,
    "allow": "allow",
    "prefer": "prefer",
    "require": "require",
    "verify-ca": "verify-ca",
    "verify-full": "verify-full",
}

_TRANSIENT_DB_ERRORS: tuple[type[BaseException], ...] = (
    asyncpg.AdminShutdownError,
    asyncpg.InvalidPasswordError,
    asyncpg.InvalidAuthorizationSpecificationError,
    asyncpg.ConnectionDoesNotExistError,
    asyncpg.CannotConnectNowError,
    asyncpg.ConnectionFailureError,
    OSError,
)


class HotSwappableAsyncpgPool:
    """Thread/task-safe asyncpg pool wrapper supporting dynamic OpenBao lease swaps."""

    def __init__(
        self,
        *,
        host: str,
        port: int,
        database: str,
        sslmode: str,
        max_inactive_connection_lifetime: float,
        min_size: int = 1,
        max_size: int = 10,
        lease_refresher: Callable[[], Awaitable[DbLease]] | None = None,
    ) -> None:
        if sslmode not in _SSLMODE_TO_ASYNCPG:
            raise ValueError(f"Unsupported PostgreSQL sslmode: {sslmode!r}")
        if max_inactive_connection_lifetime <= 0:
            raise ValueError("max_inactive_connection_lifetime must be > 0")
        self._host = host
        self._port = port
        self._database = database
        self._ssl: bool | str = _SSLMODE_TO_ASYNCPG[sslmode]
        self._max_inactive = float(max_inactive_connection_lifetime)
        self._min_size = min_size
        self._max_size = max_size
        self._lease_refresher = lease_refresher
        self._pool: asyncpg.Pool | None = None
        self._swap_lock = asyncio.Lock()
        self._refresh_lock = asyncio.Lock()

    @classmethod
    def from_config(
        cls,
        cfg: AppConfig,
        *,
        database: str,
        min_size: int = 1,
        max_size: int = 10,
        lease_refresher: Callable[[], Awaitable[DbLease]] | None = None,
    ) -> HotSwappableAsyncpgPool:
        """Construct HotSwappableAsyncpgPool strictly from validated AppConfig."""
        pg = cfg.services.postgres
        return cls(
            host=pg.host,
            port=pg.port,
            database=database,
            sslmode=pg.sslmode,
            max_inactive_connection_lifetime=float(cfg.openbao.db_pool_max_lifetime_seconds),
            min_size=min_size,
            max_size=max_size,
            lease_refresher=lease_refresher,
        )

    def set_lease_refresher(self, refresher: Callable[[], Awaitable[DbLease]] | None) -> None:
        self._lease_refresher = refresher

    async def swap_lease(self, lease: DbLease) -> None:
        """Create a fresh pool from a dynamic DbLease and retire the prior pool."""
        new_pool = await asyncpg.create_pool(
            host=self._host,
            port=self._port,
            user=lease.username,
            password=lease.password,
            database=self._database,
            ssl=self._ssl,
            min_size=self._min_size,
            max_size=self._max_size,
            max_inactive_connection_lifetime=self._max_inactive,
        )
        async with self._swap_lock:
            old_pool = self._pool
            self._pool = new_pool
        if old_pool is not None:
            try:
                await asyncio.wait_for(old_pool.close(), timeout=5.0)
            except TimeoutError:
                old_pool.terminate()

    async def close(self) -> None:
        async with self._swap_lock:
            pool = self._pool
            self._pool = None
        if pool is not None:
            try:
                await asyncio.wait_for(pool.close(), timeout=5.0)
            except TimeoutError:
                pool.terminate()

    async def _ensure_pool(self) -> asyncpg.Pool:
        if self._pool is not None:
            return self._pool
        if self._lease_refresher is None:
            raise SecretsUnavailable(
                "Database pool is not initialized",
                log_context={"database": self._database},
            )
        await self._refresh_once(previous_pool=None)
        if self._pool is None:
            raise SecretsUnavailable(
                "Database pool initialization failed",
                log_context={"database": self._database},
            )
        return self._pool

    async def _refresh_once(self, previous_pool: asyncpg.Pool | None) -> asyncpg.Pool:
        if self._lease_refresher is None:
            raise SecretsUnavailable(
                "Database lease refresh is unavailable",
                log_context={"database": self._database},
            )
        async with self._refresh_lock:
            if self._pool is not None and self._pool is not previous_pool:
                return self._pool
            lease = await self._lease_refresher()
            if self._pool is None or self._pool is previous_pool:
                await self.swap_lease(lease)
            assert self._pool is not None
            return self._pool

    async def _run_with_recovery(self, fn: Callable[[asyncpg.Pool], Awaitable[Any]]) -> Any:
        pool = await self._ensure_pool()
        try:
            return await fn(pool)
        except _TRANSIENT_DB_ERRORS as exc:
            if self._lease_refresher is None:
                raise
            log.warning(
                "DB pool %s hit %s; refreshing dynamic OpenBao lease",
                self._database,
                type(exc).__name__,
            )
            fresh_pool = await self._refresh_once(previous_pool=pool)
            return await fn(fresh_pool)

    async def execute(self, query: str, *args: Any) -> str:
        return await self._run_with_recovery(lambda pool: pool.execute(query, *args))

    async def fetch(self, query: str, *args: Any) -> list[Mapping[str, Any]]:
        rows = await self._run_with_recovery(lambda pool: pool.fetch(query, *args))
        return [dict(r) for r in rows]

    async def fetchrow(self, query: str, *args: Any) -> Mapping[str, Any] | None:
        row = await self._run_with_recovery(lambda pool: pool.fetchrow(query, *args))
        return dict(row) if row is not None else None

    async def fetchval(self, query: str, *args: Any) -> Any:
        return await self._run_with_recovery(lambda pool: pool.fetchval(query, *args))

    async def run_in_transaction(self, fn: Callable[[asyncpg.Connection], Awaitable[Any]]) -> Any:
        async def _op(pool: asyncpg.Pool) -> Any:
            async with pool.acquire() as conn:
                async with conn.transaction():
                    return await fn(conn)

        return await self._run_with_recovery(_op)
