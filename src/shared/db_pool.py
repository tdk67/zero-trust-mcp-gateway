"""Hot-swappable asyncpg connection pool with serialized lease-refresh on revocation."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

import asyncpg

from src.shared.config import AppConfig
from src.shared.errors import SecretsUnavailable, ServiceError
from src.shared.schemas import DbLease

log = logging.getLogger(__name__)

SSLMODE_TO_ASYNCPG: dict[str, bool | str] = {
    "disable": False,
    "allow": "allow",
    "prefer": "prefer",
    "require": "require",
    "verify-ca": "verify-ca",
    "verify-full": "verify-full",
}

_PRE_SEND_DB_ERRORS: tuple[type[BaseException], ...] = (
    asyncpg.InvalidPasswordError,
    asyncpg.InvalidAuthorizationSpecificationError,
    asyncpg.CannotConnectNowError,
)

_CONNECTION_DROP_ERRORS: tuple[type[BaseException], ...] = (
    asyncpg.AdminShutdownError,
    asyncpg.ConnectionDoesNotExistError,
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
        close_timeout_seconds: float = 5.0,
        lease_refresher: Callable[[], Awaitable[DbLease]] | None = None,
        unavailable_error_cls: type[ServiceError] = SecretsUnavailable,
    ) -> None:
        if sslmode not in SSLMODE_TO_ASYNCPG:
            raise ValueError(f"Unsupported PostgreSQL sslmode: {sslmode!r}")
        if max_inactive_connection_lifetime <= 0:
            raise ValueError("max_inactive_connection_lifetime must be > 0")
        if close_timeout_seconds <= 0:
            raise ValueError("close_timeout_seconds must be > 0")
        self._host = host
        self._port = port
        self._database = database
        self._ssl: bool | str = SSLMODE_TO_ASYNCPG[sslmode]
        self._max_inactive = float(max_inactive_connection_lifetime)
        self._min_size = min_size
        self._max_size = max_size
        self._close_timeout = float(close_timeout_seconds)
        self._lease_refresher = lease_refresher
        self._unavailable_error_cls = unavailable_error_cls
        self._pool: asyncpg.Pool | None = None
        self._swap_lock = asyncio.Lock()
        self._refresh_lock = asyncio.Lock()

    @classmethod
    def from_config(
        cls,
        cfg: AppConfig,
        *,
        database: str,
        min_size: int | None = None,
        max_size: int | None = None,
        for_audit: bool = False,
        lease_refresher: Callable[[], Awaitable[DbLease]] | None = None,
        unavailable_error_cls: type[ServiceError] = SecretsUnavailable,
    ) -> HotSwappableAsyncpgPool:
        """Construct HotSwappableAsyncpgPool strictly from validated AppConfig."""
        pg = cfg.services.postgres
        resolved_min = cfg.openbao.db_pool_min_size if min_size is None else min_size
        default_max = (
            cfg.openbao.db_pool_audit_max_size if for_audit else cfg.openbao.db_pool_max_size
        )
        resolved_max = default_max if max_size is None else max_size
        return cls(
            host=pg.host,
            port=pg.port,
            database=database,
            sslmode=pg.sslmode,
            # Idle lifetime cap; hard credential expiry/rotation is enforced by OpenBao lease rotation.
            max_inactive_connection_lifetime=float(cfg.openbao.db_pool_max_lifetime_seconds),
            min_size=resolved_min,
            max_size=resolved_max,
            close_timeout_seconds=cfg.openbao.db_pool_close_timeout_seconds,
            lease_refresher=lease_refresher,
            unavailable_error_cls=unavailable_error_cls,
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
                await asyncio.wait_for(old_pool.close(), timeout=self._close_timeout)
            except TimeoutError:
                old_pool.terminate()

    async def close(self) -> None:
        async with self._swap_lock:
            pool = self._pool
            self._pool = None
        if pool is not None:
            try:
                await asyncio.wait_for(pool.close(), timeout=self._close_timeout)
            except TimeoutError:
                pool.terminate()

    def _raise_unavailable(self, msg: str) -> None:
        raise self._unavailable_error_cls(msg, log_context={"database": self._database})

    async def _ensure_pool(self) -> asyncpg.Pool:
        if self._pool is not None:
            return self._pool
        if self._lease_refresher is None:
            self._raise_unavailable("Database pool is not initialized")
        await self._refresh_once(previous_pool=None)
        if self._pool is None:
            self._raise_unavailable("Database pool initialization failed")
        pool = self._pool
        if pool is None:
            self._raise_unavailable("Database pool initialization failed")
            raise RuntimeError("unreachable")
        return pool

    async def _refresh_once(self, previous_pool: asyncpg.Pool | None) -> asyncpg.Pool:
        if self._lease_refresher is None:
            self._raise_unavailable("Database lease refresh is unavailable")
        refresher = self._lease_refresher
        if refresher is None:
            raise RuntimeError("Database lease refresher is None")
        async with self._refresh_lock:
            if self._pool is not None and self._pool is not previous_pool:
                return self._pool
            lease = await refresher()
            if self._pool is None or self._pool is previous_pool:
                await self.swap_lease(lease)
            if self._pool is None:
                self._raise_unavailable("Database pool swap produced no active pool")
                raise RuntimeError("unreachable")
            return self._pool

    async def _run_with_recovery(
        self,
        fn: Callable[[asyncpg.Pool], Awaitable[Any]],
        *,
        idempotent: bool,
    ) -> Any:
        pool = await self._ensure_pool()
        try:
            return await fn(pool)
        except _PRE_SEND_DB_ERRORS as exc:
            if self._lease_refresher is None:
                raise
            log.warning(
                "DB pool %s hit pre-send error %s; refreshing dynamic OpenBao lease",
                self._database,
                type(exc).__name__,
            )
            fresh_pool = await self._refresh_once(previous_pool=pool)
            return await fn(fresh_pool)
        except _CONNECTION_DROP_ERRORS as exc:
            if self._lease_refresher is None:
                raise
            log.warning(
                "DB pool %s hit connection error %s (idempotent=%s); refreshing dynamic OpenBao lease",
                self._database,
                type(exc).__name__,
                idempotent,
            )
            fresh_pool = await self._refresh_once(previous_pool=pool)
            if not idempotent:
                raise
            return await fn(fresh_pool)

    async def execute(self, query: str, *args: Any, idempotent: bool = False) -> str:
        return await self._run_with_recovery(
            lambda pool: pool.execute(query, *args),
            idempotent=idempotent,
        )

    async def fetch(self, query: str, *args: Any, idempotent: bool = False) -> list[Mapping[str, Any]]:
        rows = await self._run_with_recovery(
            lambda pool: pool.fetch(query, *args),
            idempotent=idempotent,
        )
        return [dict(r) for r in rows]

    async def fetchrow(
        self, query: str, *args: Any, idempotent: bool = False
    ) -> Mapping[str, Any] | None:
        row = await self._run_with_recovery(
            lambda pool: pool.fetchrow(query, *args),
            idempotent=idempotent,
        )
        return dict(row) if row is not None else None

    async def fetchval(self, query: str, *args: Any, idempotent: bool = False) -> Any:
        return await self._run_with_recovery(
            lambda pool: pool.fetchval(query, *args),
            idempotent=idempotent,
        )

    async def run_in_transaction(
        self,
        fn: Callable[[asyncpg.Connection], Awaitable[Any]],
        *,
        idempotent: bool = False,
    ) -> Any:
        pool = await self._ensure_pool()
        try:
            conn_ctx = pool.acquire()
            conn = await conn_ctx.__aenter__()
        except (*_PRE_SEND_DB_ERRORS, *_CONNECTION_DROP_ERRORS) as exc:
            if self._lease_refresher is None:
                raise
            log.warning(
                "DB pool %s acquire hit %s; refreshing dynamic OpenBao lease and retrying",
                self._database,
                type(exc).__name__,
            )
            fresh_pool = await self._refresh_once(previous_pool=pool)
            async with fresh_pool.acquire() as fresh_conn:
                async with fresh_conn.transaction():
                    return await fn(fresh_conn)

        exc_info: tuple[Any, Any, Any] = (None, None, None)
        try:
            async with conn.transaction():
                return await fn(conn)
        except _PRE_SEND_DB_ERRORS as exc:
            if self._lease_refresher is None:
                exc_info = (type(exc), exc, exc.__traceback__)
                raise
            log.warning(
                "DB pool %s tx hit pre-send error %s; refreshing dynamic OpenBao lease",
                self._database,
                type(exc).__name__,
            )
            fresh_pool = await self._refresh_once(previous_pool=pool)
            async with fresh_pool.acquire() as fresh_conn:
                async with fresh_conn.transaction():
                    return await fn(fresh_conn)
        except _CONNECTION_DROP_ERRORS as exc:
            if self._lease_refresher is None:
                exc_info = (type(exc), exc, exc.__traceback__)
                raise
            log.warning(
                "DB pool %s tx hit connection drop %s (idempotent=%s); refreshing lease",
                self._database,
                type(exc).__name__,
                idempotent,
            )
            fresh_pool = await self._refresh_once(previous_pool=pool)
            if not idempotent:
                exc_info = (type(exc), exc, exc.__traceback__)
                raise
            async with fresh_pool.acquire() as fresh_conn:
                async with fresh_conn.transaction():
                    return await fn(fresh_conn)
        except BaseException as exc:
            exc_info = (type(exc), exc, exc.__traceback__)
            raise
        finally:
            await conn_ctx.__aexit__(*exc_info)
