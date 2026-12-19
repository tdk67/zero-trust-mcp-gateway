"""Dynamic-lease SQLAlchemy engine builder for DBOS (`run_migrations=False`)."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from typing import Any

import httpx
import psycopg
import sqlalchemy as sa
from dbos import DBOSConfig

from src.shared.config import AppConfig
from src.shared.errors import SecretsUnavailable
from src.shared.openbao_client import OpenBaoClient
from src.shared.schemas import DbLease

log = logging.getLogger(__name__)


class DynamicDbCredentialProvider:
    """Thread-safe dynamic Postgres lease holder with auth-failure refresh (Spike 0E E3)."""

    def __init__(
        self,
        *,
        host: str,
        port: int,
        database: str,
        sslmode: str,
        connect_timeout_seconds: int,
        refresh_fn: Callable[[], DbLease],
        connect_fn: Callable[..., Any] | None = None,
    ) -> None:
        self._host = host
        self._port = port
        self._database = database
        self._sslmode = sslmode
        self._connect_timeout = connect_timeout_seconds
        self._refresh_fn = refresh_fn
        self._connect_fn = connect_fn if connect_fn is not None else psycopg.connect
        self._lock = threading.Lock()
        self._current_lease: DbLease | None = None

    @classmethod
    def from_config(
        cls,
        cfg: AppConfig,
        *,
        refresh_fn: Callable[[], DbLease],
        connect_fn: Callable[..., Any] | None = None,
    ) -> DynamicDbCredentialProvider:
        pg = cfg.services.postgres
        return cls(
            host=pg.host,
            port=pg.port,
            database=pg.databases.scheduler,
            sslmode=pg.sslmode,
            connect_timeout_seconds=cfg.timeouts.http_seconds,
            refresh_fn=refresh_fn,
            connect_fn=connect_fn,
        )

    def current_lease(self) -> DbLease | None:
        with self._lock:
            return self._current_lease

    def update_lease(self, lease: DbLease) -> None:
        """Accept a rotated lease (e.g. from OpenBaoClient lease-change callback)."""
        with self._lock:
            self._current_lease = lease

    def refresh_lease(self) -> DbLease:
        """Fetch and store a fresh dynamic DB lease via the configured refresher."""
        lease = self._refresh_fn()
        self.update_lease(lease)
        return lease

    def connect(self) -> Any:
        """Open a psycopg connection using the cached lease, retrying once on auth/conn failure."""
        for attempt in range(2):
            lease = self.current_lease()
            if lease is None or attempt > 0:
                lease = self.refresh_lease()
            try:
                return self._connect_fn(
                    host=self._host,
                    port=self._port,
                    dbname=self._database,
                    user=lease.username,
                    password=lease.password,
                    sslmode=self._sslmode,
                    connect_timeout=self._connect_timeout,
                )
            except psycopg.OperationalError as exc:
                if attempt == 1:
                    raise
                log.warning(
                    "Scheduler DB connect failed (%s); refreshing dynamic OpenBao lease",
                    type(exc).__name__,
                )
        raise RuntimeError("unreachable")


def build_sync_openbao_db_refresher(
    cfg: AppConfig, bao: OpenBaoClient, role: str
) -> Callable[[], DbLease]:
    """Build a deadlock-free synchronous OpenBao DB lease refresher (never awaits event loop)."""
    base_url = cfg.openbao.url.rstrip("/")
    db_mount = cfg.openbao.database_mount.strip("/")
    timeout = float(cfg.timeouts.http_seconds)
    endpoint = f"{base_url}/v1/{db_mount}/creds/{role}"

    def _refresh() -> DbLease:
        token = bao.current_token_snapshot()
        if not token:
            raise SecretsUnavailable(
                "OpenBao token unavailable for synchronous DB lease refresh",
                log_context={"role": role},
            )
        try:
            resp = httpx.get(
                endpoint,
                headers={"X-Vault-Token": token},
                timeout=timeout,
            )
        except httpx.HTTPError as exc:
            raise SecretsUnavailable(
                f"OpenBao DB lease refresh request failed: {exc}",
                log_context={"role": role},
            ) from exc
        if resp.status_code != 200:
            raise SecretsUnavailable(
                f"OpenBao DB lease refresh returned HTTP {resp.status_code}",
                log_context={"role": role, "status_code": resp.status_code},
            )
        body = resp.json()
        data = body.get("data") if isinstance(body, dict) else None
        lease_id = body.get("lease_id") if isinstance(body, dict) else None
        lease_duration = body.get("lease_duration") if isinstance(body, dict) else None
        if (
            not isinstance(data, dict)
            or not isinstance(data.get("username"), str)
            or not isinstance(data.get("password"), str)
            or not isinstance(lease_id, str)
            or not isinstance(lease_duration, (int, float))
        ):
            raise SecretsUnavailable(
                "OpenBao DB lease response missing required fields",
                log_context={"role": role},
            )
        return DbLease(
            lease_id=lease_id,
            username=data["username"],
            password=data["password"],
            ttl_seconds=int(lease_duration),
        )

    return _refresh


def build_dbos_engine(
    credential_provider: DynamicDbCredentialProvider,
    *,
    pool_size: int,
    max_overflow: int = 2,
) -> sa.Engine:
    """Create a SQLAlchemy Engine for DBOS backed by rotating OpenBao DB lease credentials."""
    if pool_size < 1:
        raise ValueError("pool_size must be >= 1")
    engine = sa.create_engine(
        "postgresql+psycopg://",
        pool_pre_ping=True,
        pool_size=pool_size,
        max_overflow=max_overflow,
    )

    @sa.event.listens_for(engine, "do_connect")
    def _do_connect(_dialect: Any, _rec: Any, _cargs: Any, _cparams: Any) -> Any:
        return credential_provider.connect()

    return engine


def build_dbos_config(
    cfg: AppConfig,
    engine: sa.Engine,
    *,
    app_name: str = "agent-scheduler",
    executor_id: str = "agent-scheduler-1",
    system_schema: str = "dbos",
) -> DBOSConfig:
    """Build strict DBOSConfig using a pre-migrated system schema (`run_migrations=False`)."""
    return {
        "name": app_name,
        "executor_id": executor_id,
        "dbos_system_schema": system_schema,
        "run_migrations": False,
        "system_database_engine": engine,
        "scheduler_polling_interval_sec": float(cfg.scheduler.dispatcher_poll_seconds),
    }


def check_engine_ready(engine: sa.Engine) -> bool:
    """Run a lightweight connectivity check against the scheduler database."""
    try:
        with engine.connect() as conn:
            conn.execute(sa.text("SELECT 1"))
        return True
    except Exception:
        log.exception("Scheduler DB readiness check failed")
        return False
