"""FastAPI application entrypoint and OpenBao lifecycle wiring for tickets-api."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI

from src.shared.audit_client import AsyncpgAuditPool, AuditClient
from src.shared.config import AppConfig, load_config
from src.shared.db_pool import HotSwappableAsyncpgPool
from src.shared.errors import DependencyUnavailable
from src.shared.jwt_auth import JwtAuthAdapter
from src.shared.openbao_client import OpenBaoClient
from src.shared.ports import (
    AuditRepositoryPort,
    ClockPort,
    IdentityProviderPort,
    SecretsPort,
    SystemClock,
    TicketRepositoryPort,
)
from src.shared.service_runtime import (
    LazyHmacKeyProvider,
    register_service_error_handler,
    startup_openbao_from_config,
)
from src.tickets_api.repository import PostgresTicketRepository
from src.tickets_api.routes import build_tickets_router
from src.tickets_api.service import TicketService

log = logging.getLogger(__name__)


class _RuntimeState:
    def __init__(
        self,
        *,
        cfg: AppConfig,
        clock: ClockPort,
        idp: IdentityProviderPort | None = None,
        secrets: SecretsPort | None = None,
        repo: TicketRepositoryPort | None = None,
        audit: AuditRepositoryPort | None = None,
        hmac_key_provider: Callable[[], Awaitable[bytes]] | None = None,
        health_check: Callable[[], bool] | None = None,
    ) -> None:
        self.cfg = cfg
        self.clock = clock
        self.idp = idp
        self.secrets = secrets
        self.repo = repo
        self.audit = audit
        self.hmac_key_provider = hmac_key_provider
        self.health_check = health_check
        self.service: TicketService | None = None
        self.openbao_client: OpenBaoClient | None = None
        self.tickets_pool: HotSwappableAsyncpgPool | None = None
        self.audit_pool: AsyncpgAuditPool | None = None


def create_app(
    *,
    cfg: AppConfig | None = None,
    clock: ClockPort | None = None,
    idp: IdentityProviderPort | None = None,
    secrets: SecretsPort | None = None,
    repo: TicketRepositoryPort | None = None,
    audit: AuditRepositoryPort | None = None,
    hmac_key_provider: Callable[[], Awaitable[bytes]] | None = None,
    health_check: Callable[[], bool] | None = None,
) -> FastAPI:
    """Build the tickets-api FastAPI app with optional test-double dependencies."""
    resolved_cfg = cfg if cfg is not None else load_config()
    resolved_clock = clock if clock is not None else SystemClock()
    state = _RuntimeState(
        cfg=resolved_cfg,
        clock=resolved_clock,
        idp=idp,
        secrets=secrets,
        repo=repo,
        audit=audit,
        hmac_key_provider=hmac_key_provider,
        health_check=health_check,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        owns_runtime = (
            state.idp is None
            or state.secrets is None
            or state.repo is None
            or state.audit is None
        )
        if owns_runtime:
            bao = await startup_openbao_from_config(resolved_cfg, resolved_clock)
            state.openbao_client = bao
            state.secrets = bao

            tickets_role = resolved_cfg.openbao.db_roles.tickets_api
            audit_role = resolved_cfg.openbao.db_roles.audit_writer_tickets

            t_pool = HotSwappableAsyncpgPool.from_config(
                resolved_cfg,
                database=resolved_cfg.services.postgres.databases.tickets,
                lease_refresher=lambda: bao.get_db_credentials(tickets_role),
            )
            a_pool = AsyncpgAuditPool.from_config(
                resolved_cfg,
                lease_refresher=lambda: bao.get_db_credentials(audit_role),
            )

            bao.set_db_lease_change_callback(t_pool.swap_lease, role=tickets_role)
            bao.set_db_lease_change_callback(a_pool.swap_lease, role=audit_role)

            await bao.get_db_credentials(tickets_role)
            await bao.get_db_credentials(audit_role)

            state.tickets_pool = t_pool
            state.audit_pool = a_pool

            pg_repo = PostgresTicketRepository(
                pool=t_pool, cfg=resolved_cfg, clock=resolved_clock
            )
            await pg_repo.seed_if_empty()
            state.repo = pg_repo
            state.audit = AuditClient(writer_pool=a_pool)
            state.idp = JwtAuthAdapter.from_config(resolved_cfg, clock=resolved_clock)

            if state.hmac_key_provider is None:
                state.hmac_key_provider = LazyHmacKeyProvider(lambda: bao)

        if (
            state.repo is None
            or state.audit is None
            or state.secrets is None
            or state.hmac_key_provider is None
        ):
            raise RuntimeError("tickets-api startup failed: required dependencies missing")

        state.service = TicketService(
            cfg=resolved_cfg,
            repo=state.repo,
            audit=state.audit,
            secrets=state.secrets,
            clock=resolved_clock,
            hmac_key_provider=state.hmac_key_provider,
        )
        prune_task: asyncio.Task[None] | None = None
        if owns_runtime and state.repo is not None:
            repo_ref = state.repo
            prune_interval = float(resolved_cfg.idempotency.prune_interval_seconds)
            retention = resolved_cfg.idempotency.retention_seconds
            in_progress_timeout = resolved_cfg.idempotency.in_progress_timeout_seconds

            async def _prune_loop() -> None:
                while True:
                    await asyncio.sleep(prune_interval)
                    try:
                        deleted = await repo_ref.prune_expired_idempotency_keys(
                            now=resolved_clock.now(),
                            retention_seconds=retention,
                            in_progress_timeout_seconds=in_progress_timeout,
                        )
                        if deleted > 0:
                            log.info("Pruned %d expired idempotency key(s)", deleted)
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        log.exception("Failed pruning expired idempotency keys")

            prune_task = asyncio.create_task(_prune_loop(), name="idempotency-prune-loop")
        try:
            yield
        finally:
            if prune_task is not None:
                prune_task.cancel()
                with suppress(asyncio.CancelledError):
                    await prune_task
            if state.idp is not None and hasattr(state.idp, "aclose"):
                await state.idp.aclose()
            if state.tickets_pool is not None:
                await state.tickets_pool.close()
            if state.audit_pool is not None:
                await state.audit_pool.close()
            if state.openbao_client is not None:
                await state.openbao_client.aclose()

    app = FastAPI(title="tickets-api", lifespan=lifespan)
    register_service_error_handler(app)

    def _get_service() -> TicketService:
        if state.service is None:
            raise DependencyUnavailable("tickets-api service not initialized")
        return state.service

    def _get_idp() -> IdentityProviderPort:
        if state.idp is None:
            raise DependencyUnavailable("tickets-api IdP not initialized")
        return state.idp

    def _is_healthy() -> bool:
        if state.health_check is not None:
            return state.health_check()
        if state.openbao_client is not None:
            return state.openbao_client.healthy
        return state.service is not None

    app.include_router(
        build_tickets_router(
            cfg=resolved_cfg,
            get_service=_get_service,
            get_idp=_get_idp,
            is_healthy=_is_healthy,
        )
    )
    return app
