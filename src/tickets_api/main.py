"""FastAPI application entrypoint and OpenBao lifecycle wiring for tickets-api."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from src.shared.audit_client import (
    AsyncpgAuditPool,
    AuditClient,
    sanitize_correlation_id,
)
from src.shared.config import AppConfig, load_config
from src.shared.db_pool import HotSwappableAsyncpgPool
from src.shared.errors import DependencyUnavailable, ServiceError, service_error_to_http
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
from src.tickets_api.repository import PostgresTicketRepository
from src.tickets_api.routes import build_tickets_router
from src.tickets_api.service import TicketService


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
        gateway_reset_cb: Callable[[str, str], Awaitable[None]] | None = None,
        health_check: Callable[[], bool] | None = None,
    ) -> None:
        self.cfg = cfg
        self.clock = clock
        self.idp = idp
        self.secrets = secrets
        self.repo = repo
        self.audit = audit
        self.hmac_key_provider = hmac_key_provider
        self.gateway_reset_cb = gateway_reset_cb
        self.health_check = health_check
        self.service: TicketService | None = None
        self.openbao_client: OpenBaoClient | None = None
        self.tickets_pool: HotSwappableAsyncpgPool | None = None
        self.audit_pool: AsyncpgAuditPool | None = None
        self.http_client: httpx.AsyncClient | None = None
        self._hmac_key: bytes | None = None
        self._hmac_lock = asyncio.Lock()


def create_app(
    *,
    cfg: AppConfig | None = None,
    clock: ClockPort | None = None,
    idp: IdentityProviderPort | None = None,
    secrets: SecretsPort | None = None,
    repo: TicketRepositoryPort | None = None,
    audit: AuditRepositoryPort | None = None,
    hmac_key_provider: Callable[[], Awaitable[bytes]] | None = None,
    gateway_reset_cb: Callable[[str, str], Awaitable[None]] | None = None,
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
        gateway_reset_cb=gateway_reset_cb,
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
            bao = OpenBaoClient.from_config(resolved_cfg, clock=resolved_clock)
            approle_path = Path(resolved_cfg.openbao.secrets_dir) / "approle.json"
            await bao.startup_from_file(approle_path, start_background_tasks=True)
            state.openbao_client = bao
            state.secrets = bao

            tickets_role = resolved_cfg.openbao.db_roles.tickets_api
            audit_role = resolved_cfg.openbao.db_roles.audit_writer_tickets

            t_pool = HotSwappableAsyncpgPool.from_config(
                resolved_cfg,
                database=resolved_cfg.services.postgres.databases.tickets,
                lease_refresher=lambda: bao.get_db_credentials(tickets_role),
            )
            a_pool = AsyncpgAuditPool.from_config(resolved_cfg)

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
            state.http_client = httpx.AsyncClient(
                timeout=float(resolved_cfg.timeouts.http_seconds)
            )

            async def _get_hmac() -> bytes:
                if state._hmac_key is not None:
                    return state._hmac_key
                async with state._hmac_lock:
                    if state._hmac_key is None:
                        state._hmac_key = await bao.get_audit_hmac_key()
                    return state._hmac_key

            async def _notify_gateway_reset(bearer_token: str, correlation_id: str) -> None:
                assert state.http_client is not None
                gw = resolved_cfg.services.mcp_gateway
                url = f"http://{gw.host}:{gw.port}/api/v1/admin/reset"
                resp = await state.http_client.post(
                    url,
                    headers={
                        "Authorization": f"Bearer {bearer_token}",
                        "X-Correlation-Id": correlation_id,
                    },
                )
                if resp.status_code != 200:
                    raise DependencyUnavailable(
                        f"mcp-gateway reset returned HTTP {resp.status_code}",
                        code="GATEWAY_RESET_FAILED",
                        public_message="Failed to reset MCP gateway state.",
                    )

            state.hmac_key_provider = state.hmac_key_provider or _get_hmac
            state.gateway_reset_cb = state.gateway_reset_cb or _notify_gateway_reset

        assert state.repo is not None
        assert state.audit is not None
        assert state.secrets is not None
        assert state.hmac_key_provider is not None

        state.service = TicketService(
            cfg=resolved_cfg,
            repo=state.repo,
            audit=state.audit,
            secrets=state.secrets,
            clock=resolved_clock,
            hmac_key_provider=state.hmac_key_provider,
            gateway_reset_cb=state.gateway_reset_cb,
        )
        try:
            yield
        finally:
            if state.http_client is not None:
                await state.http_client.aclose()
            if state.idp is not None and hasattr(state.idp, "aclose"):
                await state.idp.aclose()
            if state.tickets_pool is not None:
                await state.tickets_pool.close()
            if state.audit_pool is not None:
                await state.audit_pool.close()
            if state.openbao_client is not None:
                await state.openbao_client.aclose()

    app = FastAPI(title="tickets-api", lifespan=lifespan)

    @app.exception_handler(ServiceError)
    async def _handle_service_error(request: Request, exc: ServiceError) -> JSONResponse:
        corr_id = sanitize_correlation_id(request.headers.get("X-Correlation-Id"))
        status, body = service_error_to_http(exc, corr_id)
        return JSONResponse(
            status_code=status,
            content=body,
            headers={"X-Correlation-Id": corr_id},
        )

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


def __getattr__(name: str) -> Any:
    if name == "app":
        return create_app()
    raise AttributeError(name)
