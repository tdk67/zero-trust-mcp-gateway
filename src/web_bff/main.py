"""FastAPI application entrypoint for web-bff (Zone 1)."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from src.shared.audit_client import sanitize_correlation_id
from src.shared.config import AppConfig, load_config, validate_required_env
from src.shared.errors import DependencyUnavailable, ServiceError, service_error_to_http
from src.shared.jwt_auth import JwtAuthAdapter
from src.shared.openbao_client import OpenBaoClient
from src.shared.ports import ClockPort, IdentityProviderPort, SystemClock
from src.web_bff.api_routes import InMemorySessionStore, build_bff_router


class _RuntimeState:
    def __init__(
        self,
        *,
        cfg: AppConfig,
        clock: ClockPort,
        idp: IdentityProviderPort | None,
        client_secret_provider: Callable[[], Awaitable[str]] | None,
        http_client: httpx.AsyncClient | None,
    ) -> None:
        self.cfg = cfg
        self.clock = clock
        self.idp = idp
        self.client_secret_provider = client_secret_provider
        self.http_client = http_client
        self.openbao_client: OpenBaoClient | None = None
        self.session_store = InMemorySessionStore(
            idle_ttl_seconds=cfg.session.idle_ttl_seconds,
            max_ttl_seconds=cfg.session.max_ttl_seconds,
            clock=clock,
        )
        self.ready = False


def create_app(
    *,
    cfg: AppConfig | None = None,
    clock: ClockPort | None = None,
    idp: IdentityProviderPort | None = None,
    client_secret_provider: Callable[[], Awaitable[str]] | None = None,
    http_client: httpx.AsyncClient | None = None,
    session_secret: str | None = None,
) -> FastAPI:
    """Create the web-bff FastAPI app."""
    resolved_cfg = cfg if cfg is not None else load_config()
    if session_secret is None:
        validate_required_env(["BFF_SESSION_SECRET"])
    resolved_clock = clock if clock is not None else SystemClock()
    state = _RuntimeState(
        cfg=resolved_cfg,
        clock=resolved_clock,
        idp=idp,
        client_secret_provider=client_secret_provider,
        http_client=http_client,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        owns_idp = state.idp is None
        owns_http = state.http_client is None
        if owns_idp:
            bao = OpenBaoClient.from_config(resolved_cfg, clock=resolved_clock)
            approle_path = Path(resolved_cfg.openbao.secrets_dir) / "approle.json"
            await bao.startup_from_file(approle_path, start_background_tasks=True)
            state.openbao_client = bao
            if state.client_secret_provider is None:
                state.client_secret_provider = lambda: bao.get_client_secret("web-app")
            state.idp = JwtAuthAdapter.from_config(
                resolved_cfg,
                clock=resolved_clock,
                client_id="web-app",
                client_secret_provider=state.client_secret_provider,
            )

        if owns_http:
            state.http_client = httpx.AsyncClient(
                timeout=float(resolved_cfg.timeouts.http_seconds)
            )

        state.ready = True
        try:
            yield
        finally:
            state.ready = False
            if owns_http and state.http_client is not None:
                await state.http_client.aclose()
            if owns_idp and state.idp is not None and hasattr(state.idp, "aclose"):
                await state.idp.aclose()
            if state.openbao_client is not None:
                await state.openbao_client.aclose()

    app = FastAPI(title="web-bff", lifespan=lifespan)

    @app.exception_handler(ServiceError)
    async def _handle_service_error(request: Request, exc: ServiceError) -> JSONResponse:
        corr_id = sanitize_correlation_id(request.headers.get("X-Correlation-Id"))
        status, body = service_error_to_http(exc, corr_id)
        return JSONResponse(
            status_code=status,
            content=body,
            headers={"X-Correlation-Id": corr_id},
        )

    def _get_idp() -> IdentityProviderPort:
        if state.idp is None:
            raise DependencyUnavailable("web-bff IdP not initialized")
        return state.idp

    async def _get_secret() -> str:
        if state.client_secret_provider is None:
            raise DependencyUnavailable("web-bff client_secret_provider not initialized")
        return await state.client_secret_provider()

    def _get_http() -> httpx.AsyncClient:
        if state.http_client is None:
            raise DependencyUnavailable("web-bff HTTP client not initialized")
        return state.http_client

    def _is_healthy() -> bool:
        if not state.ready:
            return False
        if state.openbao_client is not None:
            return state.openbao_client.healthy
        return True

    app.include_router(
        build_bff_router(
            cfg=resolved_cfg,
            session_store=state.session_store,
            get_idp=_get_idp,
            get_client_secret=_get_secret,
            get_http=_get_http,
            is_healthy=_is_healthy,
        )
    )
    return app


def __getattr__(name: str) -> Any:
    if name == "app":
        return create_app()
    raise AttributeError(name)
