"""FastAPI application entrypoint for web-bff (Zone 1)."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from src.shared.config import AppConfig, load_config, validate_required_env
from src.shared.errors import DependencyUnavailable
from src.shared.jwt_auth import JwtAuthAdapter
from src.shared.openbao_client import OpenBaoClient
from src.shared.ports import ClockPort, IdentityProviderPort, SystemClock
from src.shared.service_runtime import (
    make_openbao_secret_provider,
    register_service_error_handler,
    startup_openbao_from_config,
)
from src.shared.token_cache import TokenExchangeCache
from src.web_bff.api_routes import build_api_router
from src.web_bff.auth_routes import build_auth_router
from src.web_bff.auth_service import BffAuthService
from src.web_bff.gateway_routes import build_gateway_router
from src.web_bff.scheduler_routes import build_scheduler_router
from src.web_bff.security import install_browser_security
from src.web_bff.session_store import InMemorySessionStore

STATIC_DIR = Path(__file__).resolve().parent / "static"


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
        self.session_store = InMemorySessionStore.from_config(cfg, clock=clock)
        self.token_cache = TokenExchangeCache.from_config(cfg, clock=clock)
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
    web_app_cid = resolved_cfg.oidc.client_ids.web_app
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
            bao = await startup_openbao_from_config(resolved_cfg, resolved_clock)
            state.openbao_client = bao
            if state.client_secret_provider is None:
                state.client_secret_provider = make_openbao_secret_provider(bao, web_app_cid)
            state.idp = JwtAuthAdapter.from_config(
                resolved_cfg,
                clock=resolved_clock,
                client_id=web_app_cid,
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

    # Browser-facing edge: no interactive API docs or schema endpoints.
    app = FastAPI(
        title=web_app_cid, lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None
    )
    register_service_error_handler(app)
    install_browser_security(app, resolved_cfg.session)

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

    auth = BffAuthService(
        cfg=resolved_cfg,
        sessions=state.session_store,
        clock=resolved_clock,
        get_idp=_get_idp,
        get_client_secret=_get_secret,
        get_http=_get_http,
        token_cache=state.token_cache,
    )
    app.include_router(
        build_auth_router(
            cfg=resolved_cfg, sessions=state.session_store, auth=auth, is_healthy=_is_healthy
        )
    )
    app.include_router(
        build_api_router(
            cfg=resolved_cfg,
            sessions=state.session_store,
            auth=auth,
            get_idp=_get_idp,
            get_http=_get_http,
        )
    )
    app.include_router(
        build_gateway_router(
            cfg=resolved_cfg, sessions=state.session_store, auth=auth, get_http=_get_http
        )
    )
    app.include_router(
        build_scheduler_router(
            cfg=resolved_cfg, sessions=state.session_store, auth=auth, get_http=_get_http
        )
    )
    # Static UI last so API routes take precedence; html=True serves index.html at "/".
    app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="ui")
    return app
