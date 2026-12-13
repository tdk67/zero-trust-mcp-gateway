"""FastAPI entrypoint for ai-agent (Zone 3)."""

from __future__ import annotations

from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from src.ai_agent.mcp_client import GatewayMcpClient
from src.ai_agent.orchestrator import AgentOrchestrator, GatewayClientPort
from src.shared.audit_client import sanitize_correlation_id
from src.shared.config import AppConfig, load_config
from src.shared.errors import DependencyUnavailable, ServiceError, TokenInvalid, service_error_to_http
from src.shared.jwt_auth import JwtAuthAdapter
from src.shared.openbao_client import OpenBaoClient
from src.shared.ports import ClockPort, IdentityProviderPort, LLMPort, SystemClock
from src.shared.schemas import AgentMode
from src.shared.token_cache import TokenExchangeCache


class ChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    prompt: str = Field(min_length=1, max_length=4000)
    mode: AgentMode | None = None


class _RuntimeState:
    def __init__(
        self,
        *,
        cfg: AppConfig,
        clock: ClockPort,
        idp: IdentityProviderPort | None,
        mcp_client: GatewayClientPort | None,
        adapters: Mapping[AgentMode, LLMPort] | None,
    ) -> None:
        self.cfg = cfg
        self.clock = clock
        self.idp = idp
        self.mcp_client = mcp_client
        self.adapters = adapters
        self.openbao_client: OpenBaoClient | None = None
        self.orchestrator: AgentOrchestrator | None = None
        self.ready = False


def create_app(
    *,
    cfg: AppConfig | None = None,
    clock: ClockPort | None = None,
    idp: IdentityProviderPort | None = None,
    mcp_client: GatewayClientPort | None = None,
    adapters: Mapping[AgentMode, LLMPort] | None = None,
) -> FastAPI:
    """Create the ai-agent FastAPI application."""
    resolved_cfg = cfg if cfg is not None else load_config()
    resolved_clock = clock if clock is not None else SystemClock()
    state = _RuntimeState(
        cfg=resolved_cfg,
        clock=resolved_clock,
        idp=idp,
        mcp_client=mcp_client,
        adapters=adapters,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        owns_idp = state.idp is None
        if owns_idp:
            bao = OpenBaoClient.from_config(resolved_cfg, clock=resolved_clock)
            approle_path = Path(resolved_cfg.openbao.secrets_dir) / "approle.json"
            await bao.startup_from_file(approle_path, start_background_tasks=True)
            state.openbao_client = bao
            state.idp = JwtAuthAdapter.from_config(
                resolved_cfg,
                clock=resolved_clock,
                client_id="ai-agent",
                client_secret_provider=lambda: bao.get_client_secret("ai-agent"),
            )

        if state.mcp_client is None:
            state.mcp_client = GatewayMcpClient(resolved_cfg)

        assert state.idp is not None
        token_cache = TokenExchangeCache.from_config(resolved_cfg, clock=resolved_clock)
        state.orchestrator = AgentOrchestrator(
            cfg=resolved_cfg,
            idp=state.idp,
            mcp_client=state.mcp_client,
            token_cache=token_cache,
            clock=resolved_clock,
            adapters=state.adapters,
        )
        state.ready = True
        try:
            yield
        finally:
            state.ready = False
            if owns_idp and state.idp is not None and hasattr(state.idp, "aclose"):
                await state.idp.aclose()
            if state.openbao_client is not None:
                await state.openbao_client.aclose()

    app = FastAPI(title="ai-agent", lifespan=lifespan)

    @app.exception_handler(ServiceError)
    async def _handle_service_error(request: Request, exc: ServiceError) -> JSONResponse:
        corr_id = sanitize_correlation_id(request.headers.get("X-Correlation-Id"))
        status, body = service_error_to_http(exc, corr_id)
        return JSONResponse(
            status_code=status,
            content=body,
            headers={"X-Correlation-Id": corr_id},
        )

    @app.get("/healthz")
    async def healthz() -> JSONResponse:
        if not state.ready:
            return JSONResponse(status_code=503, content={"status": "starting"})
        if state.openbao_client is not None and not state.openbao_client.healthy:
            return JSONResponse(status_code=503, content={"status": "unhealthy"})
        return JSONResponse(status_code=200, content={"status": "ok"})

    @app.post("/api/v1/chat")
    async def chat(
        payload: ChatRequest,
        response: Response,
        authorization: str | None = Header(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> dict[str, Any]:
        corr_id = sanitize_correlation_id(x_correlation_id)
        response.headers["X-Correlation-Id"] = corr_id
        if not authorization or not authorization.startswith("Bearer "):
            raise TokenInvalid("Missing Bearer authorization header")
        raw_token = authorization.removeprefix("Bearer ").strip()
        if not raw_token:
            raise TokenInvalid("Empty Bearer authorization header")
        if state.idp is None or state.orchestrator is None:
            raise DependencyUnavailable("ai-agent is not initialized")

        principal = await state.idp.verify_access_token(
            raw_token, expected_audience="ai-agent"
        )
        mode = payload.mode if payload.mode is not None else AgentMode(resolved_cfg.llm.mode)
        return await state.orchestrator.run_chat(
            principal=principal,
            subject_token=raw_token,
            prompt=payload.prompt,
            mode=mode,
            correlation_id=corr_id,
        )

    return app


def __getattr__(name: str) -> Any:
    if name == "app":
        return create_app()
    raise AttributeError(name)
