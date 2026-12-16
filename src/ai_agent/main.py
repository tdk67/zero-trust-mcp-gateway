"""FastAPI entrypoint for ai-agent (Zone 3)."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Header, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from src.ai_agent.adapters.factory import build_agent_adapters
from src.ai_agent.adapters.live_llm import LiveLLMAdapter
from src.ai_agent.mcp_client import GatewayMcpClient
from src.ai_agent.orchestrator import AgentOrchestrator, GatewayClientPort
from src.shared.audit_client import sanitize_correlation_id
from src.shared.config import AppConfig, load_config
from src.shared.errors import DependencyUnavailable
from src.shared.jwt_auth import JwtAuthAdapter
from src.shared.openbao_client import OpenBaoClient
from src.shared.ports import ClockPort, IdentityProviderPort, LLMPort, SystemClock
from src.shared.schemas import AgentMode
from src.shared.service_runtime import (
    build_healthz_response,
    extract_bearer_token,
    make_openbao_secret_provider,
    register_service_error_handler,
    startup_openbao_from_config,
)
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
    agent_cid = resolved_cfg.oidc.client_ids.ai_agent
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
        owns_mcp = state.mcp_client is None
        owns_adapters = state.adapters is None
        if state.adapters is None:
            state.adapters = build_agent_adapters(resolved_cfg, os.environ)
        if owns_idp:
            bao = await startup_openbao_from_config(resolved_cfg, resolved_clock)
            state.openbao_client = bao
            state.idp = JwtAuthAdapter.from_config(
                resolved_cfg,
                clock=resolved_clock,
                client_id=agent_cid,
                client_secret_provider=make_openbao_secret_provider(bao, agent_cid),
            )

        if owns_mcp:
            state.mcp_client = GatewayMcpClient(resolved_cfg)

        if state.idp is None or state.mcp_client is None:
            raise RuntimeError("ai-agent startup failed: IdP and MCP client must be initialized")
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
            if owns_mcp and state.mcp_client is not None and hasattr(state.mcp_client, "aclose"):
                await state.mcp_client.aclose()
            if owns_idp and state.idp is not None and hasattr(state.idp, "aclose"):
                await state.idp.aclose()
            if owns_adapters:
                for adapter in state.adapters.values():
                    if isinstance(adapter, LiveLLMAdapter):
                        await adapter.aclose()
            if state.openbao_client is not None:
                await state.openbao_client.aclose()

    app = FastAPI(title=agent_cid, lifespan=lifespan)
    register_service_error_handler(app)

    @app.get("/healthz")
    async def healthz() -> JSONResponse:
        return build_healthz_response(ready=state.ready, openbao_client=state.openbao_client)

    @app.post("/api/v1/chat")
    async def chat(
        payload: ChatRequest,
        response: Response,
        authorization: str | None = Header(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> dict[str, Any]:
        corr_id = sanitize_correlation_id(x_correlation_id)
        response.headers["X-Correlation-Id"] = corr_id
        raw_token = extract_bearer_token(authorization)
        if state.idp is None or state.orchestrator is None:
            raise DependencyUnavailable("ai-agent is not initialized")

        principal = await state.idp.verify_access_token(
            raw_token, expected_audience=agent_cid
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
