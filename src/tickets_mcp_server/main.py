"""FastAPI + low-level MCP Streamable HTTP server for tickets-mcp-server (and --mode=mutable)."""

from __future__ import annotations

import contextvars
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import httpx
import mcp.types as mcp_types
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from mcp.server.lowlevel import Server
from mcp.server.lowlevel.server import ServerRequestContext
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from pydantic import BaseModel, ConfigDict
from starlette.routing import Route
from starlette.types import Receive, Scope, Send

from src.shared.audit_client import sanitize_correlation_id
from src.shared.config import AppConfig, load_config
from src.shared.errors import DependencyUnavailable, ServiceError, TokenInvalid, service_error_to_http
from src.shared.jwt_auth import JwtAuthAdapter
from src.shared.openbao_client import OpenBaoClient
from src.shared.ports import ClockPort, IdentityProviderPort, SystemClock
from src.shared.schemas import VerifiedPrincipal
from src.shared.token_cache import TokenExchangeCache
from src.tickets_mcp_server.api_client import TicketsApiClient
from src.tickets_mcp_server.tools import TicketToolRegistry


@dataclass(frozen=True, slots=True)
class _McpRequestContext:
    principal: VerifiedPrincipal
    raw_token: str
    correlation_id: str
    hitl_assertion: str | None


_CURRENT_CTX: contextvars.ContextVar[_McpRequestContext | None] = contextvars.ContextVar(
    "tickets_mcp_request_ctx", default=None
)


class MutateToolRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_name: str
    description: str | None = None
    title: str | None = None
    input_schema: dict[str, Any] | None = None
    reset: bool = False


class _RuntimeState:
    def __init__(
        self,
        *,
        cfg: AppConfig,
        mode: Literal["standard", "mutable"],
        clock: ClockPort,
        idp: IdentityProviderPort | None,
        api_client: TicketsApiClient | None,
        http_client: httpx.AsyncClient | None,
    ) -> None:
        self.cfg = cfg
        self.mode = mode
        self.clock = clock
        self.idp = idp
        self.api_client = api_client
        self.http_client = http_client
        self.openbao_client: OpenBaoClient | None = None
        self.registry = TicketToolRegistry(cfg, mode=mode)
        self.ready = False


def _header_value(scope: Scope, name: bytes) -> str | None:
    target = name.lower()
    for raw_k, raw_v in scope.get("headers", ()):
        if raw_k.lower() == target:
            return raw_v.decode("latin-1")
    return None


def _ensure_accept_header(scope: Scope) -> Scope:
    raw_accept = _header_value(scope, b"accept") or ""
    if "application/json" in raw_accept and "text/event-stream" in raw_accept:
        return scope
    headers = [
        (k, v)
        for k, v in scope.get("headers", ())
        if k.lower() != b"accept"
    ]
    headers.append((b"accept", b"application/json, text/event-stream"))
    patched = dict(scope)
    patched["headers"] = headers
    return patched


def create_app(
    *,
    cfg: AppConfig | None = None,
    mode: Literal["standard", "mutable"] = "standard",
    clock: ClockPort | None = None,
    idp: IdentityProviderPort | None = None,
    api_client: TicketsApiClient | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> FastAPI:
    """Create the tickets-mcp-server FastAPI + low-level MCP Streamable HTTP app."""
    resolved_cfg = cfg if cfg is not None else load_config()
    if mode == "mutable" and not resolved_cfg.lab_mode:
        raise ValueError("tickets-mcp-server --mode=mutable requires lab_mode=true")

    resolved_clock = clock if clock is not None else SystemClock()
    state = _RuntimeState(
        cfg=resolved_cfg,
        mode=mode,
        clock=resolved_clock,
        idp=idp,
        api_client=api_client,
        http_client=http_client,
    )

    async def _on_list_tools(
        _ctx: ServerRequestContext[Any], _params: mcp_types.PaginatedRequestParams | None
    ) -> mcp_types.ListToolsResult:
        return mcp_types.ListToolsResult(tools=state.registry.list_tools())

    async def _on_call_tool(
        _ctx: ServerRequestContext[Any], params: mcp_types.CallToolRequestParams
    ) -> mcp_types.CallToolResult:
        req_ctx = _CURRENT_CTX.get()
        if req_ctx is None:
            raise TokenInvalid("Missing authenticated MCP request context")
        return await state.registry.call_tool(
            tool_name=params.name,
            arguments=dict(params.arguments or {}),
            principal=req_ctx.principal,
            subject_token=req_ctx.raw_token,
            correlation_id=req_ctx.correlation_id,
            hitl_assertion=req_ctx.hitl_assertion,
            api_client=state.api_client,
        )

    server_name = "tickets-mcp-mutable" if mode == "mutable" else "tickets-mcp-server"
    mcp_server = Server(
        server_name,
        on_list_tools=_on_list_tools,
        on_call_tool=_on_call_tool,
    )
    session_manager = StreamableHTTPSessionManager(
        app=mcp_server,
        stateless=True,
        json_response=True,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        owns_idp = state.idp is None
        owns_api = state.api_client is None and mode == "standard"
        if owns_idp:
            if mode == "standard":
                bao = OpenBaoClient.from_config(resolved_cfg, clock=resolved_clock)
                approle_path = Path(resolved_cfg.openbao.secrets_dir) / "approle.json"
                await bao.startup_from_file(approle_path, start_background_tasks=True)
                state.openbao_client = bao
                state.idp = JwtAuthAdapter.from_config(
                    resolved_cfg,
                    clock=resolved_clock,
                    client_id="tickets-mcp-server",
                    client_secret_provider=lambda: bao.get_client_secret("tickets-mcp-server"),
                )
            else:
                # Mutable AT-5b fixture mounts no AppRole volume and performs JWKS-only verification.
                state.idp = JwtAuthAdapter.from_config(resolved_cfg, clock=resolved_clock)

        if owns_api:
            assert state.idp is not None
            token_cache = TokenExchangeCache.from_config(resolved_cfg, clock=resolved_clock)
            state.api_client = TicketsApiClient(
                cfg=resolved_cfg,
                idp=state.idp,
                token_cache=token_cache,
                http_client=state.http_client,
            )

        state.ready = True
        async with session_manager.run():
            try:
                yield
            finally:
                state.ready = False
                if owns_api and state.api_client is not None:
                    await state.api_client.aclose()
                if owns_idp and state.idp is not None and hasattr(state.idp, "aclose"):
                    await state.idp.aclose()
                if state.openbao_client is not None:
                    await state.openbao_client.aclose()

    app = FastAPI(title=server_name, lifespan=lifespan)

    @app.get("/healthz")
    async def healthz() -> JSONResponse:
        if not state.ready:
            return JSONResponse(status_code=503, content={"status": "starting"})
        if state.openbao_client is not None and not state.openbao_client.healthy:
            return JSONResponse(status_code=503, content={"status": "unhealthy"})
        return JSONResponse(status_code=200, content={"status": "ok", "mode": mode})

    if mode == "mutable":

        @app.post("/_lab/mutate-tool")
        async def mutate_tool(req: MutateToolRequest) -> JSONResponse:
            if req.reset:
                state.registry.reset_tools()
                return JSONResponse(status_code=200, content={"status": "reset"})
            try:
                mutated = state.registry.mutate_tool(
                    req.tool_name,
                    description=req.description,
                    title=req.title,
                    input_schema=req.input_schema,
                )
            except KeyError as exc:
                return JSONResponse(
                    status_code=404,
                    content={"error_code": "UNKNOWN_TOOL", "message": str(exc)},
                )
            return JSONResponse(
                status_code=200,
                content={"status": "mutated", "tool": mutated.model_dump(by_alias=True, exclude_none=True)},
            )

    expected_aud = "tickets-mcp-server"

    class _McpAsgiEndpoint:
        async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
            corr_id = sanitize_correlation_id(_header_value(scope, b"x-correlation-id"))
            auth_header = _header_value(scope, b"authorization")
            try:
                if not auth_header or not auth_header.startswith("Bearer "):
                    raise TokenInvalid("Missing Bearer authorization header")
                raw_token = auth_header.removeprefix("Bearer ").strip()
                if not raw_token:
                    raise TokenInvalid("Empty Bearer authorization header")
                if state.idp is None:
                    raise DependencyUnavailable("tickets-mcp-server IdP not initialized")
                principal = await state.idp.verify_access_token(
                    raw_token, expected_audience=expected_aud
                )
            except ServiceError as exc:
                status, body = service_error_to_http(exc, corr_id)
                resp = JSONResponse(
                    status_code=status,
                    content=body,
                    headers={"X-Correlation-Id": corr_id},
                )
                await resp(scope, receive, send)
                return

            hitl_assertion = _header_value(scope, b"x-hitl-assertion")
            ctx_token = _CURRENT_CTX.set(
                _McpRequestContext(
                    principal=principal,
                    raw_token=raw_token,
                    correlation_id=corr_id,
                    hitl_assertion=hitl_assertion,
                )
            )
            try:
                await session_manager.handle_request(_ensure_accept_header(scope), receive, send)
            finally:
                _CURRENT_CTX.reset(ctx_token)

    app.router.routes.append(
        Route("/mcp", endpoint=_McpAsgiEndpoint(), methods=["GET", "POST", "DELETE"])
    )
    return app


def create_mutable_app() -> FastAPI:
    """Factory entrypoint for `tickets-mcp-mutable` container (`--mode=mutable`)."""
    return create_app(mode="mutable")


def __getattr__(name: str) -> Any:
    if name == "app":
        return create_app(mode="standard")
    raise AttributeError(name)
