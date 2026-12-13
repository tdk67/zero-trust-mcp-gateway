"""FastAPI + low-level MCP Streamable HTTP server for mcp-gateway."""

from __future__ import annotations

import asyncio
import contextvars
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import mcp.types as mcp_types
from fastapi import FastAPI, Header, Response
from fastapi.responses import JSONResponse
from mcp.server.lowlevel import Server
from mcp.server.lowlevel.server import ServerRequestContext
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.routing import Route
from starlette.types import Receive, Scope, Send

from src.mcp_gateway.policy_registry import PolicyRegistry
from src.mcp_gateway.proxy import HttpMcpUpstreamClient, McpGatewayProxy
from src.mcp_gateway.rules.allowlist import AllowlistRule
from src.mcp_gateway.rules.jwt_auth import JwtAuthRule
from src.mcp_gateway.rules.privilege_ceiling import (
    PrivilegeCeilingRule,
    filter_tools_for_principal,
)
from src.mcp_gateway.rules.schema_validation import SchemaValidationRule
from src.shared.audit_client import (
    AsyncpgAuditPool,
    AuditClient,
    sanitize_correlation_id,
)
from src.shared.config import AppConfig, load_config
from src.shared.db_pool import HotSwappableAsyncpgPool
from src.shared.errors import (
    DependencyUnavailable,
    ForbiddenError,
    ServiceError,
    TokenInvalid,
    service_error_to_http,
)
from src.shared.jwt_auth import JwtAuthAdapter
from src.shared.openbao_client import OpenBaoClient
from src.shared.ports import (
    AuditRepositoryPort,
    ClockPort,
    GatewayPolicyPort,
    IdentityProviderPort,
    McpUpstreamPort,
    SystemClock,
)
from src.shared.schemas import PersonaRole, ToolDescriptor, VerifiedPrincipal
from src.shared.token_cache import TokenExchangeCache


@dataclass(frozen=True, slots=True)
class _GatewayMcpContext:
    principal: VerifiedPrincipal
    raw_token: str
    correlation_id: str
    server_id: str | None


_CURRENT_GW_CTX: contextvars.ContextVar[_GatewayMcpContext | None] = contextvars.ContextVar(
    "mcp_gateway_request_ctx", default=None
)


class _RuntimeState:
    def __init__(
        self,
        *,
        cfg: AppConfig,
        clock: ClockPort,
        idp: IdentityProviderPort | None,
        upstream: McpUpstreamPort | None,
        audit: AuditRepositoryPort | None,
        hmac_key_provider: Callable[[], Awaitable[bytes]] | None,
        policy: GatewayPolicyPort | None,
        tool_filter: Callable[[VerifiedPrincipal, list[ToolDescriptor]], list[ToolDescriptor]]
        | None,
        gateway_reset_cb: Callable[[], Awaitable[None]] | None,
    ) -> None:
        self.cfg = cfg
        self.clock = clock
        self.idp = idp
        self.upstream = upstream
        self.audit = audit
        self.hmac_key_provider = hmac_key_provider
        self.policy = policy
        self.tool_filter = tool_filter
        self.gateway_reset_cb = gateway_reset_cb
        self.openbao_client: OpenBaoClient | None = None
        self.gateway_pool: HotSwappableAsyncpgPool | None = None
        self.audit_writer_pool: AsyncpgAuditPool | None = None
        self.audit_reader_pool: AsyncpgAuditPool | None = None
        self.proxy: McpGatewayProxy | None = None
        self.ready = False
        self._hmac_key: bytes | None = None
        self._hmac_lock = asyncio.Lock()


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
    clock: ClockPort | None = None,
    idp: IdentityProviderPort | None = None,
    upstream: McpUpstreamPort | None = None,
    audit: AuditRepositoryPort | None = None,
    hmac_key_provider: Callable[[], Awaitable[bytes]] | None = None,
    policy: GatewayPolicyPort | None = None,
    tool_filter: Callable[[VerifiedPrincipal, list[ToolDescriptor]], list[ToolDescriptor]]
    | None = None,
    gateway_reset_cb: Callable[[], Awaitable[None]] | None = None,
) -> FastAPI:
    """Create the mcp-gateway FastAPI + low-level MCP Streamable HTTP app."""
    resolved_cfg = cfg if cfg is not None else load_config()
    resolved_clock = clock if clock is not None else SystemClock()
    state = _RuntimeState(
        cfg=resolved_cfg,
        clock=resolved_clock,
        idp=idp,
        upstream=upstream,
        audit=audit,
        hmac_key_provider=hmac_key_provider,
        policy=policy,
        tool_filter=tool_filter,
        gateway_reset_cb=gateway_reset_cb,
    )

    async def _on_list_tools(
        _ctx: ServerRequestContext[Any], _params: mcp_types.PaginatedRequestParams | None
    ) -> mcp_types.ListToolsResult:
        req_ctx = _CURRENT_GW_CTX.get()
        if req_ctx is None or state.proxy is None:
            raise TokenInvalid("Missing gateway request context")
        tools = await state.proxy.list_tools(
            principal=req_ctx.principal,
            subject_token=req_ctx.raw_token,
            correlation_id=req_ctx.correlation_id,
            server_id=req_ctx.server_id,
        )
        return mcp_types.ListToolsResult(tools=tools)

    async def _on_call_tool(
        _ctx: ServerRequestContext[Any], params: mcp_types.CallToolRequestParams
    ) -> mcp_types.CallToolResult:
        req_ctx = _CURRENT_GW_CTX.get()
        if req_ctx is None or state.proxy is None:
            raise TokenInvalid("Missing gateway request context")
        return await state.proxy.call_tool(
            principal=req_ctx.principal,
            subject_token=req_ctx.raw_token,
            raw_tool_name=params.name,
            arguments=dict(params.arguments or {}),
            correlation_id=req_ctx.correlation_id,
            server_id=req_ctx.server_id,
        )

    mcp_server = Server(
        "mcp-gateway",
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
        owns_upstream = state.upstream is None
        owns_audit = state.audit is None
        if owns_idp or owns_audit:
            bao = OpenBaoClient.from_config(resolved_cfg, clock=resolved_clock)
            approle_path = Path(resolved_cfg.openbao.secrets_dir) / "approle.json"
            await bao.startup_from_file(approle_path, start_background_tasks=True)
            state.openbao_client = bao

            if owns_idp:
                state.idp = JwtAuthAdapter.from_config(
                    resolved_cfg,
                    clock=resolved_clock,
                    client_id="mcp-gateway",
                    client_secret_provider=lambda: bao.get_client_secret("mcp-gateway"),
                )

            if owns_audit:
                gw_role = resolved_cfg.openbao.db_roles.gateway
                aw_role = resolved_cfg.openbao.db_roles.audit_writer_gateway
                ar_role = resolved_cfg.openbao.db_roles.audit_reader_inspector

                gw_pool = HotSwappableAsyncpgPool.from_config(
                    resolved_cfg,
                    database=resolved_cfg.services.postgres.databases.gateway,
                    lease_refresher=lambda: bao.get_db_credentials(gw_role),
                )
                aw_pool = AsyncpgAuditPool.from_config(resolved_cfg)
                ar_pool = AsyncpgAuditPool.from_config(resolved_cfg)

                bao.set_db_lease_change_callback(gw_pool.swap_lease, role=gw_role)
                bao.set_db_lease_change_callback(aw_pool.swap_lease, role=aw_role)
                bao.set_db_lease_change_callback(ar_pool.swap_lease, role=ar_role)

                await bao.get_db_credentials(gw_role)
                await bao.get_db_credentials(aw_role)
                await bao.get_db_credentials(ar_role)

                state.gateway_pool = gw_pool
                state.audit_writer_pool = aw_pool
                state.audit_reader_pool = ar_pool
                state.audit = AuditClient(writer_pool=aw_pool, reader_pool=ar_pool)

            if state.hmac_key_provider is None:

                async def _get_hmac() -> bytes:
                    if state._hmac_key is not None:
                        return state._hmac_key
                    async with state._hmac_lock:
                        if state._hmac_key is None:
                            state._hmac_key = await bao.get_audit_hmac_key()
                        return state._hmac_key

                state.hmac_key_provider = _get_hmac

            if state.gateway_reset_cb is None and state.gateway_pool is not None:

                async def _reset_gateway_db() -> None:
                    assert state.gateway_pool is not None
                    await state.gateway_pool.execute("DELETE FROM rate_limit_counters")
                    await state.gateway_pool.execute("DELETE FROM hitl_approvals")
                    await state.gateway_pool.execute(
                        "UPDATE tool_pins SET status = 'PINNED' WHERE status != 'PINNED'"
                    )

                state.gateway_reset_cb = _reset_gateway_db

        if owns_upstream:
            state.upstream = HttpMcpUpstreamClient(resolved_cfg)

        if state.policy is None:
            state.policy = PolicyRegistry(
                request_rules=[
                    JwtAuthRule(
                        idp=state.idp,
                        clock=resolved_clock,
                        leeway_seconds=resolved_cfg.oidc.jwt_leeway_seconds,
                    ),
                    AllowlistRule(resolved_cfg),
                    PrivilegeCeilingRule(resolved_cfg),
                    SchemaValidationRule(),
                ]
            )
        if state.tool_filter is None:
            state.tool_filter = lambda principal, descs: filter_tools_for_principal(
                principal, descs, resolved_cfg
            )

        assert state.idp is not None
        assert state.upstream is not None
        token_cache = TokenExchangeCache.from_config(resolved_cfg, clock=resolved_clock)
        state.proxy = McpGatewayProxy(
            cfg=resolved_cfg,
            idp=state.idp,
            upstream=state.upstream,
            token_cache=token_cache,
            clock=resolved_clock,
            audit=state.audit,
            hmac_key_provider=state.hmac_key_provider,
            policy=state.policy,
            tool_filter=state.tool_filter,
        )
        state.ready = True
        async with session_manager.run():
            try:
                yield
            finally:
                state.ready = False
                if owns_idp and state.idp is not None and hasattr(state.idp, "aclose"):
                    await state.idp.aclose()
                if state.gateway_pool is not None:
                    await state.gateway_pool.close()
                if state.audit_writer_pool is not None:
                    await state.audit_writer_pool.close()
                if state.audit_reader_pool is not None:
                    await state.audit_reader_pool.close()
                if state.openbao_client is not None:
                    await state.openbao_client.aclose()

    app = FastAPI(title="mcp-gateway", lifespan=lifespan)

    @app.get("/healthz")
    async def healthz() -> JSONResponse:
        if not state.ready:
            return JSONResponse(status_code=503, content={"status": "starting"})
        if state.openbao_client is not None and not state.openbao_client.healthy:
            return JSONResponse(status_code=503, content={"status": "unhealthy"})
        return JSONResponse(status_code=200, content={"status": "ok"})

    @app.get("/.well-known/oauth-protected-resource")
    async def oauth_protected_resource() -> JSONResponse:
        scopes_supported = [
            sname
            for sname, scfg in resolved_cfg.active_scopes().items()
            if sname != "tickets:delete" and not scfg.lab_only
        ]
        return JSONResponse(
            status_code=200,
            content={
                "resource": resolved_cfg.mcp_gateway.prm_resource_uri,
                "authorization_servers": [resolved_cfg.oidc.issuer],
                "scopes_supported": scopes_supported,
                "bearer_methods_supported": ["header"],
            },
        )

    @app.post("/api/v1/admin/reset")
    async def admin_reset(
        response: Response,
        authorization: str | None = Header(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> JSONResponse:
        corr_id = sanitize_correlation_id(x_correlation_id)
        try:
            if not resolved_cfg.lab_mode:
                raise ForbiddenError(
                    "Gateway reset requires lab_mode=true",
                    code="LAB_MODE_REQUIRED",
                    public_message="Administrative lab reset is disabled.",
                )
            if not authorization or not authorization.startswith("Bearer "):
                raise TokenInvalid("Missing Bearer authorization header")
            raw_token = authorization.removeprefix("Bearer ").strip()
            if state.idp is None:
                raise DependencyUnavailable("mcp-gateway IdP not initialized")
            principal = await state.idp.verify_access_token(
                raw_token, expected_audience=resolved_cfg.apisix.audience_client_id
            )
            if (
                PersonaRole.LAB_ADMIN.value not in principal.roles
                or "tickets:admin_reset" not in principal.effective_permissions
            ):
                raise ForbiddenError(
                    "Gateway reset restricted to lab-admin",
                    code="FORBIDDEN",
                    public_message="Admin reset is restricted to lab-admin.",
                )
            if state.gateway_reset_cb is not None:
                await state.gateway_reset_cb()
        except ServiceError as exc:
            status, body = service_error_to_http(exc, corr_id)
            return JSONResponse(
                status_code=status,
                content=body,
                headers={"X-Correlation-Id": corr_id},
            )
        response.headers["X-Correlation-Id"] = corr_id
        return JSONResponse(
            status_code=200,
            content={"status": "reset"},
            headers={"X-Correlation-Id": corr_id},
        )

    class _GatewayMcpAsgiEndpoint:
        async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
            corr_id = sanitize_correlation_id(_header_value(scope, b"x-correlation-id"))
            path_params = scope.get("path_params") or {}
            server_id = path_params.get("server_id")
            auth_header = _header_value(scope, b"authorization")
            try:
                if not auth_header or not auth_header.startswith("Bearer "):
                    raise TokenInvalid("Missing Bearer authorization header")
                raw_token = auth_header.removeprefix("Bearer ").strip()
                if not raw_token:
                    raise TokenInvalid("Empty Bearer authorization header")
                if state.idp is None or state.proxy is None:
                    raise DependencyUnavailable("mcp-gateway not initialized")
                principal = await state.idp.verify_access_token(
                    raw_token, expected_audience="mcp-gateway"
                )
                if server_id is not None:
                    await state.proxy.verify_server_access(
                        principal=principal,
                        server_id=str(server_id),
                        correlation_id=corr_id,
                    )
            except ServiceError as exc:
                status, body = service_error_to_http(exc, corr_id)
                headers = {"X-Correlation-Id": corr_id}
                if status == 401:
                    headers["WWW-Authenticate"] = (
                        f'Bearer resource_metadata="{resolved_cfg.mcp_gateway.prm_metadata_url}"'
                    )
                resp = JSONResponse(status_code=status, content=body, headers=headers)
                await resp(scope, receive, send)
                return

            ctx_token = _CURRENT_GW_CTX.set(
                _GatewayMcpContext(
                    principal=principal,
                    raw_token=raw_token,
                    correlation_id=corr_id,
                    server_id=str(server_id) if server_id is not None else None,
                )
            )
            try:
                await session_manager.handle_request(_ensure_accept_header(scope), receive, send)
            finally:
                _CURRENT_GW_CTX.reset(ctx_token)

    mcp_endpoint = _GatewayMcpAsgiEndpoint()
    app.router.routes.append(
        Route("/mcp", endpoint=mcp_endpoint, methods=["GET", "POST", "DELETE"])
    )
    app.router.routes.append(
        Route("/mcp/{server_id}", endpoint=mcp_endpoint, methods=["GET", "POST", "DELETE"])
    )
    return app


def __getattr__(name: str) -> Any:
    if name == "app":
        return create_app()
    raise AttributeError(name)
