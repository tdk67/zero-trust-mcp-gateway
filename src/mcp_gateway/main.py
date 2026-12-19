"""FastAPI + low-level MCP Streamable HTTP server for mcp-gateway."""

from __future__ import annotations

import contextvars
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

import mcp.types as mcp_types
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from mcp.server.lowlevel import Server
from mcp.server.lowlevel.server import ServerRequestContext
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.routing import Route
from starlette.types import Receive, Scope, Send

from src.mcp_gateway.hitl_routes import build_hitl_router
from src.mcp_gateway.hitl_service import HitlService
from src.mcp_gateway.pin_repository import (
    PostgresToolPinRepository,
    build_authoritative_tool_pins,
    sync_mcp_servers,
)
from src.mcp_gateway.policy_registry import PolicyRegistry
from src.mcp_gateway.proxy import HttpMcpUpstreamClient, McpGatewayProxy
from src.mcp_gateway.repository import PostgresHitlRepository
from src.mcp_gateway.telemetry_routes import (
    TelemetryService,
    build_telemetry_router,
)
from src.mcp_gateway.rules.allowlist import AllowlistRule
from src.mcp_gateway.rules.hitl import HitlRule
from src.mcp_gateway.rules.jwt_auth import JwtAuthRule
from src.mcp_gateway.rules.rate_limit import RateLimiter, RateLimiterPort, RateLimitRule
from src.mcp_gateway.rules.privilege_ceiling import (
    PrivilegeCeilingRule,
    filter_tools_for_principal,
)
from src.mcp_gateway.rules.response_scan import ResponseScanRule
from src.mcp_gateway.rules.schema_validation import SchemaValidationRule
from src.mcp_gateway.rules.tool_pin import ToolPinRule
from src.mcp_gateway.rules.unattended_ceiling import (
    HttpUnattendedActionResolver,
    UnattendedCeilingRule,
)
from src.shared.audit_client import (
    AsyncpgAuditPool,
    AuditClient,
    sanitize_correlation_id,
)
from src.shared.config import AppConfig, load_config
from src.shared.db_pool import HotSwappableAsyncpgPool
from src.shared.errors import (
    DependencyUnavailable,
    ServiceError,
    TokenInvalid,
    service_error_headers,
    service_error_to_http,
)
from src.shared.jwt_auth import HttpTokenIntrospector, JwtAuthAdapter
from src.shared.openbao_client import OpenBaoClient
from src.shared.ports import (
    AuditRepositoryPort,
    ClockPort,
    GatewayPolicyPort,
    HitlRepositoryPort,
    IdentityProviderPort,
    McpUpstreamPort,
    SecretsPort,
    SystemClock,
    TokenIntrospectionPort,
    ToolPinRepositoryPort,
    UnattendedActionResolverPort,
)
from src.shared.schemas import ToolDescriptor, VerifiedPrincipal
from src.shared.service_runtime import (
    LazyHmacKeyProvider,
    LazyKeyProvider,
    asgi_header_value,
    build_healthz_response,
    extract_bearer_token,
    handle_stateless_mcp_request,
    make_openbao_secret_provider,
    register_service_error_handler,
    startup_openbao_from_config,
)
from src.shared.token_cache import TokenExchangeCache


@dataclass(slots=True)
class _GatewayMcpContext:
    principal: VerifiedPrincipal
    raw_token: str
    correlation_id: str
    server_id: str | None
    service_error: ServiceError | None = None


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
        hitl_repo: HitlRepositoryPort | None,
        secrets: SecretsPort | None,
        tool_pin_repo: ToolPinRepositoryPort | None,
        introspector: TokenIntrospectionPort | None,
        action_resolver: UnattendedActionResolverPort | None,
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
        self.hitl_repo = hitl_repo
        self.secrets = secrets
        self.tool_pin_repo = tool_pin_repo
        self.introspector = introspector
        self.action_resolver = action_resolver
        self.openbao_client: OpenBaoClient | None = None
        self.telemetry_service: TelemetryService | None = None
        self.gateway_pool: HotSwappableAsyncpgPool | None = None
        self.audit_writer_pool: AsyncpgAuditPool | None = None
        self.audit_reader_pool: AsyncpgAuditPool | None = None
        self.proxy: McpGatewayProxy | None = None
        self.hitl_service: HitlService | None = None
        self.ready = False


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
    hitl_repo: HitlRepositoryPort | None = None,
    secrets: SecretsPort | None = None,
    tool_pin_repo: ToolPinRepositoryPort | None = None,
    rate_limiter: RateLimiterPort | None = None,
    unattended_rate_limiter: RateLimiterPort | None = None,
    introspector: TokenIntrospectionPort | None = None,
    action_resolver: UnattendedActionResolverPort | None = None,
) -> FastAPI:
    """Create the mcp-gateway FastAPI + low-level MCP Streamable HTTP app."""
    resolved_cfg = cfg if cfg is not None else load_config()
    resolved_clock = clock if clock is not None else SystemClock()
    mcp_gw_cid = resolved_cfg.oidc.client_ids.mcp_gateway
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
        hitl_repo=hitl_repo,
        secrets=secrets,
        tool_pin_repo=tool_pin_repo,
        introspector=introspector,
        action_resolver=action_resolver,
    )

    async def _on_list_tools(
        _ctx: ServerRequestContext[Any], _params: mcp_types.PaginatedRequestParams | None
    ) -> mcp_types.ListToolsResult:
        req_ctx = _CURRENT_GW_CTX.get()
        if req_ctx is None or state.proxy is None:
            raise TokenInvalid("Missing gateway request context")
        try:
            tools = await state.proxy.list_tools(
                principal=req_ctx.principal,
                subject_token=req_ctx.raw_token,
                correlation_id=req_ctx.correlation_id,
                server_id=req_ctx.server_id,
                server_access_verified=req_ctx.server_id is not None,
            )
            return mcp_types.ListToolsResult(tools=tools)
        except ServiceError as exc:
            req_ctx.service_error = exc
            raise

    async def _on_call_tool(
        _ctx: ServerRequestContext[Any], params: mcp_types.CallToolRequestParams
    ) -> mcp_types.CallToolResult:
        req_ctx = _CURRENT_GW_CTX.get()
        if req_ctx is None or state.proxy is None:
            raise TokenInvalid("Missing gateway request context")
        try:
            raw_meta = dict(params.meta) if params.meta else None
            return await state.proxy.call_tool(
                principal=req_ctx.principal,
                subject_token=req_ctx.raw_token,
                raw_tool_name=params.name,
                arguments=dict(params.arguments or {}),
                correlation_id=req_ctx.correlation_id,
                server_id=req_ctx.server_id,
                server_access_verified=req_ctx.server_id is not None,
                meta=raw_meta,
            )
        except ServiceError as exc:
            req_ctx.service_error = exc
            raise

    mcp_server = Server(
        mcp_gw_cid,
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
        owns_introspector = state.introspector is None
        owns_action_resolver = state.action_resolver is None
        if owns_idp or owns_audit:
            bao = await startup_openbao_from_config(resolved_cfg, resolved_clock)
            state.openbao_client = bao
            if state.secrets is None:
                state.secrets = bao

            if owns_idp:
                state.idp = JwtAuthAdapter.from_config(
                    resolved_cfg,
                    clock=resolved_clock,
                    client_id=mcp_gw_cid,
                    client_secret_provider=make_openbao_secret_provider(bao, mcp_gw_cid),
                )

            if state.introspector is None:
                state.introspector = HttpTokenIntrospector.from_config(
                    resolved_cfg,
                    client_id=mcp_gw_cid,
                    client_secret_provider=make_openbao_secret_provider(bao, mcp_gw_cid),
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
                aw_pool = AsyncpgAuditPool.from_config(
                    resolved_cfg,
                    lease_refresher=lambda: bao.get_db_credentials(aw_role),
                )
                ar_pool = AsyncpgAuditPool.from_config(
                    resolved_cfg,
                    lease_refresher=lambda: bao.get_db_credentials(ar_role),
                )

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
                state.hmac_key_provider = LazyHmacKeyProvider(lambda: bao)

            if state.gateway_pool is not None:
                await sync_mcp_servers(state.gateway_pool, resolved_cfg)

        if state.tool_pin_repo is None:
            if state.gateway_pool is None:
                raise RuntimeError(
                    "tool_pin_repo must be configured when gateway_pool is not initialized"
                )
            pg_pins = PostgresToolPinRepository(pool=state.gateway_pool)
            await pg_pins.seed_or_sync(build_authoritative_tool_pins(resolved_cfg))
            state.tool_pin_repo = pg_pins

        if state.hitl_repo is None:
            if state.gateway_pool is None:
                raise RuntimeError(
                    "hitl_repo must be configured when gateway_pool is not initialized"
                )
            state.hitl_repo = PostgresHitlRepository(
                pool=state.gateway_pool,
                clock=resolved_clock,
                executing_timeout_seconds=resolved_cfg.hitl.executing_timeout_seconds,
            )

        if state.gateway_reset_cb is None and state.gateway_pool is not None:
            gateway_pool = state.gateway_pool

            async def _reset_gateway_db() -> None:
                await gateway_pool.execute("DELETE FROM rate_limit_counters", idempotent=True)

            state.gateway_reset_cb = _reset_gateway_db

        if owns_upstream:
            state.upstream = HttpMcpUpstreamClient(resolved_cfg)

        tool_pin_rule = ToolPinRule(cfg=resolved_cfg, pin_repo=state.tool_pin_repo)

        owns_policy = state.policy is None
        if state.policy is None:
            limiter = rate_limiter
            if limiter is None:
                if state.gateway_pool is None:
                    raise RuntimeError(
                        "rate_limiter must be configured when gateway_pool is not initialized"
                    )
                rate_cfg = resolved_cfg.rate_limits.mcp_gateway
                limiter = RateLimiter(
                    pool=state.gateway_pool,
                    clock=resolved_clock,
                    count=rate_cfg.count,
                    time_window_seconds=rate_cfg.time_window_seconds,
                )
            u_limiter = unattended_rate_limiter
            if u_limiter is None:
                if state.gateway_pool is None:
                    raise RuntimeError(
                        "unattended_rate_limiter must be configured when gateway_pool is not initialized"
                    )
                u_rate_cfg = resolved_cfg.mcp_rate_limit_unattended
                u_limiter = RateLimiter(
                    pool=state.gateway_pool,
                    clock=resolved_clock,
                    count=u_rate_cfg.requests_per_window,
                    time_window_seconds=u_rate_cfg.window_seconds,
                )
            if state.action_resolver is None and state.openbao_client is not None:
                bao_for_action = state.openbao_client
                state.action_resolver = HttpUnattendedActionResolver.from_config(
                    resolved_cfg,
                    auth_key_provider=LazyKeyProvider(
                        bao_for_action.get_scheduler_internal_auth_key
                    ),
                    clock=resolved_clock,
                )
            state.policy = PolicyRegistry(
                request_rules=[
                    JwtAuthRule(
                        expected_audience=mcp_gw_cid,
                        idp=state.idp,
                        clock=resolved_clock,
                        leeway_seconds=resolved_cfg.oidc.jwt_leeway_seconds,
                    ),
                    UnattendedCeilingRule(
                        cfg=resolved_cfg,
                        introspector=state.introspector,
                        action_resolver=state.action_resolver,
                    ),
                    RateLimitRule(
                        limiter=limiter,
                        unattended_limiter=u_limiter,
                        unattended_azp=resolved_cfg.oidc.client_ids.agent_scheduler,
                    ),
                    AllowlistRule(resolved_cfg),
                    PrivilegeCeilingRule(resolved_cfg),
                    tool_pin_rule,
                    HitlRule(
                        cfg=resolved_cfg,
                        hitl_repo=state.hitl_repo,
                        clock=resolved_clock,
                    ),
                    SchemaValidationRule(),
                ],
                response_rules=[ResponseScanRule(resolved_cfg)],
            )
        if state.tool_filter is None:
            state.tool_filter = lambda principal, descs: filter_tools_for_principal(
                principal, descs, resolved_cfg
            )

        if state.idp is None or state.upstream is None:
            raise RuntimeError(
                "mcp-gateway requires both idp and upstream dependencies to be initialized"
            )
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
            gateway_reset_cb=state.gateway_reset_cb,
            secrets=state.secrets,
            hitl_repo=state.hitl_repo,
            tool_pin_repo=state.tool_pin_repo,
            tool_pin_rule=tool_pin_rule,
        )
        state.hitl_service = HitlService(
            cfg=resolved_cfg,
            clock=resolved_clock,
            idp=state.idp,
            repo=state.hitl_repo,
            audit=state.audit,
            hmac_key_provider=state.hmac_key_provider,
            sync_lab_epoch=state.proxy.sync_lab_epoch,
        )
        if state.audit is None:
            raise RuntimeError("mcp-gateway requires an audit repository")
        state.telemetry_service = TelemetryService(
            idp=state.idp,
            audit=state.audit,
            telemetry_audience=resolved_cfg.oidc.client_ids.mcp_gateway_telemetry,
            web_app_azp=resolved_cfg.oidc.client_ids.web_app,
            see_all_roles=frozenset(resolved_cfg.mcp_gateway.telemetry_see_all_roles),
            host_scope=resolved_cfg.mcp_gateway.telemetry_scope,
        )
        state.ready = True
        async with session_manager.run():
            try:
                yield
            finally:
                state.ready = False
                if owns_upstream and state.upstream is not None and hasattr(state.upstream, "aclose"):
                    await state.upstream.aclose()
                if owns_idp and state.idp is not None and hasattr(state.idp, "aclose"):
                    await state.idp.aclose()
                if (
                    owns_introspector
                    and state.introspector is not None
                    and hasattr(state.introspector, "aclose")
                ):
                    await state.introspector.aclose()
                if (
                    owns_action_resolver
                    and state.action_resolver is not None
                    and hasattr(state.action_resolver, "aclose")
                ):
                    await state.action_resolver.aclose()
                if state.gateway_pool is not None:
                    await state.gateway_pool.close()
                if state.audit_writer_pool is not None:
                    await state.audit_writer_pool.close()
                if state.audit_reader_pool is not None:
                    await state.audit_reader_pool.close()
                if state.openbao_client is not None:
                    await state.openbao_client.aclose()
                if owns_policy and isinstance(state.policy, PolicyRegistry):
                    await state.policy.aclose()

    app = FastAPI(title=mcp_gw_cid, lifespan=lifespan)
    register_service_error_handler(app)

    app.include_router(build_hitl_router(get_service=lambda: state.hitl_service))
    app.include_router(build_telemetry_router(get_service=lambda: state.telemetry_service))

    @app.get("/healthz")
    async def healthz() -> JSONResponse:
        return build_healthz_response(ready=state.ready, openbao_client=state.openbao_client)

    @app.get("/.well-known/oauth-protected-resource")
    async def oauth_protected_resource() -> JSONResponse:
        excluded = set(resolved_cfg.mcp_gateway.prm_excluded_scopes)
        scopes_supported = [
            sname
            for sname, scfg in resolved_cfg.active_scopes().items()
            if sname not in excluded and not scfg.lab_only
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

    www_authenticate = f'Bearer resource_metadata="{resolved_cfg.mcp_gateway.prm_metadata_url}"'

    class _GatewayMcpAsgiEndpoint:
        async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
            corr_id = sanitize_correlation_id(asgi_header_value(scope, b"x-correlation-id"))
            path_params = scope.get("path_params") or {}
            server_id = path_params.get("server_id")
            auth_header = asgi_header_value(scope, b"authorization")
            try:
                raw_token = extract_bearer_token(auth_header)
                if state.idp is None or state.proxy is None:
                    raise DependencyUnavailable("mcp-gateway not initialized")
                principal = await state.idp.verify_access_token(
                    raw_token, expected_audience=mcp_gw_cid
                )
                if server_id is not None:
                    await state.proxy.verify_server_access(
                        principal=principal,
                        server_id=str(server_id),
                        correlation_id=corr_id,
                    )
            except ServiceError as exc:
                status, body = service_error_to_http(exc, corr_id)
                headers = service_error_headers(exc, corr_id)
                if status == 401:
                    headers["WWW-Authenticate"] = www_authenticate
                resp = JSONResponse(status_code=status, content=body, headers=headers)
                await resp(scope, receive, send)
                return

            gw_ctx = _GatewayMcpContext(
                principal=principal,
                raw_token=raw_token,
                correlation_id=corr_id,
                server_id=str(server_id) if server_id is not None else None,
            )
            ctx_token = _CURRENT_GW_CTX.set(gw_ctx)
            try:
                await handle_stateless_mcp_request(
                    session_manager,
                    scope,
                    receive,
                    send,
                    corr_id=corr_id,
                    get_captured_error=lambda: gw_ctx.service_error,
                    unauthorized_challenge=www_authenticate,
                )
            finally:
                _CURRENT_GW_CTX.reset(ctx_token)

    mcp_endpoint = _GatewayMcpAsgiEndpoint()
    app.router.routes.append(Route("/mcp", endpoint=mcp_endpoint, methods=["POST"]))
    app.router.routes.append(Route("/mcp/{server_id}", endpoint=mcp_endpoint, methods=["POST"]))
    return app
