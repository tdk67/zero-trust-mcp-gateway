"""MCP Gateway upstream client pool and Hop 2 proxy coordinator."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Awaitable, Callable, Sequence
from typing import Any, NoReturn

import jwt as pyjwt
import mcp.types as mcp_types

from src.shared.audit_client import build_audit_event, build_token_summary
from src.shared.config import AppConfig, McpServerConfig
from src.shared.errors import (
    BadRequestError,
    DependencyUnavailable,
    ForbiddenError,
    RateLimitExceededError,
    ServiceError,
)
from src.shared.mcp_session import StreamableHttpMcpClient, descriptor_to_mcp_tool
from src.shared.ports import (
    AuditRepositoryPort,
    ClockPort,
    GatewayPolicyPort,
    IdentityProviderPort,
    McpUpstreamPort,
    PolicyContext,
)
from src.shared.schemas import (
    AuditDecision,
    RequestedTokenType,
    TokenSummary,
    ToolDescriptor,
    VerifiedPrincipal,
)
from src.shared.token_cache import TokenExchangeCache


def parse_namespaced_tool(
    raw_name: str, default_server_id: str | None = None
) -> tuple[str, str]:
    """Split `<server_id>.<tool_name>` or resolve bare tool name on a targeted server."""
    if "." in raw_name:
        server_id, tool_name = raw_name.split(".", 1)
        if server_id and tool_name:
            return server_id, tool_name
    if default_server_id:
        return default_server_id, raw_name
    raise BadRequestError(
        f"Tool name {raw_name!r} must be namespaced as <server_id>.<tool_name>",
        code="INVALID_TOOL_NAME",
        public_message="Tool name must use <server_id>.<tool_name> format.",
    )


def _extract_token_summary_from_jwt(token: str) -> TokenSummary | None:
    try:
        claims = pyjwt.decode(token, options={"verify_signature": False})
    except pyjwt.PyJWTError:
        return None
    aud_raw = claims.get("aud")
    if isinstance(aud_raw, str):
        aud_list = [aud_raw]
    elif isinstance(aud_raw, list):
        aud_list = [str(a) for a in aud_raw]
    else:
        aud_list = []
    azp = str(claims.get("azp", ""))
    exp_raw = claims.get("exp", 0)
    scope_str = str(claims.get("scope", ""))
    if not azp or not aud_list:
        return None
    return TokenSummary(azp=azp, aud=aud_list, scope=scope_str, exp=int(exp_raw))


class HttpMcpUpstreamClient:
    """Production McpUpstreamPort adapter speaking Streamable HTTP with pooled keep-alive."""

    def __init__(
        self,
        cfg: AppConfig,
        *,
        mcp_client: StreamableHttpMcpClient | None = None,
    ) -> None:
        self._cfg = cfg
        self._owns_client = mcp_client is None
        self._mcp = (
            mcp_client
            if mcp_client is not None
            else StreamableHttpMcpClient(timeout_seconds=float(cfg.timeouts.http_seconds))
        )

    async def aclose(self) -> None:
        if self._owns_client:
            await self._mcp.aclose()

    def _server_url(self, server_id: str) -> str:
        servers = self._cfg.active_servers()
        scfg = servers.get(server_id)
        if scfg is None or not scfg.allowlisted:
            raise ForbiddenError(
                f"Upstream server {server_id!r} is not allowlisted",
                code="UNAPPROVED_SERVER",
                public_message=f"MCP server {server_id!r} is not allowlisted.",
            )
        return scfg.base_url

    async def list_tools(self, server_id: str, bearer_token: str) -> list[ToolDescriptor]:
        url = self._server_url(server_id)
        try:
            return await self._mcp.list_tools(
                url,
                server_id,
                {"Authorization": f"Bearer {bearer_token}"},
            )
        except ServiceError:
            raise
        except Exception as exc:
            raise DependencyUnavailable(
                f"Upstream MCP list_tools failed for {server_id!r}: {exc}",
                code="UPSTREAM_MCP_UNAVAILABLE",
                public_message=f"Upstream MCP server {server_id!r} is unavailable.",
            ) from exc

    async def call_tool(
        self,
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        bearer_token: str,
        correlation_id: str,
        hitl_assertion: str | None = None,
    ) -> dict[str, Any]:
        url = self._server_url(server_id)
        headers: dict[str, str] = {
            "Authorization": f"Bearer {bearer_token}",
            "X-Correlation-Id": correlation_id,
        }
        if hitl_assertion:
            headers["X-HITL-Assertion"] = hitl_assertion

        try:
            return await self._mcp.call_tool(url, tool_name, arguments, headers)
        except ServiceError:
            raise
        except Exception as exc:
            raise DependencyUnavailable(
                f"Upstream MCP call_tool failed for {server_id!r}.{tool_name}: {exc}",
                code="UPSTREAM_MCP_UNAVAILABLE",
                public_message=f"Upstream MCP server {server_id!r} is unavailable.",
            ) from exc


class McpGatewayProxy:
    """Coordinates discovery, policy rules, per-server Hop 2 exchange, caching, and audit."""

    def __init__(
        self,
        *,
        cfg: AppConfig,
        idp: IdentityProviderPort,
        upstream: McpUpstreamPort,
        token_cache: TokenExchangeCache,
        clock: ClockPort,
        audit: AuditRepositoryPort | None = None,
        hmac_key_provider: Callable[[], Awaitable[bytes]] | None = None,
        policy: GatewayPolicyPort | None = None,
        tool_filter: Callable[[VerifiedPrincipal, Sequence[ToolDescriptor]], list[ToolDescriptor]]
        | None = None,
        gateway_reset_cb: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        self._cfg = cfg
        self._idp = idp
        self._upstream = upstream
        self._cache = token_cache
        self._clock = clock
        self._audit = audit
        self._hmac_key_provider = hmac_key_provider
        self._policy = policy
        self._tool_filter = tool_filter
        self._gateway_reset_cb = gateway_reset_cb
        self._descriptor_ttl = float(cfg.mcp_gateway.descriptor_cache_ttl_seconds)
        self._descriptor_cache: dict[str, tuple[list[ToolDescriptor], float]] = {}
        self._epoch_lock = asyncio.Lock()
        self._observed_epoch: int | None = None

    def _require_allowlisted_server(self, server_id: str) -> McpServerConfig:
        scfg = self._cfg.active_servers().get(server_id)
        if scfg is None or not scfg.allowlisted:
            raise ForbiddenError(
                f"Server {server_id!r} is not allowlisted",
                code="UNAPPROVED_SERVER",
                public_message=f"MCP server {server_id!r} is not allowlisted.",
            )
        return scfg

    async def sync_lab_epoch(self) -> int | None:
        """Pull current lab epoch from `audit.lab_epochs` and reset gateway state on epoch bump."""
        if self._audit is None:
            return None
        async with self._epoch_lock:
            current_epoch = await self._audit.current_lab_run_id()
            if self._observed_epoch is None:
                self._observed_epoch = current_epoch
                return current_epoch
            if current_epoch != self._observed_epoch:
                self._cache.clear()
                self._descriptor_cache.clear()
                if self._gateway_reset_cb is not None:
                    await self._gateway_reset_cb()
                self._observed_epoch = current_epoch
            return current_epoch

    def _discovery_scope(self, principal: VerifiedPrincipal) -> str:
        discovery_scopes = self._cfg.mcp_gateway.discovery_scopes
        return next(
            (sc for sc in discovery_scopes if sc in principal.effective_permissions),
            discovery_scopes[0],
        )

    async def _exchange_hop2(
        self,
        *,
        principal: VerifiedPrincipal,
        subject_token: str,
        server_id: str,
        op_scope: str,
    ) -> str:
        scfg = self._require_allowlisted_server(server_id)
        target_aud = scfg.audience
        full_scope = f"aud-{target_aud} {op_scope}"
        exchanged = await self._cache.get_or_exchange(
            sub=principal.sub,
            sid=principal.sid,
            azp=principal.azp,
            audience=target_aud,
            scope=full_scope,
            fetcher=lambda: self._idp.exchange_token(
                subject_token=subject_token,
                audience=target_aud,
                scope=full_scope,
                requested_token_type=RequestedTokenType.REFRESH_TOKEN,
            ),
        )
        return exchanged.access_token

    async def _record_audit(
        self,
        *,
        principal: VerifiedPrincipal,
        correlation_id: str,
        server_id: str | None,
        tool_or_route: str,
        arguments: dict[str, Any] | None,
        decision: AuditDecision,
        reason_code: str,
        started_ns: int,
        lab_run_id: int | None = None,
        token_summary_override: TokenSummary | None = None,
        injection_flags: Sequence[str] = (),
        pii_redacted_count: int = 0,
    ) -> None:
        if self._audit is None or self._hmac_key_provider is None:
            return
        epoch = lab_run_id if lab_run_id is not None else await self._audit.current_lab_run_id()
        hmac_key = await self._hmac_key_provider()
        latency_ms = max(0, int((time.monotonic_ns() - started_ns) // 1_000_000))
        event = build_audit_event(
            lab_run_id=epoch,
            correlation_id=correlation_id,
            clock=self._clock,
            human_sub=principal.sub,
            agent_client_id=principal.azp,
            source_layer="mcp-gateway",
            server_id=server_id,
            tool_or_route=tool_or_route,
            arguments=arguments,
            hmac_key=hmac_key,
            decision=decision,
            reason_code=reason_code,
            latency_ms=latency_ms,
            principal=principal,
            injection_flags=injection_flags,
            pii_redacted_count=pii_redacted_count,
        )
        if token_summary_override is not None:
            event = event.model_copy(update={"token_summary": token_summary_override})
        await self._audit.append_event(event)

    def _raise_http_decision(
        self,
        *,
        decision_reason: str,
        http_status: int,
        message: str,
        details: dict[str, Any],
    ) -> NoReturn:
        if http_status == 429:
            raise RateLimitExceededError(
                message,
                code=decision_reason,
                public_message=message,
                details=details,
            )
        raise ForbiddenError(
            message,
            code=decision_reason,
            public_message=message,
            details=details,
        )

    async def verify_server_access(
        self,
        *,
        principal: VerifiedPrincipal,
        server_id: str,
        correlation_id: str,
        lab_run_id: int | None = None,
    ) -> None:
        """Validate server allowlist before opening upstream sockets or running MCP session."""
        started = time.monotonic_ns()
        epoch = lab_run_id if lab_run_id is not None else await self.sync_lab_epoch()
        if self._policy is not None:
            ctx = PolicyContext(
                correlation_id=correlation_id,
                method="server/connect",
                server_id=server_id,
                tool_name=None,
                arguments={},
                principal=principal,
            )
            decision = await self._policy.evaluate_request(ctx)
            if not decision.allowed:
                await self._record_audit(
                    principal=principal,
                    correlation_id=correlation_id,
                    server_id=server_id,
                    tool_or_route=f"POST /mcp/{server_id}",
                    arguments={},
                    decision=decision.decision,
                    reason_code=decision.reason_code,
                    started_ns=started,
                    lab_run_id=epoch,
                )
                self._raise_http_decision(
                    decision_reason=decision.reason_code,
                    http_status=decision.http_status or 403,
                    message=decision.message or "Server is not allowlisted.",
                    details=decision.details,
                )
        else:
            try:
                self._require_allowlisted_server(server_id)
            except ForbiddenError:
                await self._record_audit(
                    principal=principal,
                    correlation_id=correlation_id,
                    server_id=server_id,
                    tool_or_route=f"POST /mcp/{server_id}",
                    arguments={},
                    decision=AuditDecision.DENY,
                    reason_code="UNAPPROVED_SERVER",
                    started_ns=started,
                    lab_run_id=epoch,
                )
                raise

    async def _fetch_and_cache_descriptors(
        self,
        *,
        server_id: str,
        principal: VerifiedPrincipal,
        subject_token: str,
    ) -> list[ToolDescriptor]:
        discovery_scope = self._discovery_scope(principal)
        token_g = await self._exchange_hop2(
            principal=principal,
            subject_token=subject_token,
            server_id=server_id,
            op_scope=discovery_scope,
        )
        descriptors = await self._upstream.list_tools(server_id, token_g)
        self._descriptor_cache[server_id] = (descriptors, self._clock.now().timestamp())
        return descriptors

    async def _get_descriptor(
        self,
        *,
        server_id: str,
        tool_name: str,
        principal: VerifiedPrincipal,
        subject_token: str,
    ) -> ToolDescriptor | None:
        if self._descriptor_ttl > 0:
            cached = self._descriptor_cache.get(server_id)
            if cached is not None:
                descriptors, cached_at = cached
                if (self._clock.now().timestamp() - cached_at) < self._descriptor_ttl:
                    return next((t for t in descriptors if t.name == tool_name), None)
        descriptors = await self._fetch_and_cache_descriptors(
            server_id=server_id,
            principal=principal,
            subject_token=subject_token,
        )
        return next((t for t in descriptors if t.name == tool_name), None)

    async def list_tools(
        self,
        *,
        principal: VerifiedPrincipal,
        subject_token: str,
        correlation_id: str,
        server_id: str | None = None,
    ) -> list[mcp_types.Tool]:
        epoch = await self.sync_lab_epoch()
        if server_id is not None:
            await self.verify_server_access(
                principal=principal,
                server_id=server_id,
                correlation_id=correlation_id,
                lab_run_id=epoch,
            )
            target_servers = [server_id]
            namespaced = False
        else:
            target_servers = [
                sid
                for sid, scfg in self._cfg.active_servers().items()
                if scfg.allowlisted and not scfg.lab_only
            ]
            namespaced = True

        all_descriptors: list[ToolDescriptor] = []
        for sid in target_servers:
            descriptors = await self._fetch_and_cache_descriptors(
                server_id=sid,
                principal=principal,
                subject_token=subject_token,
            )
            all_descriptors.extend(descriptors)

        if self._tool_filter is not None:
            all_descriptors = self._tool_filter(principal, all_descriptors)

        return [descriptor_to_mcp_tool(d, namespaced=namespaced) for d in all_descriptors]

    async def call_tool(
        self,
        *,
        principal: VerifiedPrincipal,
        subject_token: str,
        raw_tool_name: str,
        arguments: dict[str, Any],
        correlation_id: str,
        server_id: str | None = None,
    ) -> mcp_types.CallToolResult:
        started = time.monotonic_ns()
        epoch = await self.sync_lab_epoch()
        target_server, bare_tool = parse_namespaced_tool(
            raw_tool_name, default_server_id=server_id
        )
        namespaced_name = f"{target_server}.{bare_tool}"

        descriptor: ToolDescriptor | None = None
        if self._policy is not None:
            await self.verify_server_access(
                principal=principal,
                server_id=target_server,
                correlation_id=correlation_id,
                lab_run_id=epoch,
            )
            descriptor = await self._get_descriptor(
                server_id=target_server,
                tool_name=bare_tool,
                principal=principal,
                subject_token=subject_token,
            )

            ctx = PolicyContext(
                correlation_id=correlation_id,
                method="tools/call",
                server_id=target_server,
                tool_name=bare_tool,
                arguments=dict(arguments),
                principal=principal,
                descriptor=descriptor,
            )
            decision = await self._policy.evaluate_request(ctx)
            if not decision.allowed:
                await self._record_audit(
                    principal=principal,
                    correlation_id=correlation_id,
                    server_id=target_server,
                    tool_or_route=namespaced_name,
                    arguments=arguments,
                    decision=decision.decision,
                    reason_code=decision.reason_code,
                    started_ns=started,
                    lab_run_id=epoch,
                )
                if decision.http_status is not None:
                    self._raise_http_decision(
                        decision_reason=decision.reason_code,
                        http_status=decision.http_status,
                        message=decision.message,
                        details=decision.details,
                    )
                err_payload = {
                    "error_code": decision.reason_code,
                    "message": decision.message,
                    "correlation_id": correlation_id,
                    **decision.details,
                }
                return mcp_types.CallToolResult(
                    content=[mcp_types.TextContent(type="text", text=json.dumps(err_payload))],
                    structuredContent=err_payload,
                    isError=True,
                )

        op_scope = self._cfg.mcp_gateway.tool_scopes.get(bare_tool)
        if op_scope is None:
            err_payload = {
                "error_code": "UNKNOWN_TOOL",
                "message": f"Unknown tool: {namespaced_name}",
                "correlation_id": correlation_id,
            }
            await self._record_audit(
                principal=principal,
                correlation_id=correlation_id,
                server_id=target_server,
                tool_or_route=namespaced_name,
                arguments=arguments,
                decision=AuditDecision.DENY,
                reason_code="UNKNOWN_TOOL",
                started_ns=started,
                lab_run_id=epoch,
            )
            return mcp_types.CallToolResult(
                content=[mcp_types.TextContent(type="text", text=json.dumps(err_payload))],
                structuredContent=err_payload,
                isError=True,
            )

        token_g = await self._exchange_hop2(
            principal=principal,
            subject_token=subject_token,
            server_id=target_server,
            op_scope=op_scope,
        )
        token_g_summary = _extract_token_summary_from_jwt(token_g) or build_token_summary(principal)
        try:
            raw_result = await self._upstream.call_tool(
                target_server,
                bare_tool,
                arguments,
                token_g,
                correlation_id,
            )
        except DependencyUnavailable:
            await self._record_audit(
                principal=principal,
                correlation_id=correlation_id,
                server_id=target_server,
                tool_or_route=namespaced_name,
                arguments=arguments,
                decision=AuditDecision.DENY,
                reason_code="UPSTREAM_MCP_UNAVAILABLE",
                started_ns=started,
                lab_run_id=epoch,
                token_summary_override=token_g_summary,
            )
            raise

        is_err = bool(raw_result.get("isError", False))
        await self._record_audit(
            principal=principal,
            correlation_id=correlation_id,
            server_id=target_server,
            tool_or_route=namespaced_name,
            arguments=arguments,
            decision=AuditDecision.DENY if is_err else AuditDecision.ALLOW,
            reason_code="UPSTREAM_ERROR" if is_err else "TOOL_CALL_OK",
            started_ns=started,
            lab_run_id=epoch,
            token_summary_override=token_g_summary,
        )
        content_blocks = [
            mcp_types.TextContent(type="text", text=str(block.get("text", "")))
            for block in raw_result.get("content", [])
            if isinstance(block, dict) and block.get("type") == "text"
        ]
        if not content_blocks:
            content_blocks = [
                mcp_types.TextContent(
                    type="text",
                    text=json.dumps(raw_result.get("structuredContent") or {}),
                )
            ]
        return mcp_types.CallToolResult(
            content=content_blocks,
            structuredContent=raw_result.get("structuredContent"),
            isError=is_err,
        )
