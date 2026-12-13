"""MCP Gateway upstream client pool and Hop 2 proxy coordinator."""

from __future__ import annotations

import json
import time
from collections.abc import Awaitable, Callable, Sequence
from typing import Any

import jwt as pyjwt
import mcp.types as mcp_types
from mcp import ClientSession
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client

from src.shared.audit_client import build_audit_event, build_token_summary
from src.shared.config import AppConfig
from src.shared.errors import (
    BadRequestError,
    DependencyUnavailable,
    ForbiddenError,
    RateLimitExceededError,
    ServiceError,
)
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

TOOL_SCOPE_MAP: dict[str, str] = {
    "list_my_tickets": "tickets:read_own",
    "create_ticket": "tickets:create",
    "list_all_tickets": "tickets:read_all",
    "triage_ticket": "tickets:triage",
    "issue_refund": "tickets:refund",
    "delete_ticket": "tickets:delete",
}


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


def _mcp_tool_to_descriptor(server_id: str, tool: mcp_types.Tool) -> ToolDescriptor:
    annotations: dict[str, Any] = {}
    if tool.annotations is not None:
        annotations.update(tool.annotations.model_dump(by_alias=True, exclude_none=True))
    if tool.meta:
        annotations.update(dict(tool.meta))
    return ToolDescriptor(
        server_id=server_id,
        name=tool.name,
        title=tool.title,
        description=tool.description or "",
        input_schema=dict(tool.input_schema),
        output_schema=dict(tool.output_schema) if tool.output_schema is not None else None,
        annotations=annotations,
    )


def descriptor_to_mcp_tool(descriptor: ToolDescriptor, *, namespaced: bool) -> mcp_types.Tool:
    """Convert internal ToolDescriptor back to MCP SDK Tool for tools/list output."""
    public_name = (
        f"{descriptor.server_id}.{descriptor.name}" if namespaced else descriptor.name
    )
    std_ann_keys = {
        "title",
        "readOnlyHint",
        "destructiveHint",
        "idempotentHint",
        "openWorldHint",
    }
    std_ann = {k: v for k, v in descriptor.annotations.items() if k in std_ann_keys}
    extra_meta = {k: v for k, v in descriptor.annotations.items() if k not in std_ann_keys}
    return mcp_types.Tool(
        name=public_name,
        title=descriptor.title,
        description=descriptor.description,
        inputSchema=descriptor.input_schema,
        outputSchema=descriptor.output_schema,
        annotations=mcp_types.ToolAnnotations.model_validate(std_ann) if std_ann else None,
        _meta=extra_meta or None,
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
    """Production McpUpstreamPort adapter speaking Streamable HTTP over MCP ClientSession."""

    def __init__(self, cfg: AppConfig) -> None:
        self._cfg = cfg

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
        headers = {"Authorization": f"Bearer {bearer_token}"}
        try:
            async with create_mcp_http_client(headers=headers) as http_client:
                async with streamable_http_client(
                    url, http_client=http_client, terminate_on_close=False
                ) as (read_stream, write_stream):
                    async with ClientSession(read_stream, write_stream) as session:
                        await session.initialize()
                        res = await session.list_tools()
                        return [_mcp_tool_to_descriptor(server_id, t) for t in res.tools]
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
            async with create_mcp_http_client(headers=headers) as http_client:
                async with streamable_http_client(
                    url, http_client=http_client, terminate_on_close=False
                ) as (read_stream, write_stream):
                    async with ClientSession(read_stream, write_stream) as session:
                        await session.initialize()
                        res = await session.call_tool(tool_name, arguments=arguments)
                        content_items: list[dict[str, Any]] = []
                        for item in res.content:
                            content_items.append(
                                item.model_dump(by_alias=True, exclude_none=True)
                            )
                        return {
                            "content": content_items,
                            "structuredContent": res.structured_content,
                            "isError": bool(res.is_error),
                        }
        except ServiceError:
            raise
        except Exception as exc:
            raise DependencyUnavailable(
                f"Upstream MCP call_tool failed for {server_id!r}.{tool_name}: {exc}",
                code="UPSTREAM_MCP_UNAVAILABLE",
                public_message=f"Upstream MCP server {server_id!r} is unavailable.",
            ) from exc


class McpGatewayProxy:
    """Coordinates discovery, policy rules, Hop 2 exchange, upstream forwarding, and audit."""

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

    async def _exchange_hop2(
        self,
        *,
        principal: VerifiedPrincipal,
        subject_token: str,
        op_scope: str,
    ) -> str:
        target_aud = "tickets-mcp-server"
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
        token_summary_override: TokenSummary | None = None,
        injection_flags: Sequence[str] = (),
        pii_redacted_count: int = 0,
    ) -> None:
        if self._audit is None or self._hmac_key_provider is None:
            return
        epoch = await self._audit.current_lab_run_id()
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

    async def _raise_http_decision(
        self,
        *,
        decision_reason: str,
        http_status: int,
        message: str,
        details: dict[str, Any],
    ) -> None:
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
    ) -> None:
        """Validate server allowlist before opening upstream sockets or running MCP session."""
        started = time.monotonic_ns()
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
                )
                await self._raise_http_decision(
                    decision_reason=decision.reason_code,
                    http_status=decision.http_status or 403,
                    message=decision.message or "Server is not allowlisted.",
                    details=decision.details,
                )
        else:
            scfg = self._cfg.active_servers().get(server_id)
            if scfg is None or not scfg.allowlisted:
                await self._record_audit(
                    principal=principal,
                    correlation_id=correlation_id,
                    server_id=server_id,
                    tool_or_route=f"POST /mcp/{server_id}",
                    arguments={},
                    decision=AuditDecision.DENY,
                    reason_code="UNAPPROVED_SERVER",
                    started_ns=started,
                )
                raise ForbiddenError(
                    f"Server {server_id!r} is not allowlisted",
                    code="UNAPPROVED_SERVER",
                    public_message=f"MCP server {server_id!r} is not allowlisted.",
                )

    async def list_tools(
        self,
        *,
        principal: VerifiedPrincipal,
        subject_token: str,
        correlation_id: str,
        server_id: str | None = None,
    ) -> list[mcp_types.Tool]:
        if server_id is not None:
            await self.verify_server_access(
                principal=principal, server_id=server_id, correlation_id=correlation_id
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

        discovery_scope = next(
            (
                sc
                for sc in ("tickets:read_own", "tickets:create", "tickets:read_all", "tickets:triage")
                if sc in principal.effective_permissions
            ),
            "tickets:read_own",
        )
        token_g = await self._exchange_hop2(
            principal=principal,
            subject_token=subject_token,
            op_scope=discovery_scope,
        )

        all_descriptors: list[ToolDescriptor] = []
        for sid in target_servers:
            descriptors = await self._upstream.list_tools(sid, token_g)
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
        target_server, bare_tool = parse_namespaced_tool(
            raw_tool_name, default_server_id=server_id
        )
        namespaced_name = f"{target_server}.{bare_tool}"

        descriptor: ToolDescriptor | None = None
        if self._policy is not None:
            await self.verify_server_access(
                principal=principal, server_id=target_server, correlation_id=correlation_id
            )
            probe_scope = next(
                (
                    sc
                    for sc in ("tickets:read_own", "tickets:create", "tickets:read_all", "tickets:triage")
                    if sc in principal.effective_permissions
                ),
                "tickets:read_own",
            )
            probe_tok_g = await self._exchange_hop2(
                principal=principal,
                subject_token=subject_token,
                op_scope=probe_scope,
            )
            upstream_tools = await self._upstream.list_tools(target_server, probe_tok_g)
            descriptor = next((t for t in upstream_tools if t.name == bare_tool), None)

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
                )
                if decision.http_status is not None:
                    await self._raise_http_decision(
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

        op_scope = TOOL_SCOPE_MAP.get(bare_tool)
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
            )
            return mcp_types.CallToolResult(
                content=[mcp_types.TextContent(type="text", text=json.dumps(err_payload))],
                structuredContent=err_payload,
                isError=True,
            )

        token_g = await self._exchange_hop2(
            principal=principal,
            subject_token=subject_token,
            op_scope=op_scope,
        )
        raw_result = await self._upstream.call_tool(
            target_server,
            bare_tool,
            arguments,
            token_g,
            correlation_id,
        )
        token_g_summary = _extract_token_summary_from_jwt(token_g) or build_token_summary(principal)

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
