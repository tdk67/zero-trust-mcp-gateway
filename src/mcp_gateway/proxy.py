"""MCP Gateway upstream client pool and Hop 2 proxy coordinator."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Awaitable, Callable, Sequence
from typing import Any, NoReturn

import mcp.types as mcp_types

from src.mcp_gateway.hitl_executor import execute_claimed_hitl_call
from src.mcp_gateway.pin_repository import build_authoritative_tool_pins
from src.mcp_gateway.response_pipeline import (
    apply_response_policy,
    build_mcp_call_result,
    execute_standard_tool_call,
)
from src.mcp_gateway.rules.tool_pin import ToolPinRule
from src.mcp_gateway.upstream_client import (
    HttpMcpUpstreamClient,
    extract_safe_mcp_meta,
    parse_namespaced_tool,
    require_token_summary_from_jwt,
)
from src.shared.audit_client import build_audit_event
from src.shared.config import AppConfig, McpServerConfig
from src.shared.errors import (
    AuditUnavailable,
    AuthError,
    DependencyUnavailable,
    ForbiddenError,
    RateLimitExceededError,
    SecretsUnavailable,
    ServiceError,
)
from src.shared.mcp_session import descriptor_to_mcp_tool
from src.shared.ports import (
    AuditRepositoryPort,
    ClockPort,
    GatewayPolicyPort,
    HitlRepositoryPort,
    IdentityProviderPort,
    McpUpstreamPort,
    PolicyContext,
    SecretsPort,
    ToolPinRepositoryPort,
)
from src.shared.schemas import (
    AuditDecision,
    HitlApprovalRecord,
    RequestedTokenType,
    TokenSummary,
    ToolDescriptor,
    TriggerType,
    VerifiedPrincipal,
)
from src.shared.token_cache import TokenExchangeCache


__all__ = ["HttpMcpUpstreamClient", "McpGatewayProxy", "parse_namespaced_tool"]


# Policy denials keep their HTTP status: 401 (missing/expired token) stays 401 so the
# edge adds WWW-Authenticate; 429 carries Retry-After; everything else is 403.
_DECISION_ERRORS: dict[int, type[ServiceError]] = {
    401: AuthError,
    429: RateLimitExceededError,
    503: DependencyUnavailable,
}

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
        secrets: SecretsPort | None = None,
        hitl_repo: HitlRepositoryPort | None = None,
        tool_pin_repo: ToolPinRepositoryPort | None = None,
        tool_pin_rule: ToolPinRule | None = None,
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
        self._secrets = secrets
        self._hitl_repo = hitl_repo
        self._tool_pin_repo = tool_pin_repo
        self._tool_pin_rule = tool_pin_rule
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
                if self._hitl_repo is not None:
                    await self._hitl_repo.clear_all()
                if self._tool_pin_repo is not None:
                    await self._tool_pin_repo.reset_pins(
                        build_authoritative_tool_pins(self._cfg)
                    )
                if self._gateway_reset_cb is not None:
                    await self._gateway_reset_cb()
                self._descriptor_cache.clear()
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

    async def _require_audit_ready(
        self, lab_run_id: int | None = None
    ) -> tuple[AuditRepositoryPort, bytes, int]:
        if self._audit is None or self._hmac_key_provider is None:
            raise AuditUnavailable(
                "Audit logging is not configured for mcp-gateway",
                log_context={"layer": "mcp-gateway"},
            )
        epoch = lab_run_id if lab_run_id is not None else await self._audit.current_lab_run_id()
        hmac_key = await self._hmac_key_provider()
        return self._audit, hmac_key, epoch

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
        hmac_key: bytes | None = None,
        token_summary_override: TokenSummary | None = None,
        injection_flags: Sequence[str] = (),
        pii_redacted_count: int = 0,
        trigger_type: TriggerType = TriggerType.INTERACTIVE,
        grant_id: str | None = None,
        schedule_id: str | None = None,
        run_id: str | None = None,
    ) -> None:
        audit, resolved_key, epoch = (
            (self._audit, hmac_key, lab_run_id)
            if (self._audit is not None and hmac_key is not None and lab_run_id is not None)
            else await self._require_audit_ready(lab_run_id=lab_run_id)
        )
        if audit is None:
            raise AuditUnavailable("Audit repository is not configured for mcp-gateway")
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
            hmac_key=resolved_key,
            decision=decision,
            reason_code=reason_code,
            latency_ms=latency_ms,
            principal=principal,
            injection_flags=injection_flags,
            pii_redacted_count=pii_redacted_count,
            trigger_type=trigger_type,
            grant_id=grant_id,
            schedule_id=schedule_id,
            run_id=run_id,
        )
        if token_summary_override is not None:
            event = event.model_copy(update={"token_summary": token_summary_override})
        await audit.append_event(event)

    def _raise_http_decision(
        self,
        *,
        decision_reason: str,
        http_status: int,
        message: str,
        details: dict[str, Any],
    ) -> NoReturn:
        error_cls = _DECISION_ERRORS.get(http_status, ForbiddenError)
        raise error_cls(
            message,
            code=decision_reason,
            http_status=http_status,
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
        start_epoch = self._observed_epoch
        discovery_scope = self._discovery_scope(principal)
        token_g = await self._exchange_hop2(
            principal=principal,
            subject_token=subject_token,
            server_id=server_id,
            op_scope=discovery_scope,
        )
        descriptors = await self._upstream.list_tools(server_id, token_g)
        if self._observed_epoch == start_epoch:
            self._descriptor_cache[server_id] = (descriptors, self._clock.now().timestamp())
        return descriptors

    async def _fetch_descriptors_audited(
        self,
        *,
        server_id: str,
        principal: VerifiedPrincipal,
        subject_token: str,
        correlation_id: str,
        tool_or_route: str,
        arguments: dict[str, Any],
        started_ns: int,
        lab_run_id: int,
        hmac_key: bytes,
    ) -> list[ToolDescriptor]:
        try:
            return await self._fetch_and_cache_descriptors(
                server_id=server_id,
                principal=principal,
                subject_token=subject_token,
            )
        except ServiceError as exc:
            if not isinstance(exc, AuditUnavailable):
                await self._record_audit(
                    principal=principal,
                    correlation_id=correlation_id,
                    server_id=server_id,
                    tool_or_route=tool_or_route,
                    arguments=arguments,
                    decision=AuditDecision.DENY,
                    reason_code=exc.code,
                    started_ns=started_ns,
                    lab_run_id=lab_run_id,
                    hmac_key=hmac_key,
                )
            raise

    async def _get_descriptor_audited(
        self,
        *,
        server_id: str,
        tool_name: str,
        principal: VerifiedPrincipal,
        subject_token: str,
        correlation_id: str,
        tool_or_route: str,
        arguments: dict[str, Any],
        started_ns: int,
        lab_run_id: int,
        hmac_key: bytes,
    ) -> ToolDescriptor | None:
        if self._descriptor_ttl > 0:
            cached = self._descriptor_cache.get(server_id)
            if cached is not None:
                descriptors, cached_at = cached
                if (self._clock.now().timestamp() - cached_at) < self._descriptor_ttl:
                    return next((t for t in descriptors if t.name == tool_name), None)
        descriptors = await self._fetch_descriptors_audited(
            server_id=server_id,
            principal=principal,
            subject_token=subject_token,
            correlation_id=correlation_id,
            tool_or_route=tool_or_route,
            arguments=arguments,
            started_ns=started_ns,
            lab_run_id=lab_run_id,
            hmac_key=hmac_key,
        )
        return next((t for t in descriptors if t.name == tool_name), None)

    async def list_tools(
        self,
        *,
        principal: VerifiedPrincipal,
        subject_token: str,
        correlation_id: str,
        server_id: str | None = None,
        server_access_verified: bool = False,
    ) -> list[mcp_types.Tool]:
        started = time.monotonic_ns()
        epoch = await self.sync_lab_epoch()
        _, pre_hmac_key, resolved_epoch = await self._require_audit_ready(lab_run_id=epoch)
        if server_id is not None:
            if not server_access_verified:
                await self.verify_server_access(
                    principal=principal,
                    server_id=server_id,
                    correlation_id=correlation_id,
                    lab_run_id=resolved_epoch,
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
            descriptors = await self._fetch_descriptors_audited(
                server_id=sid,
                principal=principal,
                subject_token=subject_token,
                correlation_id=correlation_id,
                tool_or_route="tools/list" if server_id is None else f"POST /mcp/{sid}",
                arguments={},
                started_ns=started,
                lab_run_id=resolved_epoch,
                hmac_key=pre_hmac_key,
            )
            all_descriptors.extend(descriptors)

        if self._tool_pin_rule is not None:

            async def _audit_pin_rejection(
                desc: ToolDescriptor, decision: AuditDecision, reason: str
            ) -> None:
                await self._record_audit(
                    principal=principal,
                    correlation_id=correlation_id,
                    server_id=desc.server_id,
                    tool_or_route=f"{desc.server_id}.{desc.name}",
                    arguments={},
                    decision=decision,
                    reason_code=reason,
                    started_ns=started,
                    lab_run_id=resolved_epoch,
                    hmac_key=pre_hmac_key,
                )

            all_descriptors = await self._tool_pin_rule.filter_and_audit_descriptors(
                all_descriptors,
                record_rejection=_audit_pin_rejection,
            )

        if self._tool_filter is not None:
            all_descriptors = self._tool_filter(principal, all_descriptors)

        return [descriptor_to_mcp_tool(d, namespaced=namespaced) for d in all_descriptors]

    async def _apply_response_policy(
        self,
        *,
        correlation_id: str,
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        principal: VerifiedPrincipal,
        descriptor: ToolDescriptor | None,
        raw_result: dict[str, Any],
    ) -> tuple[dict[str, Any], list[str], int, Any]:
        return await apply_response_policy(
            policy=self._policy,
            max_response_bytes=self._cfg.mcp_gateway.max_response_bytes,
            correlation_id=correlation_id,
            server_id=server_id,
            tool_name=tool_name,
            arguments=arguments,
            principal=principal,
            descriptor=descriptor,
            raw_result=raw_result,
        )

    async def call_tool(
        self,
        *,
        principal: VerifiedPrincipal,
        subject_token: str,
        raw_tool_name: str,
        arguments: dict[str, Any],
        correlation_id: str,
        server_id: str | None = None,
        server_access_verified: bool = False,
        meta: dict[str, Any] | None = None,
    ) -> mcp_types.CallToolResult:
        started = time.monotonic_ns()
        safe_meta = extract_safe_mcp_meta(meta)
        raw_trigger = safe_meta.get("trigger_type")
        if principal.azp == "agent-scheduler":
            trigger_type = (
                TriggerType(raw_trigger)
                if raw_trigger in (TriggerType.SCHEDULED.value, TriggerType.RUN_NOW.value)
                else TriggerType.SCHEDULED
            )
        else:
            trigger_type = TriggerType.INTERACTIVE
        grant_id = safe_meta.get("grant_id")
        schedule_id = safe_meta.get("schedule_id")
        run_id = safe_meta.get("run_id")
        epoch = await self.sync_lab_epoch()
        _, pre_hmac_key, resolved_epoch = await self._require_audit_ready(lab_run_id=epoch)
        try:
            target_server, bare_tool = parse_namespaced_tool(
                raw_tool_name, default_server_id=server_id
            )
        except ServiceError as exc:
            await self._record_audit(
                principal=principal,
                correlation_id=correlation_id,
                server_id=server_id,
                tool_or_route=raw_tool_name,
                arguments=arguments,
                decision=AuditDecision.DENY,
                reason_code=exc.code,
                started_ns=started,
                lab_run_id=resolved_epoch,
                hmac_key=pre_hmac_key,
                trigger_type=trigger_type,
                grant_id=grant_id,
                schedule_id=schedule_id,
                run_id=run_id,
            )
            raise
        namespaced_name = f"{target_server}.{bare_tool}"

        descriptor: ToolDescriptor | None = None
        effective_args = dict(arguments)
        hitl_claimed: HitlApprovalRecord | None = None
        if (
            bare_tool in self._cfg.mcp_gateway.hitl_tools
            and "approval_id" in arguments
        ):
            if self._secrets is None:
                raise SecretsUnavailable("OpenBao Transit signing is not configured")
            if self._hitl_repo is None:
                raise DependencyUnavailable("mcp-gateway HITL repository is not configured")

        if self._policy is not None:
            if not (server_access_verified and server_id == target_server):
                await self.verify_server_access(
                    principal=principal,
                    server_id=target_server,
                    correlation_id=correlation_id,
                    lab_run_id=resolved_epoch,
                )
            descriptor = await self._get_descriptor_audited(
                server_id=target_server,
                tool_name=bare_tool,
                principal=principal,
                subject_token=subject_token,
                correlation_id=correlation_id,
                tool_or_route=namespaced_name,
                arguments=arguments,
                started_ns=started,
                lab_run_id=resolved_epoch,
                hmac_key=pre_hmac_key,
            )

            ctx = PolicyContext(
                correlation_id=correlation_id,
                method="tools/call",
                server_id=target_server,
                tool_name=bare_tool,
                arguments=dict(arguments),
                principal=principal,
                descriptor=descriptor,
                metadata={
                    "bearer_token": subject_token,
                    "mcp_meta": safe_meta,
                    "trigger_type": trigger_type.value,
                },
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
                    lab_run_id=resolved_epoch,
                    hmac_key=pre_hmac_key,
                    trigger_type=trigger_type,
                    grant_id=grant_id,
                    schedule_id=schedule_id,
                    run_id=run_id,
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
            effective_args = dict(ctx.arguments)
            claimed_obj = ctx.metadata.get("hitl_claimed")
            if isinstance(claimed_obj, HitlApprovalRecord):
                hitl_claimed = claimed_obj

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
                arguments=effective_args,
                decision=AuditDecision.DENY,
                reason_code="UNKNOWN_TOOL",
                started_ns=started,
                lab_run_id=resolved_epoch,
                hmac_key=pre_hmac_key,
                trigger_type=trigger_type,
                grant_id=grant_id,
                schedule_id=schedule_id,
                run_id=run_id,
            )
            return mcp_types.CallToolResult(
                content=[mcp_types.TextContent(type="text", text=json.dumps(err_payload))],
                structuredContent=err_payload,
                isError=True,
            )

        async def _audit_call(
            *,
            decision: AuditDecision,
            reason_code: str,
            token_summary_override: TokenSummary | None,
            injection_flags: Sequence[str] = (),
            pii_redacted_count: int = 0,
        ) -> None:
            await self._record_audit(
                principal=principal,
                correlation_id=correlation_id,
                server_id=target_server,
                tool_or_route=namespaced_name,
                arguments=effective_args,
                decision=decision,
                reason_code=reason_code,
                started_ns=started,
                lab_run_id=resolved_epoch,
                hmac_key=pre_hmac_key,
                token_summary_override=token_summary_override,
                injection_flags=injection_flags,
                pii_redacted_count=pii_redacted_count,
                trigger_type=trigger_type,
                grant_id=grant_id,
                schedule_id=schedule_id,
                run_id=run_id,
            )

        def _scan_call_response(res: dict[str, Any]) -> Awaitable[Any]:
            return self._apply_response_policy(
                correlation_id=correlation_id,
                server_id=target_server,
                tool_name=bare_tool,
                arguments=effective_args,
                principal=principal,
                descriptor=descriptor,
                raw_result=res,
            )

        if hitl_claimed is not None:
            if self._hitl_repo is None:
                raise DependencyUnavailable("mcp-gateway HITL repository is not configured")

            raw_result, _ = await execute_claimed_hitl_call(
                cfg=self._cfg,
                clock=self._clock,
                secrets=self._secrets,
                hitl_repo=self._hitl_repo,
                upstream=self._upstream,
                principal=principal,
                claimed=hitl_claimed,
                target_server=target_server,
                bare_tool=bare_tool,
                arguments=effective_args,
                correlation_id=correlation_id,
                exchange_hop2=lambda: self._exchange_hop2(
                    principal=principal,
                    subject_token=subject_token,
                    server_id=target_server,
                    op_scope=op_scope,
                ),
                extract_token_summary=require_token_summary_from_jwt,
                ensure_audit_ready=lambda: self._require_audit_ready(lab_run_id=resolved_epoch),
                record_audit=_audit_call,
                scan_response=_scan_call_response,
                on_http_denial=self._raise_http_decision,
                meta=safe_meta or None,
                trigger_type=trigger_type,
            )
        else:
            raw_result = await execute_standard_tool_call(
                upstream=self._upstream,
                target_server=target_server,
                bare_tool=bare_tool,
                arguments=effective_args,
                correlation_id=correlation_id,
                exchange_hop2=lambda: self._exchange_hop2(
                    principal=principal,
                    subject_token=subject_token,
                    server_id=target_server,
                    op_scope=op_scope,
                ),
                extract_token_summary=require_token_summary_from_jwt,
                scan_response=_scan_call_response,
                record_audit=_audit_call,
                on_http_denial=self._raise_http_decision,
                meta=safe_meta or None,
            )
        return build_mcp_call_result(raw_result)
