"""Response policy evaluation, fail-closed sanitization, and MCP CallToolResult rendering."""

from __future__ import annotations

import json
import logging
from collections.abc import Awaitable, Callable
from typing import Any

import mcp.types as mcp_types

from src.shared.errors import AuditUnavailable, DependencyUnavailable, ServiceError
from src.shared.ports import GatewayPolicyPort, McpUpstreamPort, PolicyContext
from src.shared.schemas import (
    AuditDecision,
    PolicyDecision,
    TokenSummary,
    ToolDescriptor,
    VerifiedPrincipal,
)

_LOGGER = logging.getLogger(__name__)


async def apply_response_policy(
    *,
    policy: GatewayPolicyPort | None,
    max_response_bytes: int | None = None,
    correlation_id: str,
    server_id: str,
    tool_name: str,
    arguments: dict[str, Any],
    principal: VerifiedPrincipal,
    descriptor: ToolDescriptor | None,
    raw_result: dict[str, Any],
) -> tuple[dict[str, Any], list[str], int, PolicyDecision | None]:
    """Run response rules safely; enforce byte cap, catch exceptions, and handle denials."""
    if max_response_bytes is not None:
        payload_bytes = len(json.dumps(raw_result, ensure_ascii=False).encode("utf-8"))
        if payload_bytes > max_response_bytes:
            raise DependencyUnavailable(
                f"Upstream response size {payload_bytes} exceeds max_response_bytes ({max_response_bytes})",
                code="RESPONSE_TOO_LARGE",
                public_message="Tool response exceeded allowed size limit.",
            )

    if policy is None:
        return raw_result, [], 0, None

    resp_ctx = PolicyContext(
        correlation_id=correlation_id,
        method="tools/call",
        server_id=server_id,
        tool_name=tool_name,
        arguments=arguments,
        principal=principal,
        descriptor=descriptor,
        raw_result=raw_result,
    )
    try:
        decision = await policy.evaluate_response(resp_ctx)
    except ServiceError:
        raise
    except Exception as exc:
        _LOGGER.exception("Unexpected response-policy evaluation error: %s", exc)
        raise DependencyUnavailable(
            f"Response security scan failed: {exc}",
            code="RESPONSE_SCAN_FAILED",
            public_message="Tool response failed security verification.",
        ) from exc

    flags = [str(f) for f in resp_ctx.metadata.get("injection_flags", ())]
    redacted_count = int(resp_ctx.metadata.get("pii_redacted_count", 0))

    if not decision.allowed:
        err_payload = {
            "error_code": decision.reason_code,
            "message": decision.message or "Response blocked by security policy.",
            "correlation_id": correlation_id,
            **decision.details,
        }
        blocked_result: dict[str, Any] = {
            "content": [{"type": "text", "text": json.dumps(err_payload)}],
            "structuredContent": err_payload,
            "isError": True,
        }
        return blocked_result, flags, redacted_count, decision

    sanitized = resp_ctx.raw_result if resp_ctx.raw_result is not None else raw_result
    return sanitized, flags, redacted_count, None


def build_mcp_call_result(raw_result: dict[str, Any]) -> mcp_types.CallToolResult:
    """Serialize sanitized gateway raw_result safely into mcp.types.CallToolResult."""
    is_err = bool(raw_result.get("isError", False))
    raw_content = raw_result.get("content") or []
    content_blocks = [
        mcp_types.TextContent(type="text", text=str(block.get("text", "")))
        for block in raw_content
        if isinstance(block, dict)
        and block.get("type") == "text"
        and block.get("text") is not None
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


async def execute_standard_tool_call(
    *,
    upstream: McpUpstreamPort,
    target_server: str,
    bare_tool: str,
    arguments: dict[str, Any],
    correlation_id: str,
    exchange_hop2: Callable[[], Awaitable[str]],
    extract_token_summary: Callable[[str], TokenSummary],
    scan_response: Callable[
        [dict[str, Any]], Awaitable[tuple[dict[str, Any], list[str], int, PolicyDecision | None]]
    ],
    record_audit: Callable[..., Awaitable[None]],
    on_http_denial: Callable[..., Any],
    meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute standard (non-HITL) Hop 2 call, run response policy fail-closed, and audit."""
    try:
        token_g = await exchange_hop2()
        token_g_summary = extract_token_summary(token_g)
    except ServiceError as exc:
        if not isinstance(exc, AuditUnavailable):
            await record_audit(
                decision=AuditDecision.DENY,
                reason_code=exc.code,
                token_summary_override=None,
            )
        raise

    try:
        call_kwargs: dict[str, Any] = {}
        if meta is not None:
            call_kwargs["meta"] = meta
        raw_result = await upstream.call_tool(
            target_server,
            bare_tool,
            arguments,
            token_g,
            correlation_id,
            **call_kwargs,
        )
    except DependencyUnavailable:
        await record_audit(
            decision=AuditDecision.DENY,
            reason_code="UPSTREAM_MCP_UNAVAILABLE",
            token_summary_override=token_g_summary,
        )
        raise

    try:
        raw_result, injection_flags, pii_redacted_count, response_denial = await scan_response(
            raw_result
        )
    except ServiceError as exc:
        if not isinstance(exc, AuditUnavailable):
            await record_audit(
                decision=AuditDecision.DENY,
                reason_code=exc.code,
                token_summary_override=token_g_summary,
            )
        raise

    if response_denial is not None and not response_denial.allowed:
        await record_audit(
            decision=response_denial.decision,
            reason_code=response_denial.reason_code,
            token_summary_override=token_g_summary,
            injection_flags=injection_flags,
            pii_redacted_count=pii_redacted_count,
        )
        if response_denial.http_status is not None:
            on_http_denial(
                decision_reason=response_denial.reason_code,
                http_status=response_denial.http_status,
                message=response_denial.message,
                details=response_denial.details,
            )
        return raw_result

    is_err = bool(raw_result.get("isError", False))
    await record_audit(
        decision=AuditDecision.DENY if is_err else AuditDecision.ALLOW,
        reason_code="UPSTREAM_ERROR" if is_err else "TOOL_CALL_OK",
        token_summary_override=token_g_summary,
        injection_flags=injection_flags,
        pii_redacted_count=pii_redacted_count,
    )
    return raw_result
