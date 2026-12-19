"""HITL step-up assertion signing and lifecycle helper for mcp-gateway."""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Awaitable, Callable
from typing import Any

from src.shared.config import AppConfig
from src.shared.errors import AuditUnavailable, DependencyUnavailable, SecretsUnavailable
from src.shared.ports import ClockPort, HitlRepositoryPort, McpUpstreamPort, SecretsPort
from src.shared.schemas import (
    AuditDecision,
    HitlApprovalRecord,
    HitlAssertionClaims,
    TokenSummary,
    TriggerType,
    VerifiedPrincipal,
)

_LOGGER = logging.getLogger(__name__)


def build_hitl_assertion_claims(
    *,
    cfg: AppConfig,
    clock: ClockPort,
    principal: VerifiedPrincipal,
    claimed: HitlApprovalRecord,
    trigger_type: TriggerType = TriggerType.INTERACTIVE,
) -> HitlAssertionClaims:
    """Construct compact ES256 X-HITL-Assertion claims bound to the claimed approval."""
    now_ts = int(clock.now().timestamp())
    is_unattended = (
        principal.azp == cfg.oidc.client_ids.agent_scheduler
        or trigger_type in (TriggerType.SCHEDULED, TriggerType.RUN_NOW)
    )
    grant_sid = principal.sid if is_unattended else None
    return HitlAssertionClaims(
        iss=cfg.hitl.assertion_issuer,
        aud=cfg.apisix.audience_client_id,
        jti=claimed.approval_id,
        sub=principal.sub,
        ticket_id=claimed.ticket_id,
        amount_cents=claimed.amount_cents,
        reason_sha256=hashlib.sha256(claimed.reason.encode("utf-8")).hexdigest(),
        iat=now_ts,
        exp=now_ts + cfg.hitl.assertion_ttl_seconds,
        trigger_type=trigger_type,
        grant_sid=grant_sid,
    )


async def execute_claimed_hitl_call(
    *,
    cfg: AppConfig,
    clock: ClockPort,
    secrets: SecretsPort | None,
    hitl_repo: HitlRepositoryPort,
    upstream: McpUpstreamPort,
    principal: VerifiedPrincipal,
    claimed: HitlApprovalRecord,
    target_server: str,
    bare_tool: str,
    arguments: dict[str, Any],
    correlation_id: str,
    exchange_hop2: Callable[[], Awaitable[str]],
    extract_token_summary: Callable[[str], TokenSummary],
    ensure_audit_ready: Callable[[], Awaitable[Any]],
    record_audit: Callable[..., Awaitable[None]],
    scan_response: Callable[
        [dict[str, Any]], Awaitable[tuple[dict[str, Any], list[str], int, Any]]
    ]
    | None = None,
    on_http_denial: Callable[..., Any] | None = None,
    meta: dict[str, Any] | None = None,
    trigger_type: TriggerType = TriggerType.INTERACTIVE,
) -> tuple[dict[str, Any], TokenSummary]:
    """Sign X-HITL-Assertion, execute Hop 2 + upstream call, and commit EXECUTED or FAILED."""
    token_g_summary: TokenSummary | None = None
    try:
        if secrets is None:
            raise SecretsUnavailable("OpenBao Transit signing is not configured")
        claims = build_hitl_assertion_claims(
            cfg=cfg,
            clock=clock,
            principal=principal,
            claimed=claimed,
            trigger_type=trigger_type,
        )
        jws = await secrets.sign_hitl_jws(claims)
        token_g = await exchange_hop2()
        token_g_summary = extract_token_summary(token_g)
        call_kwargs: dict[str, Any] = {"hitl_assertion": jws}
        effective_meta = dict(meta) if meta is not None else {}
        effective_meta.setdefault("idempotency_key", f"hitl:{claimed.approval_id}")
        call_kwargs["meta"] = effective_meta
        raw_result = await upstream.call_tool(
            target_server,
            bare_tool,
            arguments,
            token_g,
            correlation_id,
            **call_kwargs,
        )
    except DependencyUnavailable as exc:
        await hitl_repo.mark_failed(claimed.approval_id, clock.now())
        if isinstance(exc, (SecretsUnavailable, AuditUnavailable)):
            try:
                await record_audit(
                    decision=AuditDecision.DENY,
                    reason_code=exc.code,
                    token_summary_override=token_g_summary,
                )
            except Exception:
                _LOGGER.exception(
                    "Failed recording audit event after %s for approval %s",
                    exc.code,
                    claimed.approval_id,
                )
        else:
            await record_audit(
                decision=AuditDecision.DENY,
                reason_code=exc.code,
                token_summary_override=token_g_summary,
            )
        raise
    except Exception:
        await hitl_repo.mark_failed(claimed.approval_id, clock.now())
        await record_audit(
            decision=AuditDecision.DENY,
            reason_code="STEP_UP_EXECUTION_FAILED",
            token_summary_override=token_g_summary,
        )
        raise

    injection_flags: list[str] = []
    pii_redacted_count = 0
    response_denial: Any = None
    if scan_response is not None:
        try:
            (
                raw_result,
                injection_flags,
                pii_redacted_count,
                response_denial,
            ) = await scan_response(raw_result)
        except DependencyUnavailable as exc:
            await hitl_repo.mark_failed(claimed.approval_id, clock.now())
            if not isinstance(exc, AuditUnavailable):
                await record_audit(
                    decision=AuditDecision.DENY,
                    reason_code=exc.code,
                    token_summary_override=token_g_summary,
                )
            raise
        except Exception:
            await hitl_repo.mark_failed(claimed.approval_id, clock.now())
            await record_audit(
                decision=AuditDecision.DENY,
                reason_code="RESPONSE_SCAN_FAILED",
                token_summary_override=token_g_summary,
            )
            raise

    if response_denial is not None and not response_denial.allowed:
        await hitl_repo.mark_failed(claimed.approval_id, clock.now())
        await record_audit(
            decision=response_denial.decision,
            reason_code=response_denial.reason_code,
            token_summary_override=token_g_summary,
            injection_flags=injection_flags,
            pii_redacted_count=pii_redacted_count,
        )
        if response_denial.http_status is not None and on_http_denial is not None:
            on_http_denial(
                decision_reason=response_denial.reason_code,
                http_status=response_denial.http_status,
                message=response_denial.message,
                details=response_denial.details,
            )
        return raw_result, token_g_summary

    if bool(raw_result.get("isError", False)):
        await hitl_repo.mark_failed(claimed.approval_id, clock.now())
        await record_audit(
            decision=AuditDecision.DENY,
            reason_code="UPSTREAM_ERROR",
            token_summary_override=token_g_summary,
            injection_flags=injection_flags,
            pii_redacted_count=pii_redacted_count,
        )
        return raw_result, token_g_summary

    try:
        await ensure_audit_ready()
    except Exception:
        await hitl_repo.mark_failed(claimed.approval_id, clock.now())
        raise

    await hitl_repo.mark_executed(claimed.approval_id, clock.now())
    await record_audit(
        decision=AuditDecision.HITL_APPROVED,
        reason_code="STEP_UP_EXECUTED",
        token_summary_override=token_g_summary,
        injection_flags=injection_flags,
        pii_redacted_count=pii_redacted_count,
    )
    return raw_result, token_g_summary
