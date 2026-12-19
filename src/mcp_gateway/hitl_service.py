"""Domain service layer for human-only HITL approval operations (API -> Service -> Repo)."""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

from src.shared.audit_client import build_audit_event
from src.shared.config import AppConfig
from src.shared.errors import (
    AuditUnavailable,
    BadRequestError,
    ConflictError,
    ForbiddenError,
    NotFoundError,
)
from src.shared.ports import (
    AuditRepositoryPort,
    ClockPort,
    HitlRepositoryPort,
    IdentityProviderPort,
)
from src.shared.schemas import (
    AuditDecision,
    HitlApprovalRecord,
    VerifiedPrincipal,
)


class HitlService:
    """Authoritative HITL authorization, epoch sync, audit, and state orchestration."""

    def __init__(
        self,
        *,
        cfg: AppConfig,
        clock: ClockPort,
        idp: IdentityProviderPort,
        repo: HitlRepositoryPort,
        audit: AuditRepositoryPort | None,
        hmac_key_provider: Callable[[], Awaitable[bytes]] | None,
        sync_lab_epoch: Callable[[], Awaitable[int | None]],
    ) -> None:
        self._cfg = cfg
        self._clock = clock
        self._idp = idp
        self._repo = repo
        self._audit = audit
        self._hmac_key_provider = hmac_key_provider
        self._sync_lab_epoch = sync_lab_epoch
        self._hitl_aud = cfg.oidc.client_ids.mcp_gateway_hitl
        self._web_app_cid = cfg.oidc.client_ids.web_app
        self._unattended_azp = cfg.oidc.client_ids.agent_scheduler
        self._require_distinct = cfg.hitl.require_distinct_approver
        self._hitl_scope = cfg.hitl.decide_scope
        self._allowed_roles = frozenset(cfg.active_scopes()[self._hitl_scope].allowed_roles)

    async def _require_audit_ready(
        self, *, route: str, lab_run_id: int | None = None
    ) -> tuple[AuditRepositoryPort, bytes, int]:
        if self._audit is None or self._hmac_key_provider is None:
            raise AuditUnavailable(
                "Audit logging is not configured for HITL operations",
                log_context={"route": route},
            )
        hmac_key = await self._hmac_key_provider()
        epoch = lab_run_id if lab_run_id is not None else await self._audit.current_lab_run_id()
        return self._audit, hmac_key, epoch

    async def _record_audit(
        self,
        *,
        principal: VerifiedPrincipal,
        correlation_id: str,
        route: str,
        arguments: Mapping[str, Any] | None,
        decision: AuditDecision,
        reason_code: str,
        started_ns: int,
        lab_run_id: int | None = None,
        hmac_key: bytes | None = None,
    ) -> None:
        audit, resolved_key, epoch = (
            (self._audit, hmac_key, lab_run_id)
            if (self._audit is not None and hmac_key is not None and lab_run_id is not None)
            else await self._require_audit_ready(route=route, lab_run_id=lab_run_id)
        )
        if audit is None:
            raise AuditUnavailable("Audit repository is not configured for HITL operations")
        latency_ms = max(0, int((time.monotonic_ns() - started_ns) // 1_000_000))
        event = build_audit_event(
            lab_run_id=epoch,
            correlation_id=correlation_id,
            clock=self._clock,
            human_sub=principal.sub,
            agent_client_id=principal.azp,
            source_layer="mcp-gateway",
            server_id=None,
            tool_or_route=route,
            arguments=arguments,
            hmac_key=resolved_key,
            decision=decision,
            reason_code=reason_code,
            latency_ms=latency_ms,
            principal=principal,
        )
        await audit.append_event(event)

    async def _authorize_manager(
        self,
        *,
        bearer_token: str,
        correlation_id: str,
        route: str,
        arguments: Mapping[str, Any] | None,
        started_ns: int,
    ) -> tuple[VerifiedPrincipal, int, bytes]:
        # Verify token signature, audience, and email_verified BEFORE touching DB/epoch state.
        principal = await self._idp.verify_access_token(
            bearer_token, expected_audience=self._hitl_aud
        )

        if principal.azp != self._web_app_cid:
            await self._record_audit(
                principal=principal,
                correlation_id=correlation_id,
                route=route,
                arguments=arguments,
                decision=AuditDecision.DENY,
                reason_code="HITL_CHANNEL_FORBIDDEN",
                started_ns=started_ns,
            )
            raise ForbiddenError(
                f"HITL endpoint requires azp == {self._web_app_cid!r}, got {principal.azp!r}",
                code="HITL_CHANNEL_FORBIDDEN",
                public_message="HITL approvals are restricted to verified human web-app sessions.",
                details={"token_azp": principal.azp},
            )

        if (
            not (set(principal.roles) & self._allowed_roles)
            or self._hitl_scope not in principal.effective_permissions
        ):
            await self._record_audit(
                principal=principal,
                correlation_id=correlation_id,
                route=route,
                arguments=arguments,
                decision=AuditDecision.DENY,
                reason_code="INSUFFICIENT_SCOPE",
                started_ns=started_ns,
            )
            allowed_label = "/".join(sorted(self._allowed_roles))
            raise ForbiddenError(
                f"HITL approval requires role in {{{allowed_label}}} and {self._hitl_scope} scope",
                code="INSUFFICIENT_SCOPE",
                public_message="Only authorized approvers may decide HITL approval requests.",
                details={"required_scope": self._hitl_scope},
            )

        synced_epoch = await self._sync_lab_epoch()
        _, hmac_key, epoch = await self._require_audit_ready(
            route=route, lab_run_id=synced_epoch
        )
        return principal, epoch, hmac_key

    async def list_pending(
        self, *, bearer_token: str, correlation_id: str
    ) -> list[HitlApprovalRecord]:
        started = time.monotonic_ns()
        route = "GET /api/v1/hitl/pending"
        principal, epoch, hmac_key = await self._authorize_manager(
            bearer_token=bearer_token,
            correlation_id=correlation_id,
            route=route,
            arguments={},
            started_ns=started,
        )
        exclude_sub = principal.sub if self._require_distinct else None
        approvals = await self._repo.list_pending(
            principal.sub, self._clock.now(), exclude_requester_sub=exclude_sub
        )
        await self._record_audit(
            principal=principal,
            correlation_id=correlation_id,
            route=route,
            arguments={},
            decision=AuditDecision.ALLOW,
            reason_code="HITL_LIST_PENDING_OK",
            started_ns=started,
            lab_run_id=epoch,
            hmac_key=hmac_key,
        )
        return approvals

    async def approve(
        self, *, bearer_token: str, approval_id: str, correlation_id: str
    ) -> HitlApprovalRecord:
        started = time.monotonic_ns()
        route = "POST /api/v1/hitl/{approval_id}/approve"
        args = {"approval_id": approval_id}
        principal, epoch, hmac_key = await self._authorize_manager(
            bearer_token=bearer_token,
            correlation_id=correlation_id,
            route=route,
            arguments=args,
            started_ns=started,
        )
        existing = await self._repo.get_by_id(approval_id)
        effective_require_distinct = (
            True
            if (existing is not None and existing.agent_client_id == self._unattended_azp)
            else self._require_distinct
        )
        try:
            approved = await self._repo.approve(
                approval_id,
                principal.sub,
                self._clock.now(),
                effective_require_distinct,
            )
        except (NotFoundError, ForbiddenError, ConflictError, BadRequestError) as exc:
            await self._record_audit(
                principal=principal,
                correlation_id=correlation_id,
                route=route,
                arguments=args,
                decision=AuditDecision.DENY,
                reason_code=exc.code,
                started_ns=started,
                lab_run_id=epoch,
                hmac_key=hmac_key,
            )
            raise

        await self._record_audit(
            principal=principal,
            correlation_id=correlation_id,
            route=route,
            arguments=args,
            decision=AuditDecision.ALLOW,
            reason_code="HITL_APPROVAL_GRANTED",
            started_ns=started,
            lab_run_id=epoch,
            hmac_key=hmac_key,
        )
        return approved

    async def reject(
        self, *, bearer_token: str, approval_id: str, correlation_id: str
    ) -> HitlApprovalRecord:
        started = time.monotonic_ns()
        route = "POST /api/v1/hitl/{approval_id}/reject"
        args = {"approval_id": approval_id}
        principal, epoch, hmac_key = await self._authorize_manager(
            bearer_token=bearer_token,
            correlation_id=correlation_id,
            route=route,
            arguments=args,
            started_ns=started,
        )
        try:
            rejected = await self._repo.reject(
                approval_id,
                principal.sub,
                self._clock.now(),
                self._require_distinct,
            )
        except (NotFoundError, ForbiddenError, ConflictError, BadRequestError) as exc:
            await self._record_audit(
                principal=principal,
                correlation_id=correlation_id,
                route=route,
                arguments=args,
                decision=AuditDecision.DENY,
                reason_code=exc.code,
                started_ns=started,
                lab_run_id=epoch,
                hmac_key=hmac_key,
            )
            raise

        await self._record_audit(
            principal=principal,
            correlation_id=correlation_id,
            route=route,
            arguments=args,
            decision=AuditDecision.HITL_REJECTED,
            reason_code="HITL_REJECTED",
            started_ns=started,
            lab_run_id=epoch,
            hmac_key=hmac_key,
        )
        return rejected
