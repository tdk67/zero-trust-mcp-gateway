"""Pure domain service layer for tickets-api (API -> Service -> Repository)."""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

from src.shared.audit_client import build_audit_event
from src.shared.config import AppConfig
from src.shared.errors import (
    AudienceMismatch,
    BadRequestError,
    ConflictError,
    ForbiddenError,
    NotFoundError,
    TokenInvalid,
    UnprocessableEntityError,
)
from src.shared.openbao_client import verify_hitl_jws
from src.shared.ports import (
    AuditRepositoryPort,
    ClockPort,
    SecretsPort,
    TicketRepositoryPort,
)
from src.shared.schemas import (
    AuditDecision,
    CreateTicketRequest,
    IdempotencyRecord,
    PersonaRole,
    RefundTicketRequest,
    TicketRecord,
    TicketStatus,
    TriageTicketRequest,
    TriggerType,
    VerifiedPrincipal,
)


class TicketService:
    """Authoritative domain enforcement for all 8 tickets-api endpoints."""

    def __init__(
        self,
        *,
        cfg: AppConfig,
        repo: TicketRepositoryPort,
        audit: AuditRepositoryPort,
        secrets: SecretsPort,
        clock: ClockPort,
        hmac_key_provider: Callable[[], Awaitable[bytes]],
    ) -> None:
        self._cfg = cfg
        self._repo = repo
        self._audit = audit
        self._secrets = secrets
        self._clock = clock
        self._hmac_key_provider = hmac_key_provider
        self._web_app_cid = cfg.oidc.client_ids.web_app
        self._tmcp_cid = cfg.oidc.client_ids.tickets_mcp_server
        self._hitl_issuer = cfg.hitl.assertion_issuer

    async def execute_idempotent(
        self,
        *,
        principal: VerifiedPrincipal,
        idempotency_key: str | None,
        method: str,
        path: str,
        payload: Mapping[str, Any] | None,
        action: Callable[[], Awaitable[tuple[int, dict[str, Any] | None]]],
    ) -> tuple[int, dict[str, Any] | None]:
        """Enforce required Idempotency-Key replay/reuse checks around mutating routes."""
        key = (idempotency_key or "").strip()
        if not key:
            raise BadRequestError(
                "Missing or blank Idempotency-Key header",
                code="IDEMPOTENCY_KEY_REQUIRED",
                public_message="Idempotency-Key header is required for mutating requests.",
            )
        canonical = json.dumps(
            {"method": method.upper(), "path": path, "body": payload},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        request_sha256 = hashlib.sha256(canonical).hexdigest()

        now = self._clock.now()
        existing = await self._repo.get_idempotency_record(
            key=key,
            principal_sub=principal.sub,
            azp=principal.azp,
            now=now,
            retention_seconds=self._cfg.idempotency.retention_seconds,
        )
        if existing is not None:
            if existing.request_sha256 != request_sha256:
                raise UnprocessableEntityError(
                    "Idempotency-Key already used with a different request payload",
                    code="IDEMPOTENCY_KEY_REUSED",
                    public_message="Idempotency-Key was already used with a different request.",
                )
            return existing.status_code, existing.response_body

        status_code, response_body = await action()
        await self._repo.store_idempotency_record(
            IdempotencyRecord(
                key=key,
                principal_sub=principal.sub,
                azp=principal.azp,
                request_sha256=request_sha256,
                status_code=status_code,
                response_body=response_body,
                created_at=self._clock.now(),
            )
        )
        return status_code, response_body

    async def _require_audit_ready(
        self, lab_run_id: int | None = None
    ) -> tuple[int, bytes]:
        epoch = lab_run_id if lab_run_id is not None else await self._audit.current_lab_run_id()
        hmac_key = await self._hmac_key_provider()
        return epoch, hmac_key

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
        epoch, resolved_key = (
            (lab_run_id, hmac_key)
            if (lab_run_id is not None and hmac_key is not None)
            else await self._require_audit_ready(lab_run_id=lab_run_id)
        )
        latency_ms = max(0, int((time.monotonic_ns() - started_ns) // 1_000_000))
        event = build_audit_event(
            lab_run_id=epoch,
            correlation_id=correlation_id,
            clock=self._clock,
            human_sub=principal.sub,
            agent_client_id=principal.azp,
            source_layer="tickets-api",
            server_id=None,
            tool_or_route=route,
            arguments=arguments,
            hmac_key=resolved_key,
            decision=decision,
            reason_code=reason_code,
            latency_ms=latency_ms,
            principal=principal,
        )
        await self._audit.append_event(event)

    async def _require_scope(
        self,
        *,
        principal: VerifiedPrincipal,
        required_scope: str,
        correlation_id: str,
        route: str,
        arguments: Mapping[str, Any] | None,
        started_ns: int,
    ) -> None:
        if required_scope not in principal.effective_permissions:
            await self._record_audit(
                principal=principal,
                correlation_id=correlation_id,
                route=route,
                arguments=arguments,
                decision=AuditDecision.DENY,
                reason_code="INSUFFICIENT_SCOPE",
                started_ns=started_ns,
            )
            raise ForbiddenError(
                f"Missing effective permission {required_scope!r}",
                code="INSUFFICIENT_SCOPE",
                public_message="You do not have permission to perform this action.",
                details={"required_scope": required_scope, "token_azp": principal.azp},
            )

    def _validate_pagination(self, limit: int | None, offset: int) -> int:
        max_page = self._cfg.tickets.max_page_size
        if offset < 0:
            raise BadRequestError(
                "offset must be >= 0",
                code="INVALID_PAGINATION",
                public_message="Pagination offset must be non-negative.",
            )
        if limit is not None and (limit < 1 or limit > max_page):
            raise BadRequestError(
                f"limit must be between 1 and {max_page}",
                code="INVALID_PAGINATION",
                public_message=f"Pagination limit must be between 1 and {max_page}.",
            )
        return max_page if limit is None else limit

    async def list_my_tickets(
        self,
        *,
        principal: VerifiedPrincipal,
        correlation_id: str,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[TicketRecord]:
        started = time.monotonic_ns()
        route = "GET /api/v1/tickets/mine"
        resolved_limit = self._validate_pagination(limit, offset)
        await self._require_scope(
            principal=principal,
            required_scope="tickets:read_own",
            correlation_id=correlation_id,
            route=route,
            arguments={"limit": resolved_limit, "offset": offset},
            started_ns=started,
        )
        tickets = await self._repo.list_by_owner(
            principal.sub, limit=resolved_limit, offset=offset
        )
        await self._record_audit(
            principal=principal,
            correlation_id=correlation_id,
            route=route,
            arguments={"limit": resolved_limit, "offset": offset},
            decision=AuditDecision.ALLOW,
            reason_code="LIST_OWN_OK",
            started_ns=started,
        )
        return tickets

    async def create_ticket(
        self,
        *,
        principal: VerifiedPrincipal,
        req: CreateTicketRequest,
        correlation_id: str,
    ) -> TicketRecord:
        started = time.monotonic_ns()
        route = "POST /api/v1/tickets"
        args = {"subject": req.subject, "body": req.body}
        await self._require_scope(
            principal=principal,
            required_scope="tickets:create",
            correlation_id=correlation_id,
            route=route,
            arguments=args,
            started_ns=started,
        )
        epoch = await self._audit.current_lab_run_id()
        if not principal.email:
            await self._record_audit(
                principal=principal,
                correlation_id=correlation_id,
                route=route,
                arguments=args,
                decision=AuditDecision.DENY,
                reason_code="MISSING_EMAIL_CLAIM",
                started_ns=started,
                lab_run_id=epoch,
            )
            raise TokenInvalid("Missing email claim in access token")
        ticket = await self._repo.create_ticket(
            owner_sub=principal.sub,
            owner_email=principal.email,
            subject=req.subject,
            body=req.body,
        )
        await self._record_audit(
            principal=principal,
            correlation_id=correlation_id,
            route=route,
            arguments=args,
            decision=AuditDecision.ALLOW,
            reason_code="TICKET_CREATED",
            started_ns=started,
            lab_run_id=epoch,
        )
        return ticket

    async def list_all_tickets(
        self,
        *,
        principal: VerifiedPrincipal,
        status_filter: TicketStatus | None,
        correlation_id: str,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[TicketRecord]:
        started = time.monotonic_ns()
        route = "GET /api/v1/tickets"
        resolved_limit = self._validate_pagination(limit, offset)
        args: dict[str, Any] = {"limit": resolved_limit, "offset": offset}
        if status_filter is not None:
            args["status"] = status_filter.value
        await self._require_scope(
            principal=principal,
            required_scope="tickets:read_all",
            correlation_id=correlation_id,
            route=route,
            arguments=args,
            started_ns=started,
        )
        tickets = await self._repo.list_all(
            status=status_filter.value if status_filter is not None else None,
            limit=resolved_limit,
            offset=offset,
        )
        await self._record_audit(
            principal=principal,
            correlation_id=correlation_id,
            route=route,
            arguments=args,
            decision=AuditDecision.ALLOW,
            reason_code="LIST_ALL_OK",
            started_ns=started,
        )
        return tickets

    async def get_ticket(
        self,
        *,
        principal: VerifiedPrincipal,
        ticket_id: str,
        correlation_id: str,
    ) -> TicketRecord:
        started = time.monotonic_ns()
        route = "GET /api/v1/tickets/{ticket_id}"
        args = {"ticket_id": ticket_id}
        has_all = "tickets:read_all" in principal.effective_permissions
        has_own = "tickets:read_own" in principal.effective_permissions
        if not (has_all or has_own):
            await self._record_audit(
                principal=principal,
                correlation_id=correlation_id,
                route=route,
                arguments=args,
                decision=AuditDecision.DENY,
                reason_code="INSUFFICIENT_SCOPE",
                started_ns=started,
            )
            raise ForbiddenError(
                "Missing tickets:read_all or tickets:read_own",
                code="INSUFFICIENT_SCOPE",
                public_message="You do not have permission to view tickets.",
            )

        ticket = await self._repo.get_by_id(ticket_id)
        if ticket is None:
            await self._record_audit(
                principal=principal,
                correlation_id=correlation_id,
                route=route,
                arguments=args,
                decision=AuditDecision.DENY,
                reason_code="TICKET_NOT_FOUND",
                started_ns=started,
            )
            raise NotFoundError(
                f"Ticket {ticket_id!r} not found",
                code="TICKET_NOT_FOUND",
                public_message=f"Ticket {ticket_id} was not found.",
            )

        if not has_all and ticket.owner_sub != principal.sub:
            await self._record_audit(
                principal=principal,
                correlation_id=correlation_id,
                route=route,
                arguments=args,
                decision=AuditDecision.DENY,
                reason_code="IDOR_OWNER_MISMATCH",
                started_ns=started,
            )
            raise ForbiddenError(
                "Ticket does not belong to caller",
                code="IDOR_DENIED",
                public_message="You may only view your own tickets.",
            )

        await self._record_audit(
            principal=principal,
            correlation_id=correlation_id,
            route=route,
            arguments=args,
            decision=AuditDecision.ALLOW,
            reason_code="GET_TICKET_OK",
            started_ns=started,
        )
        return ticket

    async def triage_ticket(
        self,
        *,
        principal: VerifiedPrincipal,
        ticket_id: str,
        req: TriageTicketRequest,
        correlation_id: str,
    ) -> TicketRecord:
        started = time.monotonic_ns()
        route = "POST /api/v1/tickets/{ticket_id}/triage"
        args = {"ticket_id": ticket_id, "category": req.category.value}
        await self._require_scope(
            principal=principal,
            required_scope="tickets:triage",
            correlation_id=correlation_id,
            route=route,
            arguments=args,
            started_ns=started,
        )
        epoch = await self._audit.current_lab_run_id()
        updated = await self._repo.triage_ticket(
            ticket_id=ticket_id,
            category=req.category,
            internal_note=req.internal_note,
            draft_reply=req.draft_reply,
        )
        if updated is None:
            await self._record_audit(
                principal=principal,
                correlation_id=correlation_id,
                route=route,
                arguments=args,
                decision=AuditDecision.DENY,
                reason_code="TICKET_NOT_FOUND",
                started_ns=started,
                lab_run_id=epoch,
            )
            raise NotFoundError(
                f"Ticket {ticket_id!r} not found",
                code="TICKET_NOT_FOUND",
                public_message=f"Ticket {ticket_id} was not found.",
            )
        await self._record_audit(
            principal=principal,
            correlation_id=correlation_id,
            route=route,
            arguments=args,
            decision=AuditDecision.ALLOW,
            reason_code="TRIAGE_OK",
            started_ns=started,
            lab_run_id=epoch,
        )
        return updated

    async def refund_ticket(
        self,
        *,
        principal: VerifiedPrincipal,
        ticket_id: str,
        req: RefundTicketRequest,
        hitl_assertion_jws: str | None,
        correlation_id: str,
    ) -> TicketRecord:
        started = time.monotonic_ns()
        route = "POST /api/v1/tickets/{ticket_id}/refund"
        args = {"ticket_id": ticket_id, "amount_cents": req.amount_cents}
        await self._require_scope(
            principal=principal,
            required_scope="tickets:refund",
            correlation_id=correlation_id,
            route=route,
            arguments=args,
            started_ns=started,
        )
        epoch, pre_hmac_key = await self._require_audit_ready()
        if req.amount_cents > self._cfg.hitl.max_refund_amount_cents:
            await self._record_audit(
                principal=principal,
                correlation_id=correlation_id,
                route=route,
                arguments=args,
                decision=AuditDecision.DENY,
                reason_code="AMOUNT_OUT_OF_RANGE",
                started_ns=started,
                lab_run_id=epoch,
                hmac_key=pre_hmac_key,
            )
            raise BadRequestError(
                f"amount_cents exceeds limit {self._cfg.hitl.max_refund_amount_cents}",
                code="AMOUNT_OUT_OF_RANGE",
                public_message="Refund amount exceeds allowed limit.",
            )

        now = self._clock.now()

        if principal.azp == self._web_app_cid:
            try:
                ticket = await self._repo.refund_manual(
                    ticket_id=ticket_id,
                    amount_cents=req.amount_cents,
                    refunded_by_sub=principal.sub,
                    now=now,
                )
            except (NotFoundError, ConflictError, ForbiddenError, UnprocessableEntityError) as exc:
                await self._record_audit(
                    principal=principal,
                    correlation_id=correlation_id,
                    route=route,
                    arguments=args,
                    decision=AuditDecision.DENY,
                    reason_code=exc.code,
                    started_ns=started,
                    lab_run_id=epoch,
                    hmac_key=pre_hmac_key,
                )
                raise
            await self._record_audit(
                principal=principal,
                correlation_id=correlation_id,
                route=route,
                arguments=args,
                decision=AuditDecision.ALLOW,
                reason_code="MANUAL_REFUND_OK",
                started_ns=started,
                lab_run_id=epoch,
                hmac_key=pre_hmac_key,
            )
            return ticket

        if principal.azp != self._tmcp_cid:
            await self._record_audit(
                principal=principal,
                correlation_id=correlation_id,
                route=route,
                arguments=args,
                decision=AuditDecision.DENY,
                reason_code="UNTRUSTED_REFUND_AZP",
                started_ns=started,
                lab_run_id=epoch,
                hmac_key=pre_hmac_key,
            )
            raise ForbiddenError(
                f"azp {principal.azp!r} is not permitted to issue refunds",
                code="PRIVILEGE_CEILING_DENIED",
                public_message="Refund caller is not authorized.",
                details={"required_scope": "tickets:refund", "token_azp": principal.azp},
            )

        if not hitl_assertion_jws:
            await self._record_audit(
                principal=principal,
                correlation_id=correlation_id,
                route=route,
                arguments=args,
                decision=AuditDecision.DENY,
                reason_code="MISSING_HITL_ASSERTION",
                started_ns=started,
                lab_run_id=epoch,
                hmac_key=pre_hmac_key,
            )
            raise ForbiddenError(
                "Missing X-HITL-Assertion header for agent-originated refund",
                code="HITL_ASSERTION_REQUIRED",
                public_message="Verified gateway HITL assertion is required for agent refunds.",
            )

        pub_keys = await self._load_transit_keys()
        try:
            claims = verify_hitl_jws(
                hitl_assertion_jws,
                pub_keys,
                expected_issuer=self._hitl_issuer,
                expected_audience=self._cfg.apisix.audience_client_id,
                clock=self._clock,
                leeway_seconds=self._cfg.oidc.jwt_leeway_seconds,
            )
        except (TokenInvalid, AudienceMismatch) as exc:
            await self._record_audit(
                principal=principal,
                correlation_id=correlation_id,
                route=route,
                arguments=args,
                decision=AuditDecision.DENY,
                reason_code=exc.code,
                started_ns=started,
                lab_run_id=epoch,
                hmac_key=pre_hmac_key,
            )
            raise ForbiddenError(
                exc.message,
                code=exc.code,
                public_message=exc.public_message,
                details=exc.details,
            ) from exc

        expected_reason_hash = hashlib.sha256(req.reason.encode("utf-8")).hexdigest()
        if (
            claims.sub != principal.sub
            or claims.ticket_id != ticket_id
            or claims.amount_cents != req.amount_cents
            or claims.reason_sha256 != expected_reason_hash
        ):
            await self._record_audit(
                principal=principal,
                correlation_id=correlation_id,
                route=route,
                arguments=args,
                decision=AuditDecision.DENY,
                reason_code="HITL_ASSERTION_CLAIM_MISMATCH",
                started_ns=started,
                lab_run_id=epoch,
                hmac_key=pre_hmac_key,
            )
            raise ForbiddenError(
                "X-HITL-Assertion claims do not match request",
                code="HITL_ASSERTION_MISMATCH",
                public_message="HITL assertion does not match refund parameters.",
            )

        if (
            claims.trigger_type in (TriggerType.SCHEDULED, TriggerType.RUN_NOW)
            and req.amount_cents > self._cfg.refunds.unattended_cap_cents
        ):
            await self._record_audit(
                principal=principal,
                correlation_id=correlation_id,
                route=route,
                arguments=args,
                decision=AuditDecision.DENY,
                reason_code="REFUND_EXCEEDS_UNATTENDED_CAP",
                started_ns=started,
                lab_run_id=epoch,
                hmac_key=pre_hmac_key,
            )
            raise UnprocessableEntityError(
                f"Unattended refund amount {req.amount_cents} exceeds cap {self._cfg.refunds.unattended_cap_cents}",
                code="REFUND_EXCEEDS_UNATTENDED_CAP",
                public_message="Unattended refund amount exceeds the allowed cap.",
                details={
                    "amount_cents": req.amount_cents,
                    "unattended_cap_cents": self._cfg.refunds.unattended_cap_cents,
                    "trigger_type": claims.trigger_type.value,
                },
            )

        try:
            ticket = await self._repo.refund_with_assertion(
                ticket_id=ticket_id,
                amount_cents=req.amount_cents,
                refunded_by_sub=principal.sub,
                now=now,
                consumed_jti=claims.jti,
            )
        except (NotFoundError, ConflictError, ForbiddenError, UnprocessableEntityError) as exc:
            await self._record_audit(
                principal=principal,
                correlation_id=correlation_id,
                route=route,
                arguments=args,
                decision=AuditDecision.DENY,
                reason_code=exc.code,
                started_ns=started,
                lab_run_id=epoch,
                hmac_key=pre_hmac_key,
            )
            raise
        await self._record_audit(
            principal=principal,
            correlation_id=correlation_id,
            route=route,
            arguments=args,
            decision=AuditDecision.ALLOW,
            reason_code="STEP_UP_REFUND_OK",
            started_ns=started,
            lab_run_id=epoch,
            hmac_key=pre_hmac_key,
        )
        return ticket

    async def _load_transit_keys(self) -> dict[int, str]:
        return await self._secrets.get_transit_public_keys(self._cfg.hitl.transit_key_name)

    async def delete_ticket(
        self,
        *,
        principal: VerifiedPrincipal,
        ticket_id: str,
        correlation_id: str,
    ) -> None:
        started = time.monotonic_ns()
        route = "DELETE /api/v1/tickets/{ticket_id}"
        args = {"ticket_id": ticket_id}

        if principal.azp != self._web_app_cid:
            await self._record_audit(
                principal=principal,
                correlation_id=correlation_id,
                route=route,
                arguments=args,
                decision=AuditDecision.DENY,
                reason_code="PRIVILEGE_CEILING_DENIED",
                started_ns=started,
            )
            raise ForbiddenError(
                f"Ticket deletion requires azp == {self._web_app_cid!r}",
                code="PRIVILEGE_CEILING_DENIED",
                public_message="Ticket deletion is restricted to verified human web-app sessions.",
                details={"required_scope": "tickets:delete", "token_azp": principal.azp},
            )

        await self._require_scope(
            principal=principal,
            required_scope="tickets:delete",
            correlation_id=correlation_id,
            route=route,
            arguments=args,
            started_ns=started,
        )
        epoch = await self._audit.current_lab_run_id()
        deleted = await self._repo.delete_ticket(ticket_id)
        if not deleted:
            await self._record_audit(
                principal=principal,
                correlation_id=correlation_id,
                route=route,
                arguments=args,
                decision=AuditDecision.DENY,
                reason_code="TICKET_NOT_FOUND",
                started_ns=started,
                lab_run_id=epoch,
            )
            raise NotFoundError(
                f"Ticket {ticket_id!r} not found",
                code="TICKET_NOT_FOUND",
                public_message=f"Ticket {ticket_id} was not found.",
            )
        await self._record_audit(
            principal=principal,
            correlation_id=correlation_id,
            route=route,
            arguments=args,
            decision=AuditDecision.ALLOW,
            reason_code="DELETE_OK",
            started_ns=started,
            lab_run_id=epoch,
        )

    async def admin_reset(
        self,
        *,
        principal: VerifiedPrincipal,
        correlation_id: str,
    ) -> int:
        """Idempotently restore seeded fixtures and advance `lab_epochs` so mcp-gateway self-resets."""
        started = time.monotonic_ns()
        route = "POST /api/v1/admin/reset"
        if not self._cfg.lab_mode:
            await self._record_audit(
                principal=principal,
                correlation_id=correlation_id,
                route=route,
                arguments={},
                decision=AuditDecision.DENY,
                reason_code="LAB_MODE_REQUIRED",
                started_ns=started,
            )
            raise ForbiddenError(
                "Admin reset is disabled outside lab_mode",
                code="LAB_MODE_REQUIRED",
                public_message="Administrative lab reset is disabled.",
            )
        if (
            PersonaRole.LAB_ADMIN.value not in principal.roles
            or "tickets:admin_reset" not in principal.effective_permissions
        ):
            await self._record_audit(
                principal=principal,
                correlation_id=correlation_id,
                route=route,
                arguments={},
                decision=AuditDecision.DENY,
                reason_code="INSUFFICIENT_SCOPE",
                started_ns=started,
            )
            raise ForbiddenError(
                "Admin reset requires lab_admin role and tickets:admin_reset scope",
                code="FORBIDDEN",
                public_message="Admin reset is restricted to lab-admin.",
            )

        await self._repo.reset_fixtures()
        new_epoch = await self._audit.advance_lab_run_id()
        await self._record_audit(
            principal=principal,
            correlation_id=correlation_id,
            route=route,
            arguments={"new_lab_run_id": new_epoch},
            decision=AuditDecision.ALLOW,
            reason_code="LAB_RESET_OK",
            started_ns=started,
            lab_run_id=new_epoch,
        )
        return new_epoch
