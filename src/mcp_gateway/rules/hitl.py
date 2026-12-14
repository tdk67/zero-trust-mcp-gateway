"""HitlRule enforcing stored-parameter HITL creation, tampering rejection, and atomic claim."""

from __future__ import annotations

import re
from datetime import timedelta

import jsonschema

from src.shared.config import AppConfig
from src.shared.errors import BadRequestError, ConflictError, ForbiddenError, NotFoundError
from src.shared.jcs import compute_hitl_params_hash
from src.shared.ports import ClockPort, HitlRepositoryPort, PolicyContext
from src.shared.schemas import (
    TICKET_ID_PATTERN,
    AuditDecision,
    PolicyDecision,
    RefundTicketRequest,
)

_TICKET_ID_RE = re.compile(TICKET_ID_PATTERN)


class HitlRule:
    """PolicyRule governing HITL-gated tools (`issue_refund`), executed before SchemaValidationRule."""

    name = "hitl"

    def __init__(
        self,
        *,
        cfg: AppConfig,
        hitl_repo: HitlRepositoryPort,
        clock: ClockPort,
    ) -> None:
        self._cfg = cfg
        self._hitl_repo = hitl_repo
        self._clock = clock
        self._hitl_tools = set(cfg.mcp_gateway.hitl_tools)
        self._tool_scopes = cfg.mcp_gateway.tool_scopes

    async def evaluate(self, ctx: PolicyContext) -> PolicyDecision | None:
        if ctx.method != "tools/call" or ctx.tool_name not in self._hitl_tools:
            return None

        if ctx.principal is None:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="INVALID_TOKEN",
                http_status=401,
                message="Missing verified principal.",
            )

        if not ctx.principal.sid:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="HITL_OWNER_OR_SESSION_MISMATCH",
                http_status=None,
                message="HITL operations require an active session identifier (sid).",
                details={"tool_name": ctx.tool_name},
            )

        req_scope = self._tool_scopes[ctx.tool_name]

        # Resume path: MUST run before SchemaValidationRule so extra/tampered args return HITL_PARAM_TAMPERED.
        if "approval_id" in ctx.arguments:
            if set(ctx.arguments.keys()) != {"approval_id"}:
                return PolicyDecision(
                    allowed=False,
                    decision=AuditDecision.DENY,
                    reason_code="HITL_PARAM_TAMPERED",
                    http_status=None,
                    message="HITL resume must supply approval_id only without altering parameters.",
                    details={
                        "tool_name": ctx.tool_name,
                        "approval_id": str(ctx.arguments.get("approval_id", "")),
                    },
                )

            raw_aid = ctx.arguments.get("approval_id")
            if not isinstance(raw_aid, str) or not raw_aid.strip():
                return PolicyDecision(
                    allowed=False,
                    decision=AuditDecision.DENY,
                    reason_code="SCHEMA_VALIDATION_ERROR",
                    http_status=None,
                    message="approval_id must be a non-empty string.",
                    details={"tool_name": ctx.tool_name},
                )

            if ctx.descriptor is None:
                return PolicyDecision(
                    allowed=False,
                    decision=AuditDecision.DENY,
                    reason_code="UNKNOWN_TOOL",
                    http_status=None,
                    message=f"Tool {ctx.tool_name!r} not found on upstream server.",
                    details={"tool_name": ctx.tool_name},
                )

            try:
                claimed = await self._hitl_repo.claim_for_execution(
                    approval_id=raw_aid,
                    human_sub=ctx.principal.sub,
                    sid=ctx.principal.sid,
                    agent_client_id=ctx.principal.azp,
                    now=self._clock.now(),
                )
            except (NotFoundError, ForbiddenError, ConflictError, BadRequestError) as exc:
                return PolicyDecision(
                    allowed=False,
                    decision=AuditDecision.DENY,
                    reason_code=exc.code,
                    http_status=None,
                    message=exc.public_message,
                    details={
                        "tool_name": ctx.tool_name,
                        "approval_id": raw_aid,
                        **exc.details,
                    },
                )

            # Bind execution strictly to stored approved parameters.
            ctx.arguments = {
                "ticket_id": claimed.ticket_id,
                "amount_cents": claimed.amount_cents,
                "reason": claimed.reason,
            }
            ctx.metadata["hitl_claimed"] = claimed
            ctx.metadata["hitl_approved"] = True
            return None

        # Initial request path: validate schema & bounds BEFORE persisting a PENDING row.
        if ctx.descriptor is None:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="UNKNOWN_TOOL",
                http_status=None,
                message=f"Tool {ctx.tool_name!r} not found on upstream server.",
                details={"tool_name": ctx.tool_name},
            )

        validator = jsonschema.Draft202012Validator(ctx.descriptor.input_schema)
        errors = sorted(validator.iter_errors(ctx.arguments), key=lambda e: list(e.path))
        if errors:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="SCHEMA_VALIDATION_ERROR",
                http_status=None,
                message=errors[0].message,
                details={"tool_name": ctx.tool_name},
            )

        raw_ticket_id = ctx.arguments.get("ticket_id")
        if not isinstance(raw_ticket_id, str) or not _TICKET_ID_RE.fullmatch(raw_ticket_id):
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="SCHEMA_VALIDATION_ERROR",
                http_status=None,
                message="Invalid ticket_id format.",
                details={"tool_name": ctx.tool_name},
            )

        try:
            refund_req = RefundTicketRequest.model_validate(
                {k: v for k, v in ctx.arguments.items() if k != "ticket_id"}
            )
        except Exception as exc:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="SCHEMA_VALIDATION_ERROR",
                http_status=None,
                message=str(exc),
                details={"tool_name": ctx.tool_name},
            )

        if refund_req.amount_cents > self._cfg.hitl.max_refund_amount_cents:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="SCHEMA_VALIDATION_ERROR",
                http_status=None,
                message="amount_cents exceeds max_refund_amount_cents.",
                details={"tool_name": ctx.tool_name},
            )

        params_hash = compute_hitl_params_hash(
            human_sub=ctx.principal.sub,
            sid=ctx.principal.sid,
            agent_client_id=ctx.principal.azp,
            ticket_id=raw_ticket_id,
            amount_cents=refund_req.amount_cents,
            reason=refund_req.reason,
        )
        expires_at = self._clock.now() + timedelta(seconds=self._cfg.hitl.approval_ttl_seconds)
        pending = await self._hitl_repo.create_or_get_pending(
            human_sub=ctx.principal.sub,
            sid=ctx.principal.sid,
            agent_client_id=ctx.principal.azp,
            ticket_id=raw_ticket_id,
            amount_cents=refund_req.amount_cents,
            reason=refund_req.reason,
            params_hash=params_hash,
            expires_at=expires_at,
        )
        return PolicyDecision(
            allowed=False,
            decision=AuditDecision.HITL_PENDING,
            reason_code="HITL_REQUIRED",
            http_status=None,
            message=f"Explicit human-in-the-loop approval is required to run {ctx.tool_name}.",
            details={
                "tool_name": ctx.tool_name,
                "required_scope": req_scope,
                "approval_id": pending.approval_id,
                "ticket_id": pending.ticket_id,
                "amount_cents": pending.amount_cents,
                "expires_at": pending.expires_at.isoformat(),
            },
        )
