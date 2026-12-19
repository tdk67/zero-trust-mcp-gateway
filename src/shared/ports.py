"""Hexagonal Protocol ports (DESIGN §3.7) and production ClockPort implementation."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol, runtime_checkable

from src.shared.schemas import (
    AuditEventRecord,
    DbLease,
    ExchangedToken,
    HitlApprovalRecord,
    HitlAssertionClaims,
    IdempotencyRecord,
    PolicyDecision,
    RequestedTokenType,
    TicketCategory,
    TicketRecord,
    ToolDescriptor,
    ToolPinRecord,
    ToolPinStatus,
    VerifiedPrincipal,
)


@runtime_checkable
class ClockPort(Protocol):
    """Provides current UTC time so expiry checks are deterministically testable."""

    def now(self) -> datetime: ...


class SystemClock:
    """Production ClockPort returning current timezone-aware UTC time."""

    def now(self) -> datetime:
        return datetime.now(tz=UTC)


@runtime_checkable
class IdentityProviderPort(Protocol):
    """OIDC / Token Exchange V2 boundary."""

    async def verify_access_token(
        self, token: str, expected_audience: str
    ) -> VerifiedPrincipal: ...

    async def exchange_token(
        self,
        subject_token: str,
        audience: str,
        scope: str,
        requested_token_type: RequestedTokenType,
    ) -> ExchangedToken: ...


@runtime_checkable
class TokenIntrospectionPort(Protocol):
    """RFC 7662 OAuth 2.0 token introspection boundary."""

    async def introspect_token(self, token: str) -> dict[str, Any]: ...


@runtime_checkable
class SecretsPort(Protocol):
    """Dynamic secrets, Transit signing, and DB lease boundary (OpenBao)."""

    async def get_client_secret(self, client_id: str) -> str: ...

    async def get_db_credentials(self, role: str) -> DbLease: ...

    async def sign_hitl_jws(self, claims: HitlAssertionClaims) -> str: ...

    async def get_transit_public_key_pem(self, key_name: str) -> str: ...

    async def get_transit_public_keys(self, key_name: str) -> dict[int, str]: ...

    async def get_audit_hmac_key(self) -> bytes: ...


@runtime_checkable
class TicketRepositoryPort(Protocol):
    """Tickets domain persistence boundary."""

    async def list_by_owner(
        self, owner_sub: str, *, limit: int | None = None, offset: int = 0
    ) -> list[TicketRecord]: ...

    async def list_all(
        self, status: str | None = None, *, limit: int | None = None, offset: int = 0
    ) -> list[TicketRecord]: ...

    async def get_by_id(self, ticket_id: str) -> TicketRecord | None: ...

    async def create_ticket(
        self, owner_sub: str, owner_email: str, subject: str, body: str
    ) -> TicketRecord: ...

    async def triage_ticket(
        self,
        ticket_id: str,
        category: TicketCategory,
        internal_note: str,
        draft_reply: str,
    ) -> TicketRecord | None: ...

    async def refund_manual(
        self,
        ticket_id: str,
        amount_cents: int,
        refunded_by_sub: str,
        now: datetime,
    ) -> TicketRecord: ...

    async def refund_with_assertion(
        self,
        ticket_id: str,
        amount_cents: int,
        refunded_by_sub: str,
        now: datetime,
        consumed_jti: str,
    ) -> TicketRecord: ...

    async def delete_ticket(self, ticket_id: str) -> bool: ...

    async def reserve_idempotency_key(
        self,
        *,
        key: str,
        principal_sub: str,
        azp: str,
        request_sha256: str,
        reservation_id: str,
        now: datetime,
        retention_seconds: int,
        in_progress_timeout_seconds: int,
    ) -> tuple[bool, IdempotencyRecord | None]: ...

    async def release_idempotency_key(
        self,
        *,
        key: str,
        principal_sub: str,
        azp: str,
        reservation_id: str,
    ) -> None: ...

    async def run_in_idempotent_transaction(
        self,
        *,
        key: str,
        principal_sub: str,
        azp: str,
        request_sha256: str,
        reservation_id: str,
        now: datetime,
        statement_timeout_seconds: int,
        allow_missing_reservation: bool = False,
        action: Callable[[], Awaitable[tuple[int, dict[str, Any] | None]]],
    ) -> tuple[int, dict[str, Any] | None]: ...

    async def prune_expired_idempotency_keys(
        self,
        *,
        now: datetime,
        retention_seconds: int,
        in_progress_timeout_seconds: int | None = None,
    ) -> int: ...

    async def reset_fixtures(self) -> None: ...


@runtime_checkable
class AuditRepositoryPort(Protocol):
    """Append-only audit persistence and telemetry query boundary."""

    async def append_event(self, event: AuditEventRecord) -> None: ...

    async def query_events(
        self,
        lab_run_id: int,
        correlation_id: str | None = None,
        human_sub: str | None = None,
    ) -> list[AuditEventRecord]: ...

    async def current_lab_run_id(self) -> int: ...

    async def advance_lab_run_id(self) -> int: ...


@dataclass(slots=True)
class PolicyContext:
    """Request context evaluated across ordered Gateway PolicyRule handlers."""

    correlation_id: str
    method: str
    server_id: str
    tool_name: str | None
    arguments: dict[str, Any]
    principal: VerifiedPrincipal | None = None
    descriptor: ToolDescriptor | None = None
    raw_result: dict[str, Any] | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@runtime_checkable
class PolicyRule(Protocol):
    """Single Open-Closed policy rule evaluated by the MCP Gateway pipeline."""

    name: str

    async def evaluate(self, ctx: PolicyContext) -> PolicyDecision | None: ...


@runtime_checkable
class GatewayPolicyPort(Protocol):
    """Ordered PolicyRule pipeline for MCP Gateway governance."""

    async def evaluate_request(self, ctx: PolicyContext) -> PolicyDecision: ...

    async def evaluate_response(self, ctx: PolicyContext) -> PolicyDecision: ...


@runtime_checkable
class ToolPinRepositoryPort(Protocol):
    """Persistent mirror for authoritative full-descriptor tool pins & quarantine."""

    async def get_pin(self, server_id: str, tool_name: str) -> ToolPinRecord | None: ...

    async def upsert_pin(self, pin: ToolPinRecord) -> None: ...

    async def set_status(self, server_id: str, tool_name: str, status: ToolPinStatus) -> None: ...

    async def reset_pins(self, authoritative_pins: Sequence[ToolPinRecord]) -> None: ...


@runtime_checkable
class HitlRepositoryPort(Protocol):
    """Stored-parameter HITL approval state machine persistence boundary."""

    async def create_or_get_pending(
        self,
        human_sub: str,
        sid: str,
        agent_client_id: str,
        ticket_id: str,
        amount_cents: int,
        reason: str,
        params_hash: str,
        expires_at: datetime,
    ) -> HitlApprovalRecord: ...

    async def list_pending(
        self,
        approver_sub: str,
        now: datetime,
        exclude_requester_sub: str | None = None,
    ) -> list[HitlApprovalRecord]: ...

    async def get_by_id(self, approval_id: str) -> HitlApprovalRecord | None: ...

    async def approve(
        self, approval_id: str, approver_sub: str, now: datetime, require_distinct: bool
    ) -> HitlApprovalRecord: ...

    async def reject(
        self, approval_id: str, approver_sub: str, now: datetime, require_distinct: bool
    ) -> HitlApprovalRecord: ...

    async def claim_for_execution(
        self, approval_id: str, human_sub: str, sid: str, agent_client_id: str, now: datetime
    ) -> HitlApprovalRecord: ...

    async def mark_executed(self, approval_id: str, now: datetime) -> None: ...

    async def mark_failed(self, approval_id: str, now: datetime) -> None: ...

    async def clear_all(self) -> None: ...


@runtime_checkable
class McpUpstreamPort(Protocol):
    """Upstream MCP server client session pool boundary."""

    async def list_tools(self, server_id: str, bearer_token: str) -> list[ToolDescriptor]: ...

    async def call_tool(
        self,
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        bearer_token: str,
        correlation_id: str,
        hitl_assertion: str | None = None,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]: ...


@runtime_checkable
class LLMPort(Protocol):
    """Agent planner boundary (`Deterministic`, `Adversarial`, `LiveLLM`)."""

    async def run_turn(
        self,
        prompt: str,
        principal_roles: Sequence[str],
        tools: Sequence[ToolDescriptor],
        call_tool: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]],
    ) -> dict[str, Any]: ...


@runtime_checkable
class DecisionPort(Protocol):
    """Structured decision boundary returning per-question option probabilities."""

    async def decide(
        self,
        state: dict[str, Any],
        questions: list[dict[str, Any]],
    ) -> dict[str, dict[str, float]]: ...


@runtime_checkable
class UnattendedActionResolverPort(Protocol):
    """Server-side resolver mapping an active delegation grant to its action name."""

    async def resolve_action(
        self,
        *,
        grant_id: str,
        schedule_id: str | None,
        offline_sid: str,
    ) -> str | None: ...
