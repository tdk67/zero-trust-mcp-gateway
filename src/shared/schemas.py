"""Canonical domain enums and Pydantic contracts shared across services."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field


TICKET_ID_PATTERN = r"^T-[A-Za-z0-9-]{3,16}$"


class _StrictDTO(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class PersonaRole(StrEnum):
    CUSTOMER = "customer"
    SUPPORT_AGENT = "support_agent"
    SUPPORT_MANAGER = "support_manager"
    LAB_ADMIN = "lab_admin"


class TicketStatus(StrEnum):
    OPEN = "OPEN"
    TRIAGED = "TRIAGED"
    REFUNDED = "REFUNDED"


class TicketCategory(StrEnum):
    BUG = "BUG"
    BILLING = "BILLING"
    FEATURE = "FEATURE"
    GENERAL = "GENERAL"


class HitlStatus(StrEnum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    EXECUTING = "EXECUTING"
    EXECUTED = "EXECUTED"
    FAILED = "FAILED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"


class ToolPinStatus(StrEnum):
    PINNED = "PINNED"
    QUARANTINED = "QUARANTINED"


class AuditDecision(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    HITL_PENDING = "HITL_PENDING"
    HITL_APPROVED = "HITL_APPROVED"
    HITL_REJECTED = "HITL_REJECTED"
    RATE_LIMITED = "RATE_LIMITED"
    RUG_PULL_BLOCKED = "RUG_PULL_BLOCKED"


class AgentMode(StrEnum):
    DETERMINISTIC = "deterministic"
    ADVERSARIAL = "adversarial"
    LIVE_LLM = "live_llm"


class RequestedTokenType(StrEnum):
    ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token"
    REFRESH_TOKEN = "urn:ietf:params:oauth:token-type:refresh_token"


class ErrorEnvelope(_StrictDTO):
    error_code: str
    message: str
    correlation_id: str
    details: dict[str, Any] = Field(default_factory=dict)


class VerifiedPrincipal(_StrictDTO):
    sub: str
    azp: str
    aud: list[str]
    sid: str | None = None
    email: str | None = None
    email_verified: bool
    roles: frozenset[str]
    scopes: frozenset[str]
    effective_permissions: frozenset[str]
    exp: int


class TokenSummary(_StrictDTO):
    azp: str
    aud: list[str]
    scope: str
    exp: int


class ExchangedToken(_StrictDTO):
    access_token: str
    expires_at: AwareDatetime
    scope: str


class DbLease(_StrictDTO):
    username: str
    password: str
    lease_id: str
    ttl_seconds: int = Field(ge=1)


class TicketRecord(_StrictDTO):
    ticket_id: str
    owner_sub: str
    owner_email: str
    subject: str
    body: str
    status: TicketStatus
    category: TicketCategory | None = None
    internal_note: str | None = None
    draft_reply: str | None = None
    refund_amount_cents: int | None = None
    refunded_by_sub: str | None = None
    refunded_at: AwareDatetime | None = None
    created_at: AwareDatetime


class CreateTicketRequest(_StrictDTO):
    subject: str = Field(min_length=1, max_length=200)
    body: str = Field(min_length=1, max_length=4000)


class TriageTicketRequest(_StrictDTO):
    category: TicketCategory
    internal_note: str = Field(min_length=1, max_length=2000)
    draft_reply: str = Field(min_length=1, max_length=2000)


class RefundTicketRequest(_StrictDTO):
    amount_cents: int = Field(ge=1)
    reason: str = Field(min_length=1, max_length=500)


class HitlApprovalRecord(_StrictDTO):
    approval_id: str
    human_sub: str
    sid: str
    agent_client_id: str
    ticket_id: str
    amount_cents: int = Field(ge=1)
    reason: str
    params_hash: str
    status: HitlStatus
    approver_sub: str | None = None
    decided_at: AwareDatetime | None = None
    created_at: AwareDatetime
    expires_at: AwareDatetime
    executed_at: AwareDatetime | None = None


class HitlAssertionClaims(_StrictDTO):
    iss: str
    aud: str
    jti: str = Field(min_length=1)
    sub: str
    ticket_id: str
    amount_cents: int = Field(ge=1)
    reason_sha256: str
    iat: int
    exp: int


class ToolDescriptor(_StrictDTO):
    server_id: str
    name: str
    title: str | None = None
    description: str
    input_schema: dict[str, Any]
    output_schema: dict[str, Any] | None = None
    annotations: dict[str, Any] = Field(default_factory=dict)


class ToolPinRecord(_StrictDTO):
    server_id: str
    tool_name: str
    sha256_digest: str
    status: ToolPinStatus


class AuditEventRecord(_StrictDTO):
    event_id: str
    lab_run_id: int
    correlation_id: str
    timestamp_utc: AwareDatetime
    human_sub: str
    agent_client_id: str
    source_layer: str
    server_id: str | None = None
    tool_or_route: str
    args_hmac_sha256: str
    token_summary: TokenSummary | None = None
    decision: AuditDecision
    reason_code: str
    injection_flags: list[str] = Field(default_factory=list)
    pii_redacted_count: int = Field(ge=0, default=0)
    latency_ms: int = Field(ge=0)


class PolicyDecision(_StrictDTO):
    allowed: bool
    decision: AuditDecision
    reason_code: str
    http_status: int | None = None
    message: str = ""
    details: dict[str, Any] = Field(default_factory=dict)
