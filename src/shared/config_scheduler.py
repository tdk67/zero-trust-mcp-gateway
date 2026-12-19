"""Milestone D configuration models and cross-field security invariants."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

if TYPE_CHECKING:
    from src.shared.config import AppConfig

NonEmptyStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]

# Worst-case serialized JSON size of a single ticket record
# (subject<=200, body<=4000, internal_note<=2000, draft_reply<=2000 + metadata/escaping overhead).
MAX_TICKET_JSON_BYTES = 9216


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class IdempotencyConfig(_StrictModel):
    retention_seconds: int = Field(ge=60, le=2_592_000)
    prune_interval_seconds: int = Field(ge=10, le=86400)
    in_progress_timeout_seconds: int = Field(ge=5, le=3600)
    tx_statement_timeout_seconds: int = Field(ge=1, le=300)


class UnattendedWindowSecondsConfig(_StrictModel):
    min: int = Field(ge=1)
    default: int = Field(ge=1)
    max: int = Field(ge=1)

    @model_validator(mode="after")
    def _validate_bounds(self) -> UnattendedWindowSecondsConfig:
        if not (self.min <= self.default <= self.max):
            raise ValueError(
                "hitl.unattended_window_seconds invariant violated: min <= default <= max"
            )
        return self


class RefundsConfig(_StrictModel):
    unattended_cap_cents: int = Field(ge=1)


class UnattendedRateLimitConfig(_StrictModel):
    requests_per_window: int = Field(ge=1)
    window_seconds: int = Field(ge=1)


class SchedulerActionConfig(_StrictModel):
    required_role: NonEmptyStr
    scopes: list[NonEmptyStr] = Field(min_length=1)
    tool_allowlist: list[NonEmptyStr] = Field(min_length=1)


class SchedulerConfig(_StrictModel):
    min_interval_seconds: int = Field(ge=1)
    max_grant_lifetime_seconds: int = Field(ge=1, le=604800)
    dispatcher_poll_seconds: int = Field(ge=1)
    approval_poll_seconds: int = Field(ge=1)
    max_tickets_per_run: int = Field(ge=1, le=500)
    max_tool_calls_per_run: int = Field(ge=1, le=2000)
    failure_pause_threshold: int = Field(ge=1, le=100)
    default_page_size: int = Field(ge=1, le=500)
    max_page_size: int = Field(ge=1, le=500)
    run_retention_seconds: int = Field(ge=60, le=2_592_000)
    run_prune_interval_seconds: int = Field(ge=10, le=86400)
    orphan_reconcile_grace_seconds: int = Field(ge=1, le=3600)
    reconcile_interval_seconds: int = Field(ge=1, le=3600)
    internal_auth_max_skew_seconds: int = Field(ge=5, le=300)
    actions: dict[NonEmptyStr, SchedulerActionConfig] = Field(min_length=1)

    @model_validator(mode="after")
    def _validate_page_bounds(self) -> SchedulerConfig:
        if self.default_page_size > self.max_page_size:
            raise ValueError(
                "scheduler.default_page_size must be <= scheduler.max_page_size"
            )
        return self


class DecisionQuestionConfig(_StrictModel):
    id: NonEmptyStr
    type: Literal["choice", "binary"]
    prompt: NonEmptyStr
    options: list[NonEmptyStr] = Field(min_length=2)


class DecisionTemplateConfig(_StrictModel):
    internal_note: NonEmptyStr
    draft_reply: NonEmptyStr


class DecisionConfig(_StrictModel):
    live_enabled: bool
    api_key_env: NonEmptyStr
    provider_model: NonEmptyStr
    endpoint: NonEmptyStr
    auto_threshold: float = Field(ge=0.0, le=1.0)
    questions: dict[NonEmptyStr, list[DecisionQuestionConfig]] = Field(min_length=1)
    amount_regex: NonEmptyStr
    templates: dict[NonEmptyStr, DecisionTemplateConfig] = Field(min_length=1)


def validate_milestone_d_invariants(
    cfg: AppConfig,
    valid_scopes: set[str],
    client_all_scopes: dict[str, set[str]],
) -> None:
    """Validate scheduler, decision, refund-cap, and unattended-delegation invariants."""
    cids = cfg.oidc.client_ids
    if cfg.refunds.unattended_cap_cents > cfg.hitl.max_refund_amount_cents:
        raise ValueError(
            "refunds.unattended_cap_cents must be <= hitl.max_refund_amount_cents"
        )
    if cfg.idempotency.retention_seconds < cfg.hitl.approval_ttl_seconds:
        raise ValueError(
            "idempotency.retention_seconds must be >= hitl.approval_ttl_seconds"
        )
    if cfg.idempotency.in_progress_timeout_seconds > cfg.idempotency.retention_seconds:
        raise ValueError(
            "idempotency.in_progress_timeout_seconds must be <= idempotency.retention_seconds"
        )
    if cfg.idempotency.in_progress_timeout_seconds < cfg.timeouts.http_seconds:
        raise ValueError(
            "idempotency.in_progress_timeout_seconds must be >= timeouts.http_seconds"
        )
    if cfg.idempotency.tx_statement_timeout_seconds >= cfg.idempotency.in_progress_timeout_seconds:
        raise ValueError(
            "idempotency.tx_statement_timeout_seconds must be < idempotency.in_progress_timeout_seconds"
        )
    if cfg.tickets.max_page_size * MAX_TICKET_JSON_BYTES > cfg.mcp_gateway.max_response_bytes:
        raise ValueError(
            "tickets.max_page_size * MAX_TICKET_JSON_BYTES must be <= mcp_gateway.max_response_bytes"
        )

    forbidden_scheduler = client_all_scopes[cids.agent_scheduler] & {
        "tickets:create",
        "tickets:refund",
        "tickets:delete",
        cfg.hitl.decide_scope,
        "grants:manage",
    }
    if forbidden_scheduler:
        raise ValueError(
            f"{cids.agent_scheduler} must never hold forbidden scopes: {sorted(forbidden_scheduler)}"
        )

    if cfg.scheduler.max_grant_lifetime_seconds > cfg.oidc.offline_session_max_lifespan_seconds:
        raise ValueError(
            "scheduler.max_grant_lifetime_seconds must be <= "
            "oidc.offline_session_max_lifespan_seconds"
        )

    forbidden_unattended_tools = {"create_ticket", "delete_ticket"}
    for action_name, action_cfg in cfg.scheduler.actions.items():
        if action_cfg.required_role not in set(cfg.oidc.roles):
            raise ValueError(
                f"scheduler.actions[{action_name!r}].required_role={action_cfg.required_role!r} "
                f"is not a non-lab role"
            )
        if action_cfg.required_role == "customer":
            raise ValueError(
                f"scheduler.actions[{action_name!r}].required_role must not be 'customer'"
            )
        unknown_action_scopes = set(action_cfg.scopes) - valid_scopes
        if unknown_action_scopes:
            raise ValueError(
                f"scheduler.actions[{action_name!r}] references unknown scopes: "
                f"{sorted(unknown_action_scopes)}"
            )
        ungranted_scopes = set(action_cfg.scopes) - client_all_scopes[cids.agent_scheduler]
        if ungranted_scopes:
            raise ValueError(
                f"scheduler.actions[{action_name!r}] scopes not permitted for "
                f"{cids.agent_scheduler}: {sorted(ungranted_scopes)}"
            )
        bad_tools = {
            t.rsplit(".", 1)[-1] for t in action_cfg.tool_allowlist
        } & forbidden_unattended_tools
        if bad_tools:
            raise ValueError(
                f"scheduler.actions[{action_name!r}].tool_allowlist must not include "
                f"forbidden unattended tools: {sorted(bad_tools)}"
            )

    try:
        re.compile(cfg.decision.amount_regex)
    except re.error as exc:
        raise ValueError(f"decision.amount_regex invalid regex: {exc}") from exc

    triage_questions = cfg.decision.questions.get("triage_new_open_tickets")
    if triage_questions:
        by_id = {q.id: q for q in triage_questions}
        cat_q = by_id.get("category")
        if cat_q is not None:
            missing_templates = set(cat_q.options) - set(cfg.decision.templates.keys())
            if missing_templates:
                raise ValueError(
                    f"decision.templates missing entries for categories: {sorted(missing_templates)}"
                )
