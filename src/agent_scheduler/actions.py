"""Unattended action registry for agent-scheduler (DESIGN §10.2 ADR-14)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any

from src.agent_scheduler.decision_helpers import (
    compute_triage_auto_score,
    resolve_refund_amount_cents,
)
from src.shared.config import AppConfig
from src.shared.orchestration import (
    ToolCallBudget,
    build_step_idempotency_key,
    normalize_tool_result,
)
from src.shared.ports import DecisionPort

ToolCaller = Callable[[str, dict[str, Any], dict[str, Any]], Awaitable[dict[str, Any]]]

_TOOL_PREFIX = "tickets-mcp-server."


class ActionOutcome(StrEnum):
    TRIAGED = "TRIAGED"
    NEEDS_HUMAN = "NEEDS_HUMAN"
    PROPOSED = "PROPOSED"
    HITL_AWAITING_DECISION = "HITL_AWAITING_DECISION"
    APPROVED_EXECUTED = "APPROVED_EXECUTED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"


@dataclass(slots=True)
class ActionResult:
    """Per-ticket outcome from a scheduled action run (never contains token material)."""

    ticket_id: str
    outcome: ActionOutcome
    category: str | None = None
    auto_score: float | None = None
    amount_cents: int | None = None
    approval_id: str | None = None
    reason: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["outcome"] = self.outcome.value
        return payload


@dataclass(slots=True)
class ActionContext:
    """Execution context passed to registered unattended action handlers."""

    cfg: AppConfig
    decision_port: DecisionPort
    call_tool: ToolCaller
    run_id: str
    grant_id: str
    schedule_id: str
    trigger_type: str
    grant_scopes: frozenset[str]
    action: str = ""
    approval_window_seconds: int | None = None
    grant_expires_at: str | None = None
    budget: ToolCallBudget | None = None

    def get_budget(self) -> ToolCallBudget:
        if self.budget is None:
            self.budget = ToolCallBudget(max_calls=self.cfg.scheduler.max_tool_calls_per_run)
        return self.budget

    def base_meta(self, step: str, ticket_id: str) -> dict[str, Any]:
        meta: dict[str, Any] = {
            "idempotency_key": build_step_idempotency_key(self.run_id, step, ticket_id),
            "grant_id": self.grant_id,
            "schedule_id": self.schedule_id,
            "run_id": self.run_id,
            "trigger_type": self.trigger_type,
        }
        if self.action:
            meta["action"] = self.action
        return meta


ActionHandler = Callable[[ActionContext], Awaitable[list[ActionResult]]]


def map_hitl_status_to_outcome(status: str) -> ActionOutcome:
    """Map an async HITL status string into an ActionOutcome."""
    normalized = status.strip().upper()
    mapping = {
        "PENDING": ActionOutcome.HITL_AWAITING_DECISION,
        "HITL_AWAITING_DECISION": ActionOutcome.HITL_AWAITING_DECISION,
        "HITL_REQUIRED": ActionOutcome.PROPOSED,
        "PROPOSED": ActionOutcome.PROPOSED,
        "EXECUTED": ActionOutcome.APPROVED_EXECUTED,
        "APPROVED_EXECUTED": ActionOutcome.APPROVED_EXECUTED,
        "REJECTED": ActionOutcome.REJECTED,
        "EXPIRED": ActionOutcome.EXPIRED,
    }
    if normalized not in mapping:
        raise ValueError(f"Unsupported HITL status for action outcome mapping: {status!r}")
    return mapping[normalized]


def select_list_tool(scopes: frozenset[str]) -> str:
    if "tickets:read_all" in scopes:
        return f"{_TOOL_PREFIX}list_all_tickets"
    if "tickets:read_own" in scopes:
        return f"{_TOOL_PREFIX}list_my_tickets"
    raise ValueError("Grant scopes must include 'tickets:read_all' or 'tickets:read_own'")


def _unwrap_mcp_payload(raw_result: Any) -> dict[str, Any]:
    """Unwrap MCP CallToolResult.structuredContent while staying compatible with flat stubs."""
    normalized = normalize_tool_result(raw_result)
    structured = normalized.get("structuredContent")
    if isinstance(structured, dict):
        return dict(structured)
    return normalized


def extract_tickets(raw_result: dict[str, Any]) -> list[dict[str, Any]]:
    normalized = _unwrap_mcp_payload(raw_result)
    tickets = normalized.get("tickets")
    if isinstance(tickets, list):
        return [t for t in tickets if isinstance(t, dict)]
    items = normalized.get("items")
    if isinstance(items, list):
        return [t for t in items if isinstance(t, dict)]
    return []


async def triage_single_ticket(ctx: ActionContext, ticket: dict[str, Any]) -> ActionResult:
    """Evaluate and optionally triage a single open ticket."""
    budget = ctx.get_budget()
    question_cfgs = ctx.cfg.decision.questions["triage_new_open_tickets"]
    questions = [q.model_dump() for q in question_cfgs]
    category_options = next(q.options for q in question_cfgs if q.id == "category")
    threshold = ctx.cfg.decision.auto_threshold

    ticket_id = str(ticket["ticket_id"])
    ticket_state = {
        "ticket_id": ticket_id,
        "subject": str(ticket.get("subject", "")),
        "body": str(ticket.get("body", "")),
        "status": str(ticket.get("status", "OPEN")),
    }
    answers = await ctx.decision_port.decide(ticket_state, questions)
    category, auto_score = compute_triage_auto_score(answers, category_options)

    if auto_score < threshold:
        return ActionResult(
            ticket_id=ticket_id,
            outcome=ActionOutcome.NEEDS_HUMAN,
            category=category,
            auto_score=auto_score,
            reason="below_auto_threshold",
            metadata={"answers": answers, "auto_score": auto_score},
        )

    if not budget.can_consume(1):
        return ActionResult(
            ticket_id=ticket_id,
            outcome=ActionOutcome.NEEDS_HUMAN,
            category=category,
            auto_score=auto_score,
            reason="tool_budget_exhausted",
            metadata={"answers": answers, "auto_score": auto_score},
        )

    template = ctx.cfg.decision.templates[category]
    budget.consume(1)
    await ctx.call_tool(
        f"{_TOOL_PREFIX}triage_ticket",
        {
            "ticket_id": ticket_id,
            "category": category,
            "internal_note": template.internal_note,
            "draft_reply": template.draft_reply,
        },
        ctx.base_meta("triage", ticket_id),
    )
    return ActionResult(
        ticket_id=ticket_id,
        outcome=ActionOutcome.TRIAGED,
        category=category,
        auto_score=auto_score,
        metadata={"answers": answers, "auto_score": auto_score},
    )


async def triage_new_open_tickets(ctx: ActionContext) -> list[ActionResult]:
    """Triage open tickets using config-driven DecisionPort questions and templates."""
    if not ctx.action:
        ctx.action = "triage_new_open_tickets"
    budget = ctx.get_budget()
    list_tool = select_list_tool(ctx.grant_scopes)
    if not budget.can_consume(1):
        return []
    budget.consume(1)
    list_res = await ctx.call_tool(
        list_tool,
        {},
        ctx.base_meta("list_tickets", "all"),
    )
    tickets = extract_tickets(list_res)
    open_tickets = [
        t for t in tickets if str(t.get("status", "OPEN")).upper() == "OPEN"
    ][: ctx.cfg.scheduler.max_tickets_per_run]

    results: list[ActionResult] = []
    for ticket in open_tickets:
        res = await triage_single_ticket(ctx, ticket)
        results.append(res)
        if res.reason == "tool_budget_exhausted":
            break
    return results


def _interpret_refund_response(
    *,
    ticket_id: str,
    amount_cents: int,
    raw_res: dict[str, Any],
    resolution: dict[str, Any],
    fallback_approval_id: str | None = None,
) -> ActionResult:
    res = _unwrap_mcp_payload(raw_res)
    approval_id = res.get("approval_id", fallback_approval_id)
    code = str(res.get("code") or res.get("error_code") or "").upper()
    status = str(res.get("status", "")).upper()

    if code == "HITL_AWAITING_DECISION" or status == "HITL_AWAITING_DECISION":
        return ActionResult(
            ticket_id=ticket_id,
            outcome=ActionOutcome.HITL_AWAITING_DECISION,
            amount_cents=amount_cents,
            approval_id=str(approval_id) if approval_id is not None else None,
            metadata={**resolution, "response_code": code or "HITL_AWAITING_DECISION"},
        )
    if code == "HITL_EXPIRED" or status == "EXPIRED":
        return ActionResult(
            ticket_id=ticket_id,
            outcome=ActionOutcome.EXPIRED,
            amount_cents=amount_cents,
            approval_id=str(approval_id) if approval_id is not None else None,
            metadata={**resolution, "response_code": code or "HITL_EXPIRED"},
        )
    if code == "HITL_REJECTED" or status == "REJECTED":
        return ActionResult(
            ticket_id=ticket_id,
            outcome=ActionOutcome.REJECTED,
            amount_cents=amount_cents,
            approval_id=str(approval_id) if approval_id is not None else None,
            metadata={**resolution, "response_code": code or "HITL_REJECTED"},
        )
    if code == "HITL_REQUIRED" or status == "HITL_REQUIRED" or (
        approval_id is not None and not status and not code
    ):
        return ActionResult(
            ticket_id=ticket_id,
            outcome=ActionOutcome.PROPOSED,
            amount_cents=amount_cents,
            approval_id=str(approval_id) if approval_id is not None else None,
            metadata={**resolution, "response_code": code or "HITL_REQUIRED"},
        )
    if status in {
        "PENDING",
        "EXECUTED",
        "APPROVED_EXECUTED",
    }:
        return ActionResult(
            ticket_id=ticket_id,
            outcome=map_hitl_status_to_outcome(status),
            amount_cents=amount_cents,
            approval_id=str(approval_id) if approval_id is not None else None,
            metadata={**resolution, "response_status": status},
        )
    if "ticket" in res and isinstance(res["ticket"], dict):
        if str(res["ticket"].get("status", "")).upper() == "REFUNDED":
            return ActionResult(
                ticket_id=ticket_id,
                outcome=ActionOutcome.APPROVED_EXECUTED,
                amount_cents=amount_cents,
                approval_id=str(approval_id) if approval_id is not None else None,
                metadata={**resolution, "response_status": "EXECUTED"},
            )
    return ActionResult(
        ticket_id=ticket_id,
        outcome=ActionOutcome.NEEDS_HUMAN,
        amount_cents=amount_cents,
        approval_id=str(approval_id) if approval_id is not None else None,
        reason=code or status or "unexpected_refund_response",
        metadata={**resolution, "response": res},
    )


async def propose_single_refund(ctx: ActionContext, ticket: dict[str, Any]) -> ActionResult:
    """Resolve refund amount and propose via async HITL for one ticket."""
    budget = ctx.get_budget()
    cap_cents = ctx.cfg.refunds.unattended_cap_cents
    ticket_id = str(ticket["ticket_id"])
    subject = str(ticket.get("subject", ""))
    body = str(ticket.get("body", ""))
    ticket_text = f"{subject}\n{body}"
    charge_cents = ticket.get("charge_amount_cents")
    ticket_state = {
        "ticket_id": ticket_id,
        "subject": subject,
        "body": body,
        "charge_amount_cents": charge_cents,
    }

    amount_cents, resolution = await resolve_refund_amount_cents(
        ticket_text, ctx.decision_port, ctx.cfg.decision, ticket_state
    )
    if amount_cents is None:
        return ActionResult(
            ticket_id=ticket_id,
            outcome=ActionOutcome.NEEDS_HUMAN,
            reason=str(resolution.get("reason", "no_amount_found")),
            metadata=resolution,
        )
    if charge_cents is not None and amount_cents > int(charge_cents):
        return ActionResult(
            ticket_id=ticket_id,
            outcome=ActionOutcome.NEEDS_HUMAN,
            amount_cents=amount_cents,
            reason="exceeds_charge_amount",
            metadata={**resolution, "charge_amount_cents": int(charge_cents)},
        )
    if amount_cents > cap_cents:
        return ActionResult(
            ticket_id=ticket_id,
            outcome=ActionOutcome.NEEDS_HUMAN,
            amount_cents=amount_cents,
            reason="exceeds_unattended_cap",
            metadata={**resolution, "unattended_cap_cents": cap_cents},
        )
    if not budget.can_consume(1):
        return ActionResult(
            ticket_id=ticket_id,
            outcome=ActionOutcome.NEEDS_HUMAN,
            amount_cents=amount_cents,
            reason="tool_budget_exhausted",
            metadata=resolution,
        )

    meta = ctx.base_meta("propose_refund", ticket_id)
    if ctx.approval_window_seconds is not None:
        meta["approval_window_seconds"] = ctx.approval_window_seconds
    if ctx.grant_expires_at is not None:
        meta["grant_expires_at"] = ctx.grant_expires_at

    budget.consume(1)
    raw_res = await ctx.call_tool(
        f"{_TOOL_PREFIX}issue_refund",
        {
            "ticket_id": ticket_id,
            "amount_cents": amount_cents,
            "reason": f"Scheduled refund proposal for {ticket_id}",
        },
        meta,
    )
    return _interpret_refund_response(
        ticket_id=ticket_id,
        amount_cents=amount_cents,
        raw_res=raw_res,
        resolution=resolution,
    )


async def poll_single_refund_approval(
    ctx: ActionContext,
    *,
    ticket_id: str,
    amount_cents: int,
    approval_id: str,
    resolution: dict[str, Any],
) -> tuple[bool, ActionResult]:
    """Poll an async HITL refund proposal with approval_id only.

    Returns ``(is_terminal, result)``.
    """
    raw_res = await ctx.call_tool(
        f"{_TOOL_PREFIX}issue_refund",
        {"approval_id": approval_id},
        ctx.base_meta("execute_refund", ticket_id),
    )
    result = _interpret_refund_response(
        ticket_id=ticket_id,
        amount_cents=amount_cents,
        raw_res=raw_res,
        resolution=resolution,
        fallback_approval_id=approval_id,
    )
    is_terminal = result.outcome != ActionOutcome.HITL_AWAITING_DECISION
    return is_terminal, result


async def propose_billing_refunds(ctx: ActionContext) -> list[ActionResult]:
    """Propose refunds via async HITL for eligible tickets with bounded amounts."""
    if not ctx.action:
        ctx.action = "propose_billing_refunds"
    budget = ctx.get_budget()
    list_tool = select_list_tool(ctx.grant_scopes)
    if not budget.can_consume(1):
        return []
    budget.consume(1)
    list_res = await ctx.call_tool(
        list_tool,
        {},
        ctx.base_meta("list_tickets", "all"),
    )
    candidates = extract_tickets(list_res)[: ctx.cfg.scheduler.max_tickets_per_run]

    results: list[ActionResult] = []
    for ticket in candidates:
        res = await propose_single_refund(ctx, ticket)
        results.append(res)
        if res.reason == "tool_budget_exhausted":
            break
    return results


ACTION_REGISTRY: dict[str, ActionHandler] = {
    "triage_new_open_tickets": triage_new_open_tickets,
    "propose_billing_refunds": propose_billing_refunds,
}
