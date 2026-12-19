"""Durable DBOS workflow and launcher for unattended scheduler runs (H-1, ADR-12).

Security invariant: NEVER return access tokens, refresh tokens, or secrets from any
``@DBOS.step()`` function because DBOS checkpoints step outputs into PostgreSQL.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from dbos import DBOS, SetWorkflowID

from src.agent_scheduler.actions import (
    ActionContext,
    ActionOutcome,
    extract_tickets,
    poll_single_refund_approval,
    propose_single_refund,
    select_list_tool,
    triage_single_ticket,
)
from src.agent_scheduler.dispatcher import Dispatcher
from src.agent_scheduler.grant_service import GrantService
from src.agent_scheduler.mcp_tool_caller import SchedulerMcpToolCaller
from src.agent_scheduler.repository import GrantRepository
from src.agent_scheduler.schedule_repository import (
    RunOutcome,
    RunTriggerType,
    ScheduleRecord,
    ScheduleRunRepository,
)
from src.shared.config import AppConfig
from src.shared.orchestration import ToolCallBudget, build_step_idempotency_key
from src.shared.ports import DecisionPort

log = logging.getLogger(__name__)


@dataclass(slots=True)
class WorkflowRuntime:
    """Runtime dependencies injected into DBOS steps before DBOS.launch()."""

    cfg: AppConfig
    grant_repo: GrantRepository
    grant_service: GrantService
    schedule_repo: ScheduleRunRepository
    dispatcher: Dispatcher
    tool_caller: SchedulerMcpToolCaller
    decision_port: DecisionPort


_WORKFLOW_RUNTIME: WorkflowRuntime | None = None


def set_workflow_runtime(runtime: WorkflowRuntime) -> None:
    global _WORKFLOW_RUNTIME
    _WORKFLOW_RUNTIME = runtime


def clear_workflow_runtime() -> None:
    global _WORKFLOW_RUNTIME
    _WORKFLOW_RUNTIME = None


def get_workflow_runtime() -> WorkflowRuntime:
    if _WORKFLOW_RUNTIME is None:
        raise RuntimeError("WorkflowRuntime is not initialized for agent-scheduler")
    return _WORKFLOW_RUNTIME


def _build_step_ctx(
    rt: WorkflowRuntime,
    *,
    run_id: str,
    schedule_id: str,
    grant_id: str,
    action: str,
    trigger_type: str,
    grant_scopes: list[str],
    approval_window_seconds: int | None = None,
    grant_expires_at: str | None = None,
    remaining_calls: int | None = None,
) -> ActionContext:
    async def _call_tool(
        tool_name: str, arguments: dict[str, Any], meta: dict[str, Any]
    ) -> dict[str, Any]:
        corr_id = f"corr-{run_id.replace(':', '-')}"[:128]
        return await rt.tool_caller.call_tool(
            grant_id=grant_id,
            correlation_id=corr_id,
            tool_name=tool_name,
            arguments=arguments,
            meta=meta,
        )

    max_calls = (
        remaining_calls
        if remaining_calls is not None
        else rt.cfg.scheduler.max_tool_calls_per_run
    )
    return ActionContext(
        cfg=rt.cfg,
        decision_port=rt.decision_port,
        call_tool=_call_tool,
        run_id=run_id,
        grant_id=grant_id,
        schedule_id=schedule_id,
        trigger_type=trigger_type,
        grant_scopes=frozenset(grant_scopes),
        action=action,
        approval_window_seconds=approval_window_seconds,
        grant_expires_at=grant_expires_at,
        budget=ToolCallBudget(max_calls=max(0, max_calls)),
    )


def _step_fn(fn: Any) -> Any:
    """Return the underlying async callable when invoked directly outside DBOS runtime."""
    return getattr(fn, "__wrapped__", fn)


@DBOS.step()
async def load_run_context_step(schedule_id: str, grant_id: str) -> dict[str, Any]:
    """Load non-secret schedule and grant metadata required for a run."""
    rt = get_workflow_runtime()
    grant = await rt.grant_repo.get_by_id(grant_id)
    if grant is None:
        raise RuntimeError(f"Grant {grant_id!r} not found")
    schedule = await rt.schedule_repo.get_schedule(schedule_id)
    if schedule is None:
        raise RuntimeError(f"Schedule {schedule_id!r} not found")
    return {
        "action": grant.action,
        "scopes": list(grant.scopes),
        "approval_window_seconds": schedule.approval_window_seconds,
        "grant_expires_at": grant.expires_at.isoformat(),
    }


@DBOS.step()
async def discover_and_list_tickets_step(
    run_id: str,
    schedule_id: str,
    grant_id: str,
    action: str,
    trigger_type: str,
    grant_scopes: list[str],
) -> list[dict[str, Any]]:
    """Refresh Token_A in memory, run tools/list, and return bounded candidate tickets."""
    rt = get_workflow_runtime()
    corr_id = f"corr-{run_id.replace(':', '-')}"[:128]
    await rt.tool_caller.list_tools(grant_id=grant_id, correlation_id=corr_id)

    list_tool = select_list_tool(frozenset(grant_scopes))
    meta = {
        "idempotency_key": build_step_idempotency_key(run_id, "list_tickets", "all"),
        "grant_id": grant_id,
        "schedule_id": schedule_id,
        "run_id": run_id,
        "trigger_type": trigger_type,
        "action": action,
    }
    raw_res = await rt.tool_caller.call_tool(
        grant_id=grant_id,
        correlation_id=corr_id,
        tool_name=list_tool,
        arguments={},
        meta=meta,
    )
    tickets = extract_tickets(raw_res)
    if action == "triage_new_open_tickets":
        tickets = [
            t for t in tickets if str(t.get("status", "OPEN")).upper() == "OPEN"
        ]
    return tickets[: rt.cfg.scheduler.max_tickets_per_run]


@DBOS.step()
async def triage_ticket_step(
    run_id: str,
    schedule_id: str,
    grant_id: str,
    trigger_type: str,
    grant_scopes: list[str],
    ticket: dict[str, Any],
) -> dict[str, Any]:
    """Run decision evaluation + idempotent triage for one ticket (no tokens returned)."""
    rt = get_workflow_runtime()
    ctx = _build_step_ctx(
        rt,
        run_id=run_id,
        schedule_id=schedule_id,
        grant_id=grant_id,
        action="triage_new_open_tickets",
        trigger_type=trigger_type,
        grant_scopes=grant_scopes,
        remaining_calls=1,
    )
    result = await triage_single_ticket(ctx, ticket)
    return result.to_dict()


@DBOS.step()
async def propose_refund_step(
    run_id: str,
    schedule_id: str,
    grant_id: str,
    trigger_type: str,
    grant_scopes: list[str],
    approval_window_seconds: int,
    grant_expires_at: str,
    ticket: dict[str, Any],
) -> dict[str, Any]:
    """Evaluate refund candidate and open async HITL approval if eligible (no tokens returned)."""
    rt = get_workflow_runtime()
    ctx = _build_step_ctx(
        rt,
        run_id=run_id,
        schedule_id=schedule_id,
        grant_id=grant_id,
        action="propose_billing_refunds",
        trigger_type=trigger_type,
        grant_scopes=grant_scopes,
        approval_window_seconds=approval_window_seconds,
        grant_expires_at=grant_expires_at,
        remaining_calls=1,
    )
    result = await propose_single_refund(ctx, ticket)
    return result.to_dict()


@DBOS.step()
async def poll_refund_approval_step(
    run_id: str,
    schedule_id: str,
    grant_id: str,
    trigger_type: str,
    grant_scopes: list[str],
    ticket_id: str,
    amount_cents: int,
    approval_id: str,
    resolution: dict[str, Any],
) -> dict[str, Any]:
    """Re-refresh Token_A and poll async HITL proposal with approval_id only."""
    rt = get_workflow_runtime()
    ctx = _build_step_ctx(
        rt,
        run_id=run_id,
        schedule_id=schedule_id,
        grant_id=grant_id,
        action="propose_billing_refunds",
        trigger_type=trigger_type,
        grant_scopes=grant_scopes,
        remaining_calls=1,
    )
    terminal, result = await poll_single_refund_approval(
        ctx,
        ticket_id=ticket_id,
        amount_cents=amount_cents,
        approval_id=approval_id,
        resolution=resolution,
    )
    return {"terminal": terminal, "result": result.to_dict()}


@DBOS.step()
async def record_run_outcome_step(
    run_id: str, outcome_value: str, report: dict[str, Any]
) -> None:
    """Persist terminal run outcome and clear schedule.active_run_id."""
    rt = get_workflow_runtime()
    await rt.dispatcher.record_run_finished(run_id, RunOutcome(outcome_value), report)


def _summarize_results(results: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in results:
        outcome = str(item.get("outcome", "UNKNOWN"))
        counts[outcome] = counts.get(outcome, 0) + 1
    return counts


async def run_scheduled_workflow_body(
    run_id: str,
    schedule_id: str,
    grant_id: str,
    trigger_type: str,
    *,
    use_dbos_steps: bool = True,
) -> dict[str, Any]:
    """Execute one scheduled or run-now delegated action through durable steps."""
    rt = get_workflow_runtime()
    max_calls = rt.cfg.scheduler.max_tool_calls_per_run
    poll_seconds = float(rt.cfg.scheduler.approval_poll_seconds)
    load_ctx = load_run_context_step if use_dbos_steps else _step_fn(load_run_context_step)
    disc_list = (
        discover_and_list_tickets_step
        if use_dbos_steps
        else _step_fn(discover_and_list_tickets_step)
    )
    triage_one = triage_ticket_step if use_dbos_steps else _step_fn(triage_ticket_step)
    propose_one = propose_refund_step if use_dbos_steps else _step_fn(propose_refund_step)
    poll_one = (
        poll_refund_approval_step if use_dbos_steps else _step_fn(poll_refund_approval_step)
    )
    record_out = (
        record_run_outcome_step if use_dbos_steps else _step_fn(record_run_outcome_step)
    )
    sleep_fn = DBOS.sleep_async if use_dbos_steps else asyncio.sleep

    try:
        meta = await load_ctx(schedule_id, grant_id)
        action = str(meta["action"])
        grant_scopes = [str(s) for s in meta["scopes"]]
        approval_window = int(meta["approval_window_seconds"])
        grant_expires_at = str(meta["grant_expires_at"])

        if max_calls < 1:
            report = {
                "action": action,
                "trigger_type": trigger_type,
                "results": [],
                "summary": {},
            }
            await record_out(run_id, RunOutcome.EXECUTED.value, report)
            return report

        tickets = await disc_list(
            run_id, schedule_id, grant_id, action, trigger_type, grant_scopes
        )
        calls_used = 1  # list_tickets consumed 1 tool call
        results: list[dict[str, Any]] = []

        if action == "triage_new_open_tickets":
            for ticket in tickets:
                if calls_used >= max_calls:
                    results.append(
                        {
                            "ticket_id": str(ticket.get("ticket_id", "")),
                            "outcome": ActionOutcome.NEEDS_HUMAN.value,
                            "reason": "tool_budget_exhausted",
                        }
                    )
                    break
                res = await triage_one(
                    run_id, schedule_id, grant_id, trigger_type, grant_scopes, ticket
                )
                results.append(res)
                if res.get("outcome") == ActionOutcome.TRIAGED.value:
                    calls_used += 1
        elif action == "propose_billing_refunds":
            pending: list[dict[str, Any]] = []
            for ticket in tickets:
                if calls_used >= max_calls:
                    results.append(
                        {
                            "ticket_id": str(ticket.get("ticket_id", "")),
                            "outcome": ActionOutcome.NEEDS_HUMAN.value,
                            "reason": "tool_budget_exhausted",
                        }
                    )
                    break
                res = await propose_one(
                    run_id,
                    schedule_id,
                    grant_id,
                    trigger_type,
                    grant_scopes,
                    approval_window,
                    grant_expires_at,
                    ticket,
                )
                if res.get("outcome") == ActionOutcome.PROPOSED.value and res.get("approval_id"):
                    calls_used += 1
                    pending.append(res)
                else:
                    results.append(res)

            max_polls = max(1, int(approval_window / max(poll_seconds, 0.1)) + 2)
            for prop in pending:
                final_item = prop
                for _ in range(max_polls):
                    await sleep_fn(poll_seconds)
                    polled = await poll_one(
                        run_id,
                        schedule_id,
                        grant_id,
                        trigger_type,
                        grant_scopes,
                        str(prop["ticket_id"]),
                        int(prop["amount_cents"]),
                        str(prop["approval_id"]),
                        dict(prop.get("metadata") or {}),
                    )
                    final_item = dict(polled["result"])
                    if polled.get("terminal"):
                        break
                results.append(final_item)
        else:
            raise ValueError(f"Unsupported scheduler action: {action!r}")

        report = {
            "action": action,
            "trigger_type": trigger_type,
            "results": results,
            "summary": _summarize_results(results),
        }
        await record_out(run_id, RunOutcome.EXECUTED.value, report)
        return report
    except asyncio.CancelledError:
        try:
            await rt.dispatcher.record_run_finished(
                run_id, RunOutcome.CANCELLED, {"reason": "cancelled"}
            )
        except Exception:
            log.exception("Failed recording CANCELLED outcome for run %s", run_id)
        raise
    except Exception as exc:
        err_report = {
            "error_code": str(getattr(exc, "code", type(exc).__name__)),
            "message": str(exc)[:300],
        }
        try:
            await rt.dispatcher.record_run_finished(
                run_id, RunOutcome.FAILED, err_report
            )
        except Exception:
            log.exception("Failed recording FAILED outcome for run %s", run_id)
        raise


@DBOS.workflow()
async def execute_scheduled_run(
    run_id: str,
    schedule_id: str,
    grant_id: str,
    trigger_type: str,
) -> dict[str, Any]:
    """Durable DBOS workflow executing one scheduled or run-now delegated action."""
    return await run_scheduled_workflow_body(
        run_id, schedule_id, grant_id, trigger_type, use_dbos_steps=True
    )


async def dbos_workflow_status_reader(workflow_id: str) -> str | None:
    """Return DBOS workflow status string for `workflow_id`, or None if missing."""
    info = await DBOS.get_workflow_status_async(workflow_id)
    if info is None:
        return None
    raw_status = info.status
    return str(getattr(raw_status, "value", raw_status))


class DbosRunLauncher:
    """Production RunLauncher starting one idempotent DBOS workflow keyed by run_id."""

    async def __call__(
        self,
        *,
        run_id: str,
        schedule: ScheduleRecord,
        grant: Any,
        trigger_type: RunTriggerType,
        slot: datetime | None,
        late: bool,
        coalesced: int,
    ) -> None:
        del slot, late, coalesced
        with SetWorkflowID(run_id):
            await DBOS.start_workflow_async(
                execute_scheduled_run,
                run_id,
                schedule.schedule_id,
                grant.grant_id,
                trigger_type.value,
            )
