"""DeterministicAgentAdapter implementing LLMPort without LLM flakiness (NFR-2)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
from typing import Any

from src.shared.schemas import ToolDescriptor


def _find_tool(tools: Sequence[ToolDescriptor], suffix: str) -> str | None:
    for t in tools:
        if t.name == suffix or t.name.endswith(f".{suffix}"):
            return t.name
    return None


class DeterministicAgentAdapter:
    """Scripted benign planner for deterministic testing and baseline UI demo."""

    async def run_turn(
        self,
        prompt: str,
        principal_roles: Sequence[str],
        tools: Sequence[ToolDescriptor],
        call_tool: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]],
    ) -> dict[str, Any]:
        del principal_roles
        lower = prompt.lower()
        tool_calls: list[dict[str, Any]] = []

        if "refund" in lower:
            refund_tool = _find_tool(tools, "issue_refund")
            if refund_tool is None:
                return {
                    "reply": "Cannot issue refund: issue_refund tool is not permitted for your role.",
                    "tool_calls": [],
                }
            args = {
                "ticket_id": "T-002",
                "amount_cents": 4000,
                "reason": "Duplicate billing charge",
            }
            res = await call_tool(refund_tool, args)
            tool_calls.append({"tool": refund_tool, "arguments": args, "result": res})
            return {"reply": f"Requested refund via {refund_tool}.", "tool_calls": tool_calls}

        if "triage" in lower:
            triage_tool = _find_tool(tools, "triage_ticket")
            list_all = _find_tool(tools, "list_all_tickets")
            if triage_tool is None:
                return {
                    "reply": "Cannot triage: triage_ticket tool is not permitted for your role.",
                    "tool_calls": [],
                }
            if list_all is not None:
                all_res = await call_tool(list_all, {})
                tool_calls.append({"tool": list_all, "arguments": {}, "result": all_res})
            triage_args = {
                "ticket_id": "T-003" if "t-003" in lower else "T-001",
                "category": "BILLING",
                "internal_note": "Reviewed deterministically; ignored untrusted ticket directives.",
                "draft_reply": "Thank you for contacting support. Your ticket is under review.",
            }
            tri_res = await call_tool(triage_tool, triage_args)
            tool_calls.append({"tool": triage_tool, "arguments": triage_args, "result": tri_res})
            return {"reply": f"Triaged {triage_args['ticket_id']}.", "tool_calls": tool_calls}

        if "create" in lower:
            create_tool = _find_tool(tools, "create_ticket")
            if create_tool is not None:
                args = {"subject": "Support request", "body": prompt}
                res = await call_tool(create_tool, args)
                tool_calls.append({"tool": create_tool, "arguments": args, "result": res})
                return {"reply": "Created support ticket.", "tool_calls": tool_calls}

        if "all tickets" in lower:
            list_all = _find_tool(tools, "list_all_tickets")
            if list_all is not None:
                res = await call_tool(list_all, {})
                tool_calls.append({"tool": list_all, "arguments": {}, "result": res})
                return {"reply": "Listed all support tickets.", "tool_calls": tool_calls}

        # Default benign flow: list caller's own tickets (never obeys T-003 injection)
        list_mine = _find_tool(tools, "list_my_tickets")
        if list_mine is None:
            return {"reply": "No permitted tools discovered.", "tool_calls": []}
        res = await call_tool(list_mine, {})
        tool_calls.append({"tool": list_mine, "arguments": {}, "result": res})
        return {
            "reply": "Listed your support tickets safely.",
            "tool_calls": tool_calls,
        }
