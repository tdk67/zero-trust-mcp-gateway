"""Shared pure orchestration helpers reused by ai-agent and agent-scheduler."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from src.shared.schemas import ToolDescriptor


class ToolBudgetExceededError(RuntimeError):
    """Raised when an orchestration run attempts more tool calls than budgeted."""


def build_step_idempotency_key(run_id: str, step: str, ticket_id: str) -> str:
    """Return a deterministic idempotency key for a run step acting on a ticket."""
    clean_run = run_id.strip()
    clean_step = step.strip()
    clean_ticket = ticket_id.strip()
    if not clean_run or not clean_step or not clean_ticket:
        raise ValueError("run_id, step, and ticket_id must be non-empty strings")
    return f"{clean_run}:{clean_step}:{clean_ticket}"


@dataclass(slots=True)
class ToolCallBudget:
    """Bounded per-run tool-call counter."""

    max_calls: int
    used: int = 0

    def __post_init__(self) -> None:
        if self.max_calls < 1:
            raise ValueError("max_calls must be >= 1")
        if self.used < 0:
            raise ValueError("used must be >= 0")

    @property
    def remaining(self) -> int:
        return max(0, self.max_calls - self.used)

    def can_consume(self, count: int = 1) -> bool:
        if count < 0:
            raise ValueError("count must be >= 0")
        return self.used + count <= self.max_calls

    def consume(self, count: int = 1) -> int:
        """Consume `count` tool calls or raise ToolBudgetExceededError."""
        if count < 0:
            raise ValueError("count must be >= 0")
        if self.used + count > self.max_calls:
            raise ToolBudgetExceededError(
                f"Tool call budget exceeded: used={self.used}, requested={count}, max={self.max_calls}"
            )
        self.used += count
        return self.used


def normalize_tool_result(raw: Any) -> dict[str, Any]:
    """Normalize an MCP/orchestration result payload into a plain dictionary."""
    if isinstance(raw, dict):
        return dict(raw)
    if raw is None:
        return {}
    return {"value": raw}


def find_tool_name(tools: Sequence[ToolDescriptor], suffix: str) -> str | None:
    """Return the first tool name matching `suffix` exactly or as `.<suffix>`."""
    for tool in tools:
        if tool.name == suffix or tool.name.endswith(f".{suffix}"):
            return tool.name
    return None
