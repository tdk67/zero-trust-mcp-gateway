"""Deterministic ScriptedDecisionAdapter implementing DecisionPort (ADR-14)."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from copy import deepcopy
from typing import Any

DecisionAnswers = dict[str, dict[str, float]]
DecisionHandler = Callable[[dict[str, Any], list[dict[str, Any]]], DecisionAnswers]


class ScriptedDecisionAdapter:
    """Returns pre-scripted probability distributions keyed by ticket_id or callable."""

    def __init__(
        self,
        *,
        by_ticket: Mapping[str, DecisionAnswers] | None = None,
        default_answers: DecisionAnswers | None = None,
        handler: DecisionHandler | None = None,
    ) -> None:
        self._by_ticket: dict[str, DecisionAnswers] = {
            k: deepcopy(v) for k, v in (by_ticket or {}).items()
        }
        self._default_answers: DecisionAnswers | None = (
            deepcopy(default_answers) if default_answers is not None else None
        )
        self._handler = handler
        self.calls: list[tuple[dict[str, Any], list[dict[str, Any]]]] = []

    async def decide(
        self,
        state: dict[str, Any],
        questions: list[dict[str, Any]],
    ) -> DecisionAnswers:
        self.calls.append((deepcopy(state), deepcopy(questions)))

        if self._handler is not None:
            return deepcopy(self._handler(deepcopy(state), deepcopy(questions)))

        ticket_id = state.get("ticket_id")
        if isinstance(ticket_id, str) and ticket_id in self._by_ticket:
            return deepcopy(self._by_ticket[ticket_id])

        if self._default_answers is not None:
            return deepcopy(self._default_answers)

        raise KeyError(
            f"No scripted decision fixture configured for ticket_id={ticket_id!r}"
        )
