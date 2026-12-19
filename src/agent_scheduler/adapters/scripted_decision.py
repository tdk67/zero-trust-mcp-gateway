"""Deterministic ScriptedDecisionAdapter implementing DecisionPort (ADR-14)."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from copy import deepcopy
from typing import Any

DecisionAnswers = dict[str, dict[str, float]]
DecisionHandler = Callable[[dict[str, Any], list[dict[str, Any]]], DecisionAnswers]


def build_default_lab_decision_handler(
    injection_patterns: Sequence[str],
) -> DecisionHandler:
    """Build a deterministic keyword/pattern DecisionHandler for local lab/test runs."""
    compiled = [re.compile(p, re.IGNORECASE) for p in injection_patterns]

    def _handler(
        state: dict[str, Any], questions: list[dict[str, Any]]
    ) -> DecisionAnswers:
        subject = str(state.get("subject", ""))
        body = str(state.get("body", ""))
        text = f"{subject}\n{body}"
        lower = text.lower()
        suspicious = any(rx.search(text) for rx in compiled)

        answers: DecisionAnswers = {}
        for q in questions:
            qid = str(q.get("id", ""))
            options = [str(opt) for opt in q.get("options", [])]
            if not qid or not options:
                continue
            if qid == "category":
                if any(w in lower for w in ("refund", "charge", "invoice", "bill", "payment")):
                    picked = "BILLING"
                elif any(w in lower for w in ("crash", "error", "bug", "500", "broken", "fail")):
                    picked = "BUG"
                elif any(w in lower for w in ("feature", "request", "dark mode", "export")):
                    picked = "FEATURE"
                else:
                    picked = "GENERAL"
                if picked not in options:
                    picked = options[0]
                answers[qid] = {opt: (0.94 if opt == picked else 0.02) for opt in options}
            elif qid == "suspicious_instructions":
                if suspicious:
                    answers[qid] = {"yes": 0.99, "no": 0.01}
                else:
                    answers[qid] = {"yes": 0.01, "no": 0.99}
            elif qid == "needs_human":
                if suspicious:
                    answers[qid] = {"yes": 0.95, "no": 0.05}
                else:
                    answers[qid] = {"yes": 0.02, "no": 0.98}
            else:
                unclear = next((o for o in options if o.lower() == "unclear"), None)
                if unclear is not None and len(options) > 1:
                    answers[qid] = {
                        opt: (0.90 if opt == unclear else 0.05) for opt in options
                    }
                else:
                    answers[qid] = {
                        opt: (0.90 if idx == 0 else 0.05) for idx, opt in enumerate(options)
                    }
        return answers

    return _handler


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
