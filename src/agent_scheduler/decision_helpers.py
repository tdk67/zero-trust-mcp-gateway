"""Deterministic amount extraction and fuzzy-AND gating helpers (ADR-14)."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from decimal import Decimal, InvalidOperation
from typing import Any

from src.shared.config import DecisionConfig
from src.shared.ports import DecisionPort


def _parse_amount_cents(raw: str) -> int | None:
    cleaned = raw.strip().lstrip("$").replace(",", "")
    if not cleaned:
        return None
    try:
        dec = Decimal(cleaned)
    except InvalidOperation:
        return None
    if not dec.is_finite() or dec <= 0:
        return None
    cents = int((dec * 100).quantize(Decimal("1")))
    return cents if cents > 0 else None


def extract_amounts_cents(text: str, regex: str) -> list[int]:
    """Extract sorted unique positive integer dollar amounts (in cents) from text."""
    pattern = re.compile(regex)
    seen: set[int] = set()
    for match in pattern.finditer(text):
        raw = match.group(1) if match.lastindex else match.group(0)
        cents = _parse_amount_cents(raw)
        if cents is not None:
            seen.add(cents)
    return sorted(seen)


def _positive_binary_probability(
    probs: Mapping[str, float], question_id: str
) -> float:
    for key in ("yes", "true", "YES", "TRUE"):
        if key in probs:
            return float(probs[key])
    for key in ("no", "false", "NO", "FALSE"):
        if key in probs:
            return max(0.0, min(1.0, 1.0 - float(probs[key])))
    raise ValueError(
        f"Binary question {question_id!r} missing 'yes'/'no' probability keys"
    )


def compute_triage_auto_score(
    answers: Mapping[str, Mapping[str, float]],
    category_options: Sequence[str],
) -> tuple[str, float]:
    """Compute `(top_category, auto_score)` via ADR-14 fuzzy AND.

    `auto_score = min(P(top category), 1 - P(needs_human), 1 - P(suspicious_instructions))`
    """
    if not category_options:
        raise ValueError("category_options must not be empty")
    for required_q in ("category", "needs_human", "suspicious_instructions"):
        if required_q not in answers:
            raise ValueError(f"Missing required triage answer {required_q!r}")

    cat_probs = answers["category"]
    top_category, top_prob = max(
        ((opt, float(cat_probs.get(opt, 0.0))) for opt in category_options),
        key=lambda item: item[1],
    )
    p_needs_human = _positive_binary_probability(answers["needs_human"], "needs_human")
    p_suspicious = _positive_binary_probability(
        answers["suspicious_instructions"], "suspicious_instructions"
    )
    auto_score = min(top_prob, 1.0 - p_needs_human, 1.0 - p_suspicious)
    return top_category, auto_score


async def resolve_refund_amount_cents(
    ticket_text: str,
    decision_port: DecisionPort,
    config: DecisionConfig,
    ticket_state: dict[str, Any],
) -> tuple[int | None, dict[str, Any]]:
    """Resolve a single candidate refund amount in cents from ticket text (ADR-14)."""
    amounts = extract_amounts_cents(ticket_text, config.amount_regex)
    if len(amounts) == 0:
        return None, {"reason": "no_amount_found"}
    if len(amounts) == 1:
        return amounts[0], {"source": "regex_unique", "amount_cents": amounts[0]}

    dollar_to_cents = {f"${cents / 100:.2f}": cents for cents in amounts}
    options = [*dollar_to_cents.keys(), "unclear"]
    question: dict[str, Any] = {
        "id": "refund_amount",
        "type": "choice",
        "prompt": "Which dollar amount is the customer requesting to be refunded?",
        "options": options,
    }
    answers = await decision_port.decide(ticket_state, [question])
    probs = answers.get("refund_amount")
    if not probs:
        return None, {"reason": "ambiguous_amount", "error": "missing_refund_amount_answer"}

    top_option, confidence = max(
        ((opt, float(probs.get(opt, 0.0))) for opt in options),
        key=lambda item: item[1],
    )
    if top_option == "unclear" or confidence < config.auto_threshold:
        return None, {
            "reason": "ambiguous_amount",
            "top_option": top_option,
            "confidence": confidence,
            "probabilities": dict(probs),
        }

    return dollar_to_cents[top_option], {
        "source": "decision_choice",
        "top_option": top_option,
        "confidence": confidence,
        "probabilities": dict(probs),
    }
