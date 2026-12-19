"""Opt-in contract check against the real configured decision provider.

Not part of the default suite (``testpaths`` is ``tests/unit``). Run explicitly:

    uv run --env-file .env pytest tests/live -m live_decision -v

Skips gracefully when ``EXTERNAL_LLM_API_KEY`` is unset.
"""

from __future__ import annotations

import asyncio
import os

import pytest

from src.agent_scheduler.adapters import DECISION_API_KEY_ENV, JevDecisionAdapter
from src.agent_scheduler.decision_helpers import compute_triage_auto_score
from src.shared.config import load_config

pytestmark = pytest.mark.live_decision


def test_live_decision_provider_returns_valid_triage_probabilities() -> None:
    if not os.environ.get(DECISION_API_KEY_ENV, "").strip():
        pytest.skip(f"{DECISION_API_KEY_ENV} is not set")

    cfg = load_config()
    questions = [
        q.model_dump() for q in cfg.decision.questions["triage_new_open_tickets"]
    ]
    category_options = next(q["options"] for q in questions if q["id"] == "category")
    state = {
        "ticket_id": "LIVE-CHECK-1",
        "subject": "CSV export returns HTTP 500",
        "body": "When I click Export CSV on the reports page, the server crashes with a 500 error.",
    }

    async def _go() -> dict[str, dict[str, float]]:
        adapter = JevDecisionAdapter(
            cfg.decision,
            env=os.environ,
            timeout_seconds=float(cfg.timeouts.http_seconds),
        )
        try:
            return await adapter.decide(state, questions)
        finally:
            await adapter.aclose()

    answers = asyncio.run(_go())
    category, auto_score = compute_triage_auto_score(answers, category_options)
    assert category in category_options
    assert 0.0 <= auto_score <= 1.0
