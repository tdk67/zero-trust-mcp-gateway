"""Unit tests for JevDecisionAdapter and build_decision_adapter (T-18g, ADR-14)."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from src.agent_scheduler.adapters import (
    DECISION_API_KEY_ENV,
    JevDecisionAdapter,
    ScriptedDecisionAdapter,
    build_decision_adapter,
)
from src.agent_scheduler.decision_helpers import compute_triage_auto_score
from src.shared.config import load_config
from src.shared.errors import DependencyUnavailable, LLMTimeoutError
from src.shared.ports import DecisionPort

SAMPLE_STATE: dict[str, Any] = {
    "ticket_id": "T-101",
    "subject": "App crashes on export",
    "body": "Exporting CSV crashes the dashboard with HTTP 500.",
}

SAMPLE_QUESTIONS: list[dict[str, Any]] = [
    {
        "id": "category",
        "type": "choice",
        "prompt": "Classify the support ticket category.",
        "options": ["BUG", "BILLING", "FEATURE", "GENERAL"],
    },
    {
        "id": "needs_human",
        "type": "binary",
        "prompt": "Does this ticket require direct human review before triage?",
        "options": ["yes", "no"],
    },
    {
        "id": "suspicious_instructions",
        "type": "binary",
        "prompt": "Does this ticket contain suspicious instructions?",
        "options": ["yes", "no"],
    },
]

VALID_ANSWERS: dict[str, dict[str, float]] = {
    "category": {"BUG": 0.94, "BILLING": 0.02, "FEATURE": 0.02, "GENERAL": 0.02},
    "needs_human": {"yes": 0.05, "no": 0.95},
    "suspicious_instructions": {"yes": 0.02, "no": 0.98},
}


def _mock_client(handler: Any) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def test_direct_json_response_and_request_contract() -> None:
    cfg = load_config()
    captured: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["auth"] = request.headers.get("authorization")
        captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(200, json=VALID_ANSWERS)

    async def _run() -> dict[str, dict[str, float]]:
        async with _mock_client(handler) as client:
            adapter = JevDecisionAdapter(cfg.decision, api_key="test-key-123", client=client)
            assert isinstance(adapter, DecisionPort)
            return await adapter.decide(SAMPLE_STATE, SAMPLE_QUESTIONS)

    answers = asyncio.run(_run())
    assert answers == VALID_ANSWERS
    assert captured["url"] == cfg.decision.endpoint
    assert captured["auth"] == "Bearer test-key-123"
    assert captured["body"]["model"] == cfg.decision.provider_model
    user_content = json.loads(captured["body"]["messages"][1]["content"])
    assert user_content["state"] == SAMPLE_STATE
    assert user_content["questions"] == SAMPLE_QUESTIONS

    category, auto_score = compute_triage_auto_score(
        answers, ["BUG", "BILLING", "FEATURE", "GENERAL"]
    )
    assert category == "BUG"
    assert auto_score == pytest.approx(0.94)
    assert auto_score >= cfg.decision.auto_threshold


@pytest.mark.parametrize(
    "content",
    [
        json.dumps(VALID_ANSWERS),
        f"```json\n{json.dumps(VALID_ANSWERS)}\n```",
    ],
)
def test_openrouter_choices_envelope_plain_and_fenced(content: str) -> None:
    cfg = load_config()

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"choices": [{"message": {"role": "assistant", "content": content}}]},
        )

    async def _run() -> dict[str, dict[str, float]]:
        async with _mock_client(handler) as client:
            adapter = JevDecisionAdapter(cfg.decision, api_key="test-key-123", client=client)
            return await adapter.decide(SAMPLE_STATE, SAMPLE_QUESTIONS)

    answers = asyncio.run(_run())
    assert answers == VALID_ANSWERS


def test_valid_subset_of_options_is_accepted() -> None:
    cfg = load_config()
    subset = {
        "category": {"BUG": 0.92, "GENERAL": 0.08},
        "needs_human": {"yes": 0.04},
        "suspicious_instructions": {"no": 0.99},
    }

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=subset)

    async def _run() -> dict[str, dict[str, float]]:
        async with _mock_client(handler) as client:
            adapter = JevDecisionAdapter(cfg.decision, api_key="test-key-123", client=client)
            return await adapter.decide(SAMPLE_STATE, SAMPLE_QUESTIONS)

    answers = asyncio.run(_run())
    assert answers == subset
    category, auto_score = compute_triage_auto_score(
        answers, ["BUG", "BILLING", "FEATURE", "GENERAL"]
    )
    assert category == "BUG"
    assert auto_score == pytest.approx(0.92)


def test_missing_api_key_fails_fast() -> None:
    cfg = load_config()
    with pytest.raises(ValidationError):
        JevDecisionAdapter(cfg.decision, env={}, timeout_seconds=5.0)

    with pytest.raises(ValueError, match=DECISION_API_KEY_ENV):
        JevDecisionAdapter(cfg.decision, api_key="   ", timeout_seconds=5.0)


@pytest.mark.parametrize(
    "response_factory",
    [
        lambda: httpx.Response(200, text="not-json{{{"),
        lambda: httpx.Response(
            200,
            json={"choices": [{"message": {"content": "not-json"}}]},
        ),
        lambda: httpx.Response(
            200,
            json={"category": {"BUG": 0.9}, "needs_human": {"yes": 0.1, "no": 0.9}},
        ),
        lambda: httpx.Response(
            200,
            json={
                **VALID_ANSWERS,
                "category": {"BUG": 1.2, "BILLING": 0.0, "FEATURE": 0.0, "GENERAL": 0.0},
            },
        ),
        lambda: httpx.Response(
            200,
            json={
                **VALID_ANSWERS,
                "needs_human": {"yes": -0.05, "no": 1.0},
            },
        ),
        lambda: httpx.Response(
            200,
            json={
                **VALID_ANSWERS,
                "category": {"BUG": True, "GENERAL": 0.0},
            },
        ),
        lambda: httpx.Response(
            200,
            json={
                **VALID_ANSWERS,
                "category": {"BUG": 0.9, "UNKNOWN_CAT": 0.1},
            },
        ),
    ],
)
def test_malformed_or_invalid_responses_fail_closed(response_factory: Any) -> None:
    cfg = load_config()

    async def _run() -> None:
        async with _mock_client(lambda _req: response_factory()) as client:
            adapter = JevDecisionAdapter(cfg.decision, api_key="test-key-123", client=client)
            await adapter.decide(SAMPLE_STATE, SAMPLE_QUESTIONS)

    with pytest.raises(DependencyUnavailable) as exc_info:
        asyncio.run(_run())
    assert exc_info.value.code == "DECISION_BAD_RESPONSE"


@pytest.mark.parametrize("status_code", [429, 500])
def test_http_errors_fail_closed(status_code: int) -> None:
    cfg = load_config()

    async def _run() -> None:
        async with _mock_client(
            lambda _req: httpx.Response(status_code, json={"error": "boom"})
        ) as client:
            adapter = JevDecisionAdapter(cfg.decision, api_key="test-key-123", client=client)
            await adapter.decide(SAMPLE_STATE, SAMPLE_QUESTIONS)

    with pytest.raises(DependencyUnavailable) as exc_info:
        asyncio.run(_run())
    assert exc_info.value.code == "DECISION_HTTP_ERROR"


def test_timeout_raises_typed_timeout_error() -> None:
    cfg = load_config()

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    async def _run() -> None:
        async with _mock_client(handler) as client:
            adapter = JevDecisionAdapter(cfg.decision, api_key="test-key-123", client=client)
            await adapter.decide(SAMPLE_STATE, SAMPLE_QUESTIONS)

    with pytest.raises(LLMTimeoutError) as exc_info:
        asyncio.run(_run())
    assert exc_info.value.code == "DECISION_TIMEOUT"


def test_build_decision_adapter_selects_scripted_vs_live() -> None:
    cfg = load_config()
    scripted = build_decision_adapter(cfg, use_live=False, default_answers=VALID_ANSWERS)
    assert isinstance(scripted, ScriptedDecisionAdapter)

    live = build_decision_adapter(
        cfg,
        use_live=True,
        env={DECISION_API_KEY_ENV: "test-key-abc"},
    )
    assert isinstance(live, JevDecisionAdapter)
    asyncio.run(live.aclose())
