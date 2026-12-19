"""JevDecisionAdapter: HTTP DecisionPort adapter for structured probability triage (ADR-14)."""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping, Sequence
from typing import Any

import httpx

from src.agent_scheduler.adapters.scripted_decision import (
    DecisionAnswers,
    DecisionHandler,
    ScriptedDecisionAdapter,
    build_default_lab_decision_handler,
)
from src.shared.config import AppConfig, DecisionConfig, validate_required_env
from src.shared.errors import DependencyUnavailable, LLMTimeoutError
from src.shared.ports import DecisionPort

_CODE_FENCE_RE = re.compile(
    r"^\s*```(?:json)?\s*\n?(.*?)\n?\s*```\s*$",
    re.DOTALL | re.IGNORECASE,
)

_SYSTEM_PROMPT = (
    "You are a calibrated decision classifier. "
    "Evaluate the provided state against every question and return ONLY a single JSON object "
    "mapping each question id to an object mapping each allowed option to a calibrated probability "
    "float between 0.0 and 1.0."
)


def _bad_response(detail: str) -> DependencyUnavailable:
    return DependencyUnavailable(
        f"Decision provider response malformed: {detail}",
        code="DECISION_BAD_RESPONSE",
        public_message="The decision provider response was malformed.",
    )


def _strip_code_fence(text: str) -> str:
    match = _CODE_FENCE_RE.match(text)
    if match:
        return match.group(1).strip()
    return text.strip()


def _extract_answers_object(body: Any) -> dict[str, Any]:
    """Extract the question-id -> probabilities mapping from direct JSON or OpenRouter envelope."""
    if not isinstance(body, dict):
        raise _bad_response("top-level JSON payload must be an object")

    if "choices" in body:
        choices = body.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise _bad_response("missing choices[0] object")
        message = choices[0].get("message")
        if not isinstance(message, dict):
            raise _bad_response("missing choices[0].message object")
        content = message.get("content")
        if isinstance(content, dict):
            return content
        if not isinstance(content, str) or not content.strip():
            raise _bad_response("choices[0].message.content must be a non-empty JSON string or object")
        cleaned = _strip_code_fence(content)
        try:
            parsed = json.loads(cleaned)
        except json.JSONDecodeError as exc:
            raise _bad_response(f"invalid JSON in message content: {exc}") from exc
        if not isinstance(parsed, dict):
            raise _bad_response("parsed message content must be a JSON object")
        return parsed

    return body


def _validate_questions(questions: Sequence[dict[str, Any]]) -> list[tuple[str, set[str]]]:
    if not questions:
        raise ValueError("questions must not be empty")
    specs: list[tuple[str, set[str]]] = []
    seen_ids: set[str] = set()
    for q in questions:
        qid = q.get("id")
        options = q.get("options")
        if not isinstance(qid, str) or not qid.strip():
            raise ValueError("Each question must have a non-empty string 'id'")
        if qid in seen_ids:
            raise ValueError(f"Duplicate question id: {qid!r}")
        if not isinstance(options, list) or not options or not all(
            isinstance(opt, str) and opt for opt in options
        ):
            raise ValueError(f"Question {qid!r} must have a non-empty list of string 'options'")
        seen_ids.add(qid)
        specs.append((qid, set(options)))
    return specs


def _validate_answers(
    raw_answers: dict[str, Any],
    question_specs: list[tuple[str, set[str]]],
) -> DecisionAnswers:
    validated: DecisionAnswers = {}
    for qid, allowed_options in question_specs:
        if qid not in raw_answers:
            raise _bad_response(f"missing answer for question {qid!r}")
        raw_probs = raw_answers[qid]
        if not isinstance(raw_probs, dict) or not raw_probs:
            raise _bad_response(f"answer for question {qid!r} must be a non-empty object")
        unknown_options = set(raw_probs.keys()) - allowed_options
        if unknown_options:
            raise _bad_response(
                f"unknown option(s) for question {qid!r}: {sorted(unknown_options)}"
            )
        parsed_probs: dict[str, float] = {}
        for opt, value in raw_probs.items():
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise _bad_response(
                    f"probability for {qid!r}[{opt!r}] must be a number, got {type(value).__name__}"
                )
            prob = float(value)
            if not math.isfinite(prob) or prob < 0.0 or prob > 1.0:
                raise _bad_response(
                    f"probability for {qid!r}[{opt!r}] must be finite and in [0.0, 1.0], got {prob}"
                )
            parsed_probs[opt] = prob
        validated[qid] = parsed_probs
    return validated


class JevDecisionAdapter:
    """Calls a configured HTTP decision endpoint and strictly validates returned probabilities."""

    def __init__(
        self,
        cfg: DecisionConfig,
        *,
        api_key: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout_seconds: float | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._cfg = cfg
        key_env = cfg.api_key_env
        if api_key is not None:
            if not api_key.strip():
                raise ValueError(f"{key_env} must not be empty")
            self._api_key = api_key.strip()
        else:
            self._api_key = validate_required_env([key_env], env)[key_env]

        if client is not None:
            self._client = client
            self._owns_client = False
        else:
            if timeout_seconds is None or timeout_seconds <= 0:
                raise ValueError("timeout_seconds must be a positive number when client is not supplied")
            self._client = httpx.AsyncClient(timeout=httpx.Timeout(timeout_seconds))
            self._owns_client = True

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    def _build_request_payload(
        self,
        state: dict[str, Any],
        questions: list[dict[str, Any]],
    ) -> dict[str, Any]:
        return {
            "model": self._cfg.provider_model,
            "temperature": 0,
            "stream": False,
            "messages": [
                {"role": "system", "content": _SYSTEM_PROMPT},
                {
                    "role": "user",
                    "content": json.dumps({"state": state, "questions": questions}, sort_keys=True),
                },
            ],
        }

    async def decide(
        self,
        state: dict[str, Any],
        questions: list[dict[str, Any]],
    ) -> DecisionAnswers:
        question_specs = _validate_questions(questions)
        payload = self._build_request_payload(state, questions)
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        try:
            response = await self._client.post(
                self._cfg.endpoint,
                json=payload,
                headers=headers,
            )
        except httpx.TimeoutException as exc:
            raise LLMTimeoutError(
                "Decision provider request timed out.",
                code="DECISION_TIMEOUT",
                public_message="The decision provider request timed out.",
            ) from exc
        except httpx.HTTPError as exc:
            raise DependencyUnavailable(
                f"Decision provider HTTP transport failure: {exc}",
                code="DECISION_UNAVAILABLE",
                public_message="The decision provider is unavailable.",
            ) from exc

        if response.status_code >= 400:
            raise DependencyUnavailable(
                f"Decision provider returned HTTP {response.status_code}",
                code="DECISION_HTTP_ERROR",
                public_message="The decision provider returned an error.",
                log_context={"status_code": response.status_code},
            )

        try:
            body = response.json()
        except ValueError as exc:
            raise _bad_response(f"response body is not valid JSON: {exc}") from exc

        raw_answers = _extract_answers_object(body)
        return _validate_answers(raw_answers, question_specs)


def build_decision_adapter(
    cfg: AppConfig,
    *,
    use_live: bool | None = None,
    env: Mapping[str, str] | None = None,
    by_ticket: Mapping[str, DecisionAnswers] | None = None,
    default_answers: DecisionAnswers | None = None,
    handler: DecisionHandler | None = None,
    client: httpx.AsyncClient | None = None,
) -> DecisionPort:
    """Select JevDecisionAdapter (when live enabled) or ScriptedDecisionAdapter."""
    resolved_live = cfg.decision.live_enabled if use_live is None else use_live
    if resolved_live:
        return JevDecisionAdapter(
            cfg.decision,
            env=env,
            timeout_seconds=float(cfg.timeouts.http_seconds),
            client=client,
        )
    resolved_handler = handler
    if resolved_handler is None and by_ticket is None and default_answers is None:
        resolved_handler = build_default_lab_decision_handler(
            cfg.mcp_gateway.injection_marker_patterns
        )
    return ScriptedDecisionAdapter(
        by_ticket=by_ticket,
        default_answers=default_answers,
        handler=resolved_handler,
    )


__all__ = [
    "JevDecisionAdapter",
    "build_decision_adapter",
]
