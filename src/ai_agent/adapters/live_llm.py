"""LiveLLMAdapter: LLMPort adapter running a bounded tool-calling loop on a chat API.

The model sees the gateway-filtered ``tools/list`` result as function definitions.
Every tool call it emits goes through ``call_tool`` (Token_A -> mcp-gateway), so the
gateway policy chain, not the model, decides what is allowed.

Wire formats are strategies keyed by ``llm.provider``:

- ``openai`` / ``openrouter``: OpenAI-compatible ``/v1/chat/completions``.
- ``ollama``: native ``/api/chat`` (temperature in ``options``).
"""

from __future__ import annotations

import json
import re
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

from src.shared.config import LlmConfig
from src.shared.errors import DependencyUnavailable, LLMTimeoutError
from src.shared.schemas import ToolDescriptor

__all__ = ["LiveLLMAdapter", "LlmToolCall", "LlmReply"]

_FUNCTION_NAME_RE = re.compile(r"[^A-Za-z0-9_-]")


@dataclass(frozen=True, slots=True)
class LlmToolCall:
    call_id: str
    name: str
    # None when the model emitted arguments that are not a JSON object.
    arguments: dict[str, Any] | None


@dataclass(frozen=True, slots=True)
class LlmReply:
    # Assistant message exactly as it must be appended to the conversation.
    message: dict[str, Any]
    text: str
    tool_calls: list[LlmToolCall]


def _bad_response(detail: str) -> DependencyUnavailable:
    return DependencyUnavailable(
        f"Live LLM response malformed: {detail}",
        code="LLM_BAD_RESPONSE",
        public_message="The live LLM response was malformed.",
    )


def _function_name(tool_name: str) -> str:
    """Map a gateway tool name (``server.tool``) to a provider-safe function name."""
    return _FUNCTION_NAME_RE.sub("_", tool_name.replace(".", "__"))[:64]


class ChatDialect(Protocol):
    """Provider wire format for one chat round."""

    path: str

    def build_payload(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        functions: list[dict[str, Any]],
        temperature: float,
    ) -> dict[str, Any]: ...

    def parse_reply(self, payload: Any) -> LlmReply: ...

    def tool_result_message(self, call: LlmToolCall, content: str) -> dict[str, Any]: ...


class OpenAiChatDialect:
    """OpenAI-compatible chat completions (OpenAI, OpenRouter)."""

    path = "/v1/chat/completions"

    def build_payload(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        functions: list[dict[str, Any]],
        temperature: float,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "stream": False,
        }
        if functions:
            payload["tools"] = functions
        return payload

    def parse_reply(self, payload: Any) -> LlmReply:
        choices = payload.get("choices") if isinstance(payload, dict) else None
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise _bad_response("missing choices")
        message = choices[0].get("message")
        if not isinstance(message, dict):
            raise _bad_response("missing choices[0].message")
        raw_calls = message.get("tool_calls") or []
        if not isinstance(raw_calls, list):
            raise _bad_response("tool_calls is not a list")
        calls: list[LlmToolCall] = []
        for raw in raw_calls:
            fn = raw.get("function") if isinstance(raw, dict) else None
            if not isinstance(fn, dict) or not isinstance(raw.get("id"), str):
                raise _bad_response("tool call without id/function")
            calls.append(
                LlmToolCall(
                    call_id=raw["id"],
                    name=str(fn.get("name", "")),
                    arguments=_parse_json_arguments(fn.get("arguments")),
                )
            )
        text = message.get("content") if isinstance(message.get("content"), str) else ""
        appended: dict[str, Any] = {"role": "assistant", "content": text}
        if raw_calls:
            appended["tool_calls"] = raw_calls
        return LlmReply(message=appended, text=text, tool_calls=calls)

    def tool_result_message(self, call: LlmToolCall, content: str) -> dict[str, Any]:
        return {"role": "tool", "tool_call_id": call.call_id, "content": content}


class OllamaChatDialect:
    """Ollama native ``/api/chat``."""

    path = "/api/chat"

    def build_payload(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        functions: list[dict[str, Any]],
        temperature: float,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "stream": False,
            "options": {"temperature": temperature},
        }
        if functions:
            payload["tools"] = functions
        return payload

    def parse_reply(self, payload: Any) -> LlmReply:
        message = payload.get("message") if isinstance(payload, dict) else None
        if not isinstance(message, dict):
            raise _bad_response("missing message")
        raw_calls = message.get("tool_calls") or []
        if not isinstance(raw_calls, list):
            raise _bad_response("tool_calls is not a list")
        calls: list[LlmToolCall] = []
        for idx, raw in enumerate(raw_calls):
            fn = raw.get("function") if isinstance(raw, dict) else None
            if not isinstance(fn, dict):
                raise _bad_response("tool call without function")
            args = fn.get("arguments")
            calls.append(
                LlmToolCall(
                    call_id=f"call_{idx}",
                    name=str(fn.get("name", "")),
                    arguments=args if isinstance(args, dict) else _parse_json_arguments(args),
                )
            )
        text = message.get("content") if isinstance(message.get("content"), str) else ""
        appended: dict[str, Any] = {"role": "assistant", "content": text}
        if raw_calls:
            appended["tool_calls"] = raw_calls
        return LlmReply(message=appended, text=text, tool_calls=calls)

    def tool_result_message(self, call: LlmToolCall, content: str) -> dict[str, Any]:
        return {"role": "tool", "tool_name": call.name, "content": content}


_DIALECTS: dict[str, ChatDialect] = {
    "openai": OpenAiChatDialect(),
    "openrouter": OpenAiChatDialect(),
    "ollama": OllamaChatDialect(),
}


def _parse_json_arguments(raw: Any) -> dict[str, Any] | None:
    if raw is None or raw == "":
        return {}
    if not isinstance(raw, str):
        return None
    try:
        parsed = json.loads(raw)
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _model_error_result(message: str) -> dict[str, Any]:
    """Tool result reported back to the model when its own call was unusable."""
    return {"content": [{"type": "text", "text": message}], "structuredContent": None, "isError": True}


class LiveLLMAdapter:
    """LLMPort adapter delegating planning to an external chat model with tool calling."""

    def __init__(
        self,
        *,
        cfg: LlmConfig,
        api_key: str | None,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        if cfg.provider not in _DIALECTS:
            raise ValueError(f"Unsupported LLM provider {cfg.provider!r}")
        if (cfg.api_key_env is None) != (api_key is None):
            raise ValueError("api_key must be given exactly when llm.api_key_env is set")
        self._cfg = cfg
        self._dialect = _DIALECTS[cfg.provider]
        self._url = cfg.base_url.rstrip("/") + self._dialect.path
        self._headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        self._owns_client = client is None
        self._client = client if client is not None else httpx.AsyncClient(
            timeout=float(cfg.timeout_seconds)
        )

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def _chat_round(
        self, messages: list[dict[str, Any]], functions: list[dict[str, Any]]
    ) -> LlmReply:
        payload = self._dialect.build_payload(
            model=self._cfg.model_name,
            messages=messages,
            functions=functions,
            temperature=self._cfg.temperature,
        )
        try:
            response = await self._client.post(self._url, json=payload, headers=self._headers)
        except httpx.TimeoutException as exc:
            raise LLMTimeoutError(
                f"Live LLM request exceeded timeout of {self._cfg.timeout_seconds}s",
                details={"timeout_seconds": self._cfg.timeout_seconds},
            ) from exc
        except httpx.HTTPError as exc:
            raise DependencyUnavailable(
                f"Live LLM request failed: {type(exc).__name__}",
                code="LLM_UPSTREAM_ERROR",
                public_message="The live LLM upstream is unavailable.",
            ) from exc
        if response.status_code != 200:
            raise DependencyUnavailable(
                f"Live LLM returned HTTP {response.status_code}",
                code="LLM_UPSTREAM_ERROR",
                public_message="The live LLM upstream returned an error.",
                details={"status_code": response.status_code},
            )
        try:
            body = response.json()
        except ValueError as exc:
            raise _bad_response("body is not JSON") from exc
        return self._dialect.parse_reply(body)

    def _encode_result(self, result: dict[str, Any]) -> str:
        text = json.dumps(result, ensure_ascii=False, default=str)
        limit = self._cfg.tool_result_max_chars
        if len(text) <= limit:
            return text
        return f"{text[:limit]}... [truncated {len(text) - limit} characters]"

    async def run_turn(
        self,
        prompt: str,
        principal_roles: Sequence[str],
        tools: Sequence[ToolDescriptor],
        call_tool: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]],
    ) -> dict[str, Any]:
        """Run up to ``max_tool_rounds`` model rounds, executing requested tool calls."""
        del principal_roles  # the gateway enforces the role ceiling; tools are pre-filtered
        names = {_function_name(t.name): t.name for t in tools}
        functions = [
            {
                "type": "function",
                "function": {
                    "name": _function_name(t.name),
                    "description": t.description,
                    "parameters": t.input_schema,
                },
            }
            for t in tools
        ]
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": self._cfg.system_prompt},
            {"role": "user", "content": prompt},
        ]
        trace: list[dict[str, Any]] = []
        for _ in range(self._cfg.max_tool_rounds):
            reply = await self._chat_round(messages, functions)
            if not reply.tool_calls:
                return {"reply": reply.text, "tool_calls": trace}
            messages.append(reply.message)
            for call in reply.tool_calls:
                full_name = names.get(call.name)
                if full_name is None:
                    result = _model_error_result(f"Unknown tool {call.name!r}.")
                elif call.arguments is None:
                    result = _model_error_result("Tool arguments must be a JSON object.")
                else:
                    result = await call_tool(full_name, call.arguments)
                trace.append(
                    {
                        "tool": full_name or call.name,
                        "arguments": call.arguments if call.arguments is not None else {},
                        "result": result,
                    }
                )
                messages.append(self._dialect.tool_result_message(call, self._encode_result(result)))
        return {
            "reply": (
                f"Stopped after {self._cfg.max_tool_rounds} tool rounds without a final answer."
            ),
            "tool_calls": trace,
        }
