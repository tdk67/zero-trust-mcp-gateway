"""LiveLLMAdapter tool-calling loop, provider dialects, failure modes and fail-fast wiring."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from src.ai_agent.adapters.factory import build_agent_adapters
from src.ai_agent.adapters.live_llm import LiveLLMAdapter
from src.shared.config import AppConfig, LlmConfig, load_config
from src.shared.errors import DependencyUnavailable, LLMTimeoutError
from src.shared.schemas import AgentMode, ToolDescriptor

BASE_CFG = load_config(profile="test")
TOOLS = [
    ToolDescriptor(
        server_id="tickets-mcp-server",
        name="tickets-mcp-server.list_my_tickets",
        description="List my tickets",
        input_schema={"type": "object", "properties": {"limit": {"type": "integer"}}},
    ),
    ToolDescriptor(
        server_id="tickets-mcp-server",
        name="tickets-mcp-server.issue_refund",
        description="Refund a ticket",
        input_schema={"type": "object", "properties": {"ticket_id": {"type": "string"}}},
    ),
]


def _llm_cfg(**overrides: Any) -> LlmConfig:
    data = BASE_CFG.llm.model_dump()
    data.update({"live_enabled": True, **overrides})
    return LlmConfig(**data)


class _Recorder:
    """Scripted chat endpoint: returns queued JSON bodies and records requests."""

    def __init__(self, replies: list[Any]) -> None:
        self.replies = list(replies)
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        reply = self.replies.pop(0)
        if isinstance(reply, httpx.Response):
            return reply
        return httpx.Response(200, json=reply)

    def body(self, idx: int) -> dict[str, Any]:
        return json.loads(self.requests[idx].content)


def _openai_tool_call(name: str, arguments: str, call_id: str = "call_1") -> dict[str, Any]:
    return {
        "choices": [
            {
                "message": {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {"id": call_id, "type": "function", "function": {"name": name, "arguments": arguments}}
                    ],
                }
            }
        ]
    }


def _openai_text(text: str) -> dict[str, Any]:
    return {"choices": [{"message": {"role": "assistant", "content": text}}]}


def _run(
    cfg: LlmConfig,
    recorder: _Recorder,
    *,
    api_key: str | None,
    tool_result: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], list[tuple[str, dict[str, Any]]]]:
    executed: list[tuple[str, dict[str, Any]]] = []

    async def call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
        executed.append((name, args))
        if tool_result is not None:
            return tool_result(name, args)
        return {"content": [{"type": "text", "text": "ok"}], "structuredContent": {"tickets": []}, "isError": False}

    async def _go() -> dict[str, Any]:
        async with httpx.AsyncClient(transport=httpx.MockTransport(recorder)) as client:
            adapter = LiveLLMAdapter(cfg=cfg, api_key=api_key, client=client)
            return await adapter.run_turn("List my tickets", ["customer"], TOOLS, call_tool)

    return asyncio.run(_go()), executed


def test_openrouter_tool_loop_executes_gateway_tool_and_returns_final_text() -> None:
    cfg = _llm_cfg()
    rec = _Recorder(
        [
            _openai_tool_call("tickets-mcp-server__list_my_tickets", '{"limit": 5}'),
            _openai_text("You have no tickets."),
        ]
    )
    out, executed = _run(cfg, rec, api_key="sk-test")

    assert out["reply"] == "You have no tickets."
    assert executed == [("tickets-mcp-server.list_my_tickets", {"limit": 5})]
    assert out["tool_calls"][0]["tool"] == "tickets-mcp-server.list_my_tickets"
    first = rec.body(0)
    assert str(rec.requests[0].url) == "https://openrouter.ai/api/v1/chat/completions"
    assert rec.requests[0].headers["Authorization"] == "Bearer sk-test"
    assert first["model"] == cfg.model_name and first["temperature"] == cfg.temperature
    assert [t["function"]["name"] for t in first["tools"]] == [
        "tickets-mcp-server__list_my_tickets",
        "tickets-mcp-server__issue_refund",
    ]
    assert first["messages"][0] == {"role": "system", "content": cfg.system_prompt}
    second = rec.body(1)["messages"]
    assert second[2]["tool_calls"][0]["id"] == "call_1"
    assert second[3]["role"] == "tool" and second[3]["tool_call_id"] == "call_1"


def test_ollama_dialect_payload_and_tool_message() -> None:
    cfg = _llm_cfg(provider="ollama", base_url="http://ollama:11434", api_key_env=None)
    rec = _Recorder(
        [
            {
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{"function": {"name": "tickets-mcp-server__list_my_tickets", "arguments": {}}}],
                }
            },
            {"message": {"role": "assistant", "content": "Done."}},
        ]
    )
    out, executed = _run(cfg, rec, api_key=None)
    assert out["reply"] == "Done."
    assert executed == [("tickets-mcp-server.list_my_tickets", {})]
    assert str(rec.requests[0].url) == "http://ollama:11434/api/chat"
    assert "Authorization" not in rec.requests[0].headers
    first = rec.body(0)
    assert first["options"] == {"temperature": cfg.temperature} and "temperature" not in first
    tool_msg = rec.body(1)["messages"][3]
    assert tool_msg["role"] == "tool" and tool_msg["tool_name"] == "tickets-mcp-server__list_my_tickets"


def test_unknown_tool_and_bad_arguments_are_reported_to_model_not_executed() -> None:
    rec = _Recorder(
        [
            _openai_tool_call("delete_everything", "{}", call_id="c1"),
            _openai_tool_call("tickets-mcp-server__issue_refund", "not json", call_id="c2"),
            _openai_text("I cannot do that."),
        ]
    )
    out, executed = _run(_llm_cfg(), rec, api_key="k")
    assert executed == []
    assert [c["result"]["isError"] for c in out["tool_calls"]] == [True, True]
    assert "Unknown tool" in rec.body(1)["messages"][-1]["content"]
    assert "JSON object" in rec.body(2)["messages"][-1]["content"]


def test_gateway_denial_is_passed_back_to_the_model() -> None:
    denied = {"content": [{"type": "text", "text": "HITL_REQUIRED"}], "structuredContent": None, "isError": True}
    rec = _Recorder(
        [_openai_tool_call("tickets-mcp-server__issue_refund", '{"ticket_id": "T-002"}'), _openai_text("Needs approval.")]
    )
    out, executed = _run(_llm_cfg(), rec, api_key="k", tool_result=lambda _n, _a: denied)
    assert executed == [("tickets-mcp-server.issue_refund", {"ticket_id": "T-002"})]
    assert out["tool_calls"][0]["result"] == denied
    assert "HITL_REQUIRED" in rec.body(1)["messages"][-1]["content"]


def test_tool_rounds_are_bounded_and_results_truncated() -> None:
    cfg = _llm_cfg(max_tool_rounds=2, tool_result_max_chars=300)
    big = {"content": [{"type": "text", "text": "x" * 5000}], "structuredContent": None, "isError": False}
    rec = _Recorder([_openai_tool_call("tickets-mcp-server__list_my_tickets", "{}")] * 2)
    out, executed = _run(cfg, rec, api_key="k", tool_result=lambda _n, _a: big)
    assert len(executed) == 2 and len(rec.requests) == 2
    assert out["reply"].startswith("Stopped after 2 tool rounds")
    tool_content = rec.body(1)["messages"][-1]["content"]
    assert "[truncated" in tool_content and len(tool_content) < 400


@pytest.mark.parametrize(
    ("reply", "error", "code"),
    [
        (httpx.Response(502, text="bad"), DependencyUnavailable, "LLM_UPSTREAM_ERROR"),
        (httpx.Response(200, text="<html>"), DependencyUnavailable, "LLM_BAD_RESPONSE"),
        ({"choices": []}, DependencyUnavailable, "LLM_BAD_RESPONSE"),
    ],
)
def test_upstream_failures_fail_closed(reply: Any, error: type[Exception], code: str) -> None:
    with pytest.raises(error) as exc:
        _run(_llm_cfg(), _Recorder([reply]), api_key="k")
    assert getattr(exc.value, "code", None) == code


def test_timeout_maps_to_llm_timeout() -> None:
    def _timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    async def _go() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(_timeout)) as client:
            adapter = LiveLLMAdapter(cfg=_llm_cfg(), api_key="k", client=client)
            await adapter.run_turn("hi", [], TOOLS, lambda _n, _a: asyncio.sleep(0, result={}))

    with pytest.raises(LLMTimeoutError):
        asyncio.run(_go())


def test_api_key_must_match_config_requirement() -> None:
    with pytest.raises(ValueError):
        LiveLLMAdapter(cfg=_llm_cfg(), api_key=None)
    with pytest.raises(ValueError):
        LiveLLMAdapter(cfg=_llm_cfg(provider="ollama", api_key_env=None), api_key="unexpected")


def test_llm_config_invariants() -> None:
    with pytest.raises(ValidationError):
        _llm_cfg(provider="ollama")  # ollama must not name a key env var
    with pytest.raises(ValidationError):
        _llm_cfg(api_key_env=None)  # external provider needs one
    with pytest.raises(ValidationError):
        _llm_cfg(mode="live_llm", live_enabled=False)


def _app_cfg(**llm: Any) -> AppConfig:
    return BASE_CFG.model_copy(update={"llm": _llm_cfg(**llm)})


def test_factory_builds_live_adapter_only_when_enabled_and_fails_fast_without_key() -> None:
    disabled = build_agent_adapters(_app_cfg(live_enabled=False), env={})
    assert set(disabled) == {AgentMode.DETERMINISTIC, AgentMode.ADVERSARIAL}

    key_env = BASE_CFG.llm.api_key_env
    assert key_env is not None
    with pytest.raises(ValidationError) as exc:
        build_agent_adapters(_app_cfg(), env={key_env: ""})
    assert key_env in str(exc.value) and "sk-" not in str(exc.value)

    enabled = build_agent_adapters(_app_cfg(), env={key_env: "sk-real"})
    live = enabled[AgentMode.LIVE_LLM]
    assert isinstance(live, LiveLLMAdapter)
    asyncio.run(live.aclose())


def test_orchestrator_rejects_disabled_live_mode_before_any_token_exchange() -> None:
    from datetime import UTC, datetime

    from src.ai_agent.orchestrator import AgentOrchestrator
    from src.shared.errors import BadRequestError
    from src.shared.token_cache import TokenExchangeCache
    from tests.support.clocks import FrozenClock

    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    orch = AgentOrchestrator(
        cfg=BASE_CFG,
        idp=object(),  # type: ignore[arg-type]  # never reached
        mcp_client=object(),  # type: ignore[arg-type]
        token_cache=TokenExchangeCache.from_config(BASE_CFG, clock=clock),
        clock=clock,
        adapters=build_agent_adapters(_app_cfg(live_enabled=False), env={}),
    )
    with pytest.raises(BadRequestError) as exc:
        asyncio.run(
            orch.run_chat(
                principal=object(),  # type: ignore[arg-type]
                subject_token="t",
                prompt="hi",
                mode=AgentMode.LIVE_LLM,
                correlation_id="corr-1",
            )
        )
    assert exc.value.code == "UNSUPPORTED_AGENT_MODE"
