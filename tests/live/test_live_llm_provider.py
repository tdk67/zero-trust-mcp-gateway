"""Opt-in smoke test against the real configured LLM provider (e.g. OpenRouter).

Not part of the default suite (``testpaths`` is ``tests/unit``). Run explicitly:

    uv run --env-file .env pytest tests/live -m live_llm -v

It fails, never skips, when the API key named by ``llm.api_key_env`` is missing.
"""

from __future__ import annotations

import asyncio
import os
from typing import Any

import pytest

from src.ai_agent.adapters.factory import resolve_llm_api_key
from src.ai_agent.adapters.live_llm import LiveLLMAdapter
from src.shared.config import load_config
from src.shared.schemas import ToolDescriptor
from src.tickets_mcp_server.tools import TicketToolRegistry
from src.shared.mcp_session import mcp_tool_to_descriptor

pytestmark = pytest.mark.live_llm


def test_real_model_calls_a_gateway_tool_and_answers() -> None:
    cfg = load_config()
    llm = cfg.llm.model_copy(update={"live_enabled": True})
    api_key = resolve_llm_api_key(llm, os.environ)
    server_id = cfg.oidc.client_ids.tickets_mcp_server
    tools: list[ToolDescriptor] = [
        mcp_tool_to_descriptor(server_id, t) for t in TicketToolRegistry(cfg).list_tools()
    ]
    calls: list[tuple[str, dict[str, Any]]] = []

    async def call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
        calls.append((name, args))
        payload = {"tickets": [{"ticket_id": "T-001", "subject": "Login fails", "status": "OPEN"}]}
        return {"content": [{"type": "text", "text": str(payload)}], "structuredContent": payload, "isError": False}

    async def _go() -> dict[str, Any]:
        adapter = LiveLLMAdapter(cfg=llm, api_key=api_key)
        try:
            return await adapter.run_turn("Please list my tickets.", ["customer"], tools, call_tool)
        finally:
            await adapter.aclose()

    out = asyncio.run(_go())
    assert any(name.endswith(".list_my_tickets") for name, _ in calls), out
    assert "T-001" in out["reply"], out["reply"]
