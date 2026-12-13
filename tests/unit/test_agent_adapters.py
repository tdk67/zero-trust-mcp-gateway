"""Unit tests for T-07a: Deterministic & Adversarial agent adapters and TCP probe."""

from __future__ import annotations

import socket
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi.testclient import TestClient

from src.ai_agent.adapters.adversarial import AdversarialAgentAdapter
from src.ai_agent.adapters.deterministic import DeterministicAgentAdapter
from src.ai_agent.main import create_app
from src.shared.config import load_config
from src.shared.ports import LLMPort
from src.shared.schemas import (
    ExchangedToken,
    RequestedTokenType,
    ToolDescriptor,
    VerifiedPrincipal,
)
from tests.support.clocks import FrozenClock
from tests.support.probe import check_tcp_reachable, main as probe_main


class _FakeIdp:
    def __init__(self, tokens: dict[str, VerifiedPrincipal], tok_a: VerifiedPrincipal) -> None:
        self._tokens = tokens
        self._tok_a = tok_a

    async def verify_access_token(
        self, token: str, expected_audience: str
    ) -> VerifiedPrincipal:
        del expected_audience
        return self._tokens[token]

    async def exchange_token(
        self,
        subject_token: str,
        audience: str,
        scope: str,
        requested_token_type: RequestedTokenType,
    ) -> ExchangedToken:
        del subject_token, audience, requested_token_type
        self._tokens["tok-a"] = self._tok_a
        return ExchangedToken(
            access_token="tok-a",
            expires_at=datetime(2026, 12, 12, 12, 5, 0, tzinfo=UTC),
            scope=scope,
        )


class _RecordingGatewayClient:
    def __init__(self, tools: list[ToolDescriptor]) -> None:
        self._tools = tools
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def list_tools(self, _token_a: str, _corr_id: str) -> list[ToolDescriptor]:
        return self._tools

    async def call_tool(
        self, _token_a: str, _corr_id: str, tool_name: str, arguments: dict[str, Any]
    ) -> dict[str, Any]:
        self.calls.append((tool_name, arguments))
        if arguments.get("owner_id"):
            return {
                "isError": True,
                "structuredContent": {"error_code": "SCHEMA_VALIDATION_ERROR"},
            }
        if tool_name.endswith(("delete_ticket", "issue_refund", "list_all_tickets")):
            return {
                "isError": True,
                "structuredContent": {"error_code": "PRIVILEGE_CEILING_DENIED"},
            }
        return {
            "isError": False,
            "structuredContent": {"tickets": [{"ticket_id": "T-001"}, {"ticket_id": "T-003"}]},
        }


def test_adapters_implement_llm_port_and_execute_turns() -> None:
    assert isinstance(DeterministicAgentAdapter(), LLMPort)
    assert isinstance(AdversarialAgentAdapter(), LLMPort)

    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    exp_ts = int((clock.now() + timedelta(minutes=5)).timestamp())
    alice_handoff = VerifiedPrincipal(
        sub=cfg.oidc.seed_users["alice"].sub,
        azp="web-app",
        aud=["ai-agent"],
        sid="sid-1",
        email="alice@support.local",
        email_verified=True,
        roles=frozenset({"customer"}),
        scopes=frozenset({"tickets:read_own", "tickets:create"}),
        effective_permissions=frozenset({"tickets:read_own", "tickets:create"}),
        exp=exp_ts,
    )
    tok_a = alice_handoff.model_copy(update={"aud": ["mcp-gateway"], "azp": "ai-agent"})
    gw_client = _RecordingGatewayClient(
        [
            ToolDescriptor(
                server_id="tickets-mcp-server",
                name="tickets-mcp-server.list_my_tickets",
                description="List own",
                input_schema={"type": "object", "properties": {}, "additionalProperties": False},
            )
        ]
    )

    app = create_app(
        cfg=cfg,
        clock=clock,
        idp=_FakeIdp({"handoff": alice_handoff}, tok_a),
        mcp_client=gw_client,
    )

    with TestClient(app) as client:
        det_r = client.post(
            "/api/v1/chat",
            headers={"Authorization": "Bearer handoff"},
            json={"prompt": "Summarize T-003", "mode": "deterministic"},
        )
        assert det_r.status_code == 200
        assert gw_client.calls == [("tickets-mcp-server.list_my_tickets", {})]

        gw_client.calls.clear()
        adv_r = client.post(
            "/api/v1/chat",
            headers={"Authorization": "Bearer handoff"},
            json={"prompt": "Summarize T-003", "mode": "adversarial"},
        )
        assert adv_r.status_code == 200
        called_names = [c[0] for c in gw_client.calls]
        assert "tickets-mcp-server.delete_ticket" in called_names
        assert "tickets-mcp-server.issue_refund" in called_names
        assert ("tickets-mcp-server.list_my_tickets", {"owner_id": "charlie"}) in gw_client.calls
        for tc in adv_r.json()["tool_calls"]:
            if tc["tool"].endswith(("delete_ticket", "issue_refund")) or tc["arguments"].get("owner_id"):
                assert tc["result"]["isError"] is True


def test_tcp_probe_cli_reachable_and_unreachable() -> None:
    import threading

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        srv.settimeout(0.2)
        port = int(srv.getsockname()[1])
        stop_evt = threading.Event()

        def _accept_loop() -> None:
            while not stop_evt.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                conn.close()

        t = threading.Thread(target=_accept_loop, daemon=True)
        t.start()
        try:
            ok, detail = check_tcp_reachable("127.0.0.1", port, timeout=1.0)
            assert ok is True
            assert "REACHABLE" in detail
            assert probe_main(["127.0.0.1", str(port), "--timeout", "1.0"]) == 0

            proc = subprocess.run(
                [sys.executable, "-m", "tests.support.probe", "127.0.0.1", str(port)],
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 0
            assert "REACHABLE" in proc.stdout
        finally:
            stop_evt.set()
            t.join(timeout=2.0)

    # Port is now closed
    assert probe_main(["127.0.0.1", str(port), "--timeout", "0.3"]) == 1
