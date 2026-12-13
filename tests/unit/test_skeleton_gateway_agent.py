"""Unit tests for T-05b-1: minimal mcp-gateway & ai-agent walking skeletons."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from fastapi.testclient import TestClient

from src.ai_agent.main import create_app as create_agent_app
from src.mcp_gateway.main import create_app as create_gateway_app
from src.shared.config import load_config
from src.shared.errors import AudienceMismatch, TokenInvalid
from src.shared.schemas import (
    AuditDecision,
    AuditEventRecord,
    ExchangedToken,
    RequestedTokenType,
    ToolDescriptor,
    VerifiedPrincipal,
)
from tests.support.clocks import FrozenClock


class _FakeIdp:
    def __init__(self, tokens: dict[str, VerifiedPrincipal], minted: dict[str, VerifiedPrincipal]) -> None:
        self._tokens = tokens
        self._minted = minted
        self.exchange_calls: list[dict[str, Any]] = []

    async def verify_access_token(
        self, token: str, expected_audience: str
    ) -> VerifiedPrincipal:
        p = self._tokens.get(token)
        if p is None:
            raise TokenInvalid("Unknown token")
        if p.aud != [expected_audience]:
            raise AudienceMismatch(
                "Audience mismatch",
                details={"expected_audience": expected_audience},
            )
        return p

    async def exchange_token(
        self,
        subject_token: str,
        audience: str,
        scope: str,
        requested_token_type: RequestedTokenType,
    ) -> ExchangedToken:
        self.exchange_calls.append(
            {
                "subject_token": subject_token,
                "audience": audience,
                "scope": scope,
                "requested_token_type": requested_token_type,
            }
        )
        tok = f"exchanged-{audience}-{len(self.exchange_calls)}"
        if audience in self._minted:
            self._tokens[tok] = self._minted[audience]
        return ExchangedToken(
            access_token=tok,
            expires_at=datetime(2026, 12, 12, 12, 5, 0, tzinfo=UTC),
            scope=scope,
        )


class _FakeUpstream:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    async def list_tools(self, server_id: str, _bearer_token: str) -> list[ToolDescriptor]:
        return [
            ToolDescriptor(
                server_id=server_id,
                name="list_my_tickets",
                description="List own tickets",
                input_schema={"type": "object", "properties": {}, "additionalProperties": False},
            )
        ]

    async def call_tool(
        self,
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        bearer_token: str,
        correlation_id: str,
        hitl_assertion: str | None = None,
    ) -> dict[str, Any]:
        self.calls.append(
            {
                "server_id": server_id,
                "tool_name": tool_name,
                "arguments": arguments,
                "bearer_token": bearer_token,
                "correlation_id": correlation_id,
                "hitl_assertion": hitl_assertion,
            }
        )
        payload = {"tickets": [{"ticket_id": "T-001"}]}
        return {
            "content": [{"type": "text", "text": json.dumps(payload)}],
            "structuredContent": payload,
            "isError": False,
        }


class _InMemoryAudit:
    def __init__(self) -> None:
        self.events: list[AuditEventRecord] = []

    async def append_event(self, event: AuditEventRecord) -> None:
        self.events.append(event)

    async def query_events(
        self,
        lab_run_id: int,
        correlation_id: str | None = None,
        human_sub: str | None = None,
    ) -> list[AuditEventRecord]:
        del lab_run_id, correlation_id, human_sub
        return self.events

    async def current_lab_run_id(self) -> int:
        return 1

    async def advance_lab_run_id(self) -> int:
        return 2


def _gw_rpc(client: TestClient, token: str | None, method: str, params: dict[str, Any] | None = None) -> httpx.Response:
    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-11-25",
    }
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    payload: dict[str, Any] = {"jsonrpc": "2.0", "id": 1, "method": method}
    if params is not None:
        payload["params"] = params
    return client.post("/mcp", json=payload, headers=headers)


def test_mcp_gateway_skeleton_prm_auth_and_hop2_exchange() -> None:
    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    exp_ts = int((clock.now() + timedelta(minutes=5)).timestamp())
    tok_a = VerifiedPrincipal(
        sub="alice-sub",
        azp="ai-agent",
        aud=["mcp-gateway"],
        sid="sid-1",
        email="alice@support.local",
        email_verified=True,
        roles=frozenset({"customer"}),
        scopes=frozenset({"tickets:read_own"}),
        effective_permissions=frozenset({"tickets:read_own"}),
        exp=exp_ts,
    )
    wrong_aud = tok_a.model_copy(update={"aud": ["tickets-api"], "azp": "web-app"})
    idp = _FakeIdp({"tok-a": tok_a, "wrong-aud": wrong_aud}, {})
    upstream = _FakeUpstream()
    audit = _InMemoryAudit()

    app = create_gateway_app(
        cfg=cfg,
        clock=clock,
        idp=idp,
        upstream=upstream,
        audit=audit,
        hmac_key_provider=lambda: asyncio.sleep(0, result=b"h" * 32),
    )
    with TestClient(app) as client:
        assert client.get("/healthz").status_code == 200
        prm = client.get("/.well-known/oauth-protected-resource")
        assert prm.status_code == 200
        assert prm.json()["resource"] == cfg.mcp_gateway.prm_resource_uri
        assert "tickets:delete" not in prm.json()["scopes_supported"]

        unauth = _gw_rpc(client, None, "tools/list")
        assert unauth.status_code == 401
        assert "resource_metadata=" in unauth.headers["WWW-Authenticate"]

        bad_aud = _gw_rpc(client, "wrong-aud", "tools/list")
        assert bad_aud.status_code == 403

        listed = _gw_rpc(client, "tok-a", "tools/list")
        assert listed.status_code == 200
        assert listed.json()["result"]["tools"][0]["name"] == "tickets-mcp-server.list_my_tickets"

        called = _gw_rpc(
            client,
            "tok-a",
            "tools/call",
            {"name": "tickets-mcp-server.list_my_tickets", "arguments": {}},
        )
        assert called.status_code == 200
        assert called.json()["result"]["structuredContent"] == {"tickets": [{"ticket_id": "T-001"}]}
        assert any(
            c["audience"] == "tickets-mcp-server"
            and c["requested_token_type"] == RequestedTokenType.REFRESH_TOKEN
            for c in idp.exchange_calls
        )
        assert len(audit.events) == 1
        assert audit.events[0].decision == AuditDecision.ALLOW


def test_ai_agent_skeleton_hop1_exchange_and_mcp_call() -> None:
    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    exp_ts = int((clock.now() + timedelta(minutes=5)).timestamp())
    handoff = VerifiedPrincipal(
        sub="alice-sub",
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
    minted_tok_a = handoff.model_copy(update={"aud": ["mcp-gateway"], "azp": "ai-agent"})
    idp = _FakeIdp({"handoff": handoff}, {"mcp-gateway": minted_tok_a})

    class _FakeGatewayClient:
        def __init__(self) -> None:
            self.called_tools: list[tuple[str, str, dict[str, Any]]] = []

        async def list_tools(self, _token_a: str, _corr_id: str) -> list[ToolDescriptor]:
            return [
                ToolDescriptor(
                    server_id="tickets-mcp-server",
                    name="tickets-mcp-server.list_my_tickets",
                    description="List own",
                    input_schema={"type": "object", "properties": {}, "additionalProperties": False},
                )
            ]

        async def call_tool(
            self, token_a: str, _corr_id: str, tool_name: str, arguments: dict[str, Any]
        ) -> dict[str, Any]:
            self.called_tools.append((token_a, tool_name, arguments))
            return {
                "content": [{"type": "text", "text": '{"tickets": [{"ticket_id": "T-001"}]}'}],
                "structuredContent": {"tickets": [{"ticket_id": "T-001"}]},
                "isError": False,
            }

    gw_client = _FakeGatewayClient()
    app = create_agent_app(cfg=cfg, clock=clock, idp=idp, mcp_client=gw_client)

    with TestClient(app) as client:
        assert client.get("/healthz").status_code == 200
        assert client.post("/api/v1/chat", json={"prompt": "hi"}).status_code == 401
        r = client.post(
            "/api/v1/chat",
            headers={"Authorization": "Bearer handoff", "X-Correlation-Id": "corr-agent-1"},
            json={"prompt": "List my tickets"},
        )
        assert r.status_code == 200
        body = r.json()
        assert body["correlation_id"] == "corr-agent-1"
        assert body["tools_discovered"] == ["tickets-mcp-server.list_my_tickets"]
        assert body["token_a_summary"]["aud"] == ["mcp-gateway"]
        assert len(gw_client.called_tools) == 1
        assert gw_client.called_tools[0][0].startswith("exchanged-mcp-gateway-")
        assert idp.exchange_calls[0]["requested_token_type"] == RequestedTokenType.REFRESH_TOKEN
        assert "tickets:delete" not in idp.exchange_calls[0]["scope"]
        assert "tickets:refund" not in idp.exchange_calls[0]["scope"]
