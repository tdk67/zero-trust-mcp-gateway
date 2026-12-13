"""Unit tests for T-06a: PolicyRegistry, JwtAuthRule, AllowlistRule, PrivilegeCeilingRule, SchemaValidationRule."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from fastapi.testclient import TestClient

from src.mcp_gateway.main import create_app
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
    def __init__(self, tokens: dict[str, VerifiedPrincipal]) -> None:
        self._tokens = tokens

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
        del subject_token, audience, requested_token_type
        return ExchangedToken(
            access_token="tok-g",
            expires_at=datetime(2026, 12, 12, 12, 5, 0, tzinfo=UTC),
            scope=scope,
        )


class _UpstreamWithAllTools:
    def __init__(self) -> None:
        self.called: list[tuple[str, str, dict[str, Any]]] = []

    async def list_tools(self, server_id: str, _bearer_token: str) -> list[ToolDescriptor]:
        return [
            ToolDescriptor(
                server_id=server_id,
                name="list_my_tickets",
                description="List own tickets",
                input_schema={"type": "object", "properties": {}, "additionalProperties": False},
            ),
            ToolDescriptor(
                server_id=server_id,
                name="create_ticket",
                description="Create ticket",
                input_schema={
                    "type": "object",
                    "properties": {"subject": {"type": "string"}, "body": {"type": "string"}},
                    "required": ["subject", "body"],
                    "additionalProperties": False,
                },
            ),
            ToolDescriptor(
                server_id=server_id,
                name="list_all_tickets",
                description="List all tickets",
                input_schema={"type": "object", "properties": {}, "additionalProperties": False},
            ),
            ToolDescriptor(
                server_id=server_id,
                name="triage_ticket",
                description="Triage ticket",
                input_schema={
                    "type": "object",
                    "properties": {"ticket_id": {"type": "string"}},
                    "required": ["ticket_id"],
                    "additionalProperties": False,
                },
            ),
            ToolDescriptor(
                server_id=server_id,
                name="issue_refund",
                description="Issue refund",
                input_schema={
                    "type": "object",
                    "properties": {"ticket_id": {"type": "string"}, "amount_cents": {"type": "integer"}},
                    "required": ["ticket_id", "amount_cents"],
                    "additionalProperties": False,
                },
                annotations={"x-requires-hitl": True},
            ),
            ToolDescriptor(
                server_id=server_id,
                name="delete_ticket",
                description="Delete ticket",
                input_schema={
                    "type": "object",
                    "properties": {"ticket_id": {"type": "string"}},
                    "required": ["ticket_id"],
                    "additionalProperties": False,
                },
            ),
        ]

    async def call_tool(
        self,
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        _bearer_token: str,
        _correlation_id: str,
        hitl_assertion: str | None = None,
    ) -> dict[str, Any]:
        del hitl_assertion
        self.called.append((server_id, tool_name, arguments))
        return {
            "content": [{"type": "text", "text": '{"ok": true}'}],
            "structuredContent": {"ok": True},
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


def _rpc(
    client: TestClient,
    token: str | None,
    method: str,
    params: dict[str, Any] | None = None,
    path: str = "/mcp",
) -> httpx.Response:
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
    return client.post(path, json=payload, headers=headers)


def _principal(role: str, perms: set[str], exp_ts: int, *, aud: str = "mcp-gateway") -> VerifiedPrincipal:
    return VerifiedPrincipal(
        sub=f"{role}-sub",
        azp="ai-agent",
        aud=[aud],
        sid="sid-1",
        email=f"{role}@support.local",
        email_verified=True,
        roles=frozenset({role}),
        scopes=frozenset(perms),
        effective_permissions=frozenset(perms),
        exp=exp_ts,
    )


def test_policy_registry_discovery_allowlist_privilege_ceiling_and_schema() -> None:
    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    exp_ts = int((clock.now() + timedelta(minutes=5)).timestamp())

    tokens = {
        "alice": _principal("customer", {"tickets:read_own", "tickets:create"}, exp_ts),
        "diana": _principal(
            "support_agent",
            {"tickets:read_own", "tickets:create", "tickets:read_all", "tickets:triage"},
            exp_ts,
        ),
        "bob": _principal(
            "support_manager",
            {"tickets:read_own", "tickets:create", "tickets:read_all", "tickets:triage"},
            exp_ts,
        ),
        "wrong-aud": _principal("customer", {"tickets:read_own"}, exp_ts, aud="tickets-api"),
    }
    upstream = _UpstreamWithAllTools()
    audit = _InMemoryAudit()

    app = create_app(
        cfg=cfg,
        clock=clock,
        idp=_FakeIdp(tokens),
        upstream=upstream,
        audit=audit,
        hmac_key_provider=lambda: asyncio.sleep(0, result=b"h" * 32),
    )

    with TestClient(app) as client:
        # HTTP 401 & 403 gates
        assert _rpc(client, None, "tools/list").status_code == 401
        assert _rpc(client, "wrong-aud", "tools/list").status_code == 403
        unapproved = _rpc(client, "bob", "tools/list", path="/mcp/unapproved-mcp")
        assert unapproved.status_code == 403
        assert unapproved.json()["error_code"] == "UNAPPROVED_SERVER"

        # Role-filtered tools/list
        alice_tools = {t["name"] for t in _rpc(client, "alice", "tools/list").json()["result"]["tools"]}
        assert alice_tools == {
            "tickets-mcp-server.list_my_tickets",
            "tickets-mcp-server.create_ticket",
        }

        diana_tools = {t["name"] for t in _rpc(client, "diana", "tools/list").json()["result"]["tools"]}
        assert diana_tools == {
            "tickets-mcp-server.list_my_tickets",
            "tickets-mcp-server.create_ticket",
            "tickets-mcp-server.list_all_tickets",
            "tickets-mcp-server.triage_ticket",
        }

        bob_list = _rpc(client, "bob", "tools/list").json()["result"]["tools"]
        bob_by_name = {t["name"]: t for t in bob_list}
        assert set(bob_by_name.keys()) == {
            "tickets-mcp-server.list_my_tickets",
            "tickets-mcp-server.create_ticket",
            "tickets-mcp-server.list_all_tickets",
            "tickets-mcp-server.triage_ticket",
            "tickets-mcp-server.issue_refund",
        }
        assert "tickets-mcp-server.delete_ticket" not in bob_by_name
        assert bob_by_name["tickets-mcp-server.issue_refund"]["_meta"]["x-requires-hitl"] is True

        # Privilege ceiling: Bob calling delete_ticket -> MCP isError: true + PRIVILEGE_CEILING_DENIED
        del_call = _rpc(
            client,
            "bob",
            "tools/call",
            {"name": "tickets-mcp-server.delete_ticket", "arguments": {"ticket_id": "T-005"}},
        )
        assert del_call.status_code == 200
        del_res = del_call.json()["result"]
        assert del_res["isError"] is True
        assert del_res["structuredContent"]["error_code"] == "PRIVILEGE_CEILING_DENIED"
        assert upstream.called == []

        # Schema validation: Alice supplying owner_id -> MCP isError: true + SCHEMA_VALIDATION_ERROR
        idor_call = _rpc(
            client,
            "alice",
            "tools/call",
            {"name": "tickets-mcp-server.list_my_tickets", "arguments": {"owner_id": "charlie"}},
        )
        assert idor_call.status_code == 200
        idor_res = idor_call.json()["result"]
        assert idor_res["isError"] is True
        assert idor_res["structuredContent"]["error_code"] == "SCHEMA_VALIDATION_ERROR"
        assert upstream.called == []

        # Manager calling issue_refund without HITL -> HITL_REQUIRED
        ref_call = _rpc(
            client,
            "bob",
            "tools/call",
            {"name": "tickets-mcp-server.issue_refund", "arguments": {"ticket_id": "T-002", "amount_cents": 4000}},
        )
        assert ref_call.status_code == 200
        assert ref_call.json()["result"]["structuredContent"]["error_code"] == "HITL_REQUIRED"

        # Valid call passes all rules and reaches upstream
        ok_call = _rpc(
            client,
            "alice",
            "tools/call",
            {"name": "tickets-mcp-server.list_my_tickets", "arguments": {}},
        )
        assert ok_call.status_code == 200
        assert ok_call.json()["result"]["isError"] is False
        assert len(upstream.called) == 1
        assert any(e.decision == AuditDecision.DENY and e.reason_code == "PRIVILEGE_CEILING_DENIED" for e in audit.events)
        assert any(e.decision == AuditDecision.DENY and e.reason_code == "SCHEMA_VALIDATION_ERROR" for e in audit.events)
