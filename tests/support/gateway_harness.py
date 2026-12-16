"""Shared in-process mcp-gateway test harness: fake IdP/upstream/audit and an MCP RPC helper."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import httpx
from fastapi.testclient import TestClient

from src.shared.config import load_config
from src.shared.errors import AudienceMismatch, EmailNotVerified, TokenInvalid
from src.shared.mcp_session import mcp_tool_to_descriptor
from src.shared.schemas import (
    AuditEventRecord,
    ExchangedToken,
    RequestedTokenType,
    ToolDescriptor,
    VerifiedPrincipal,
)
from src.tickets_mcp_server.tools import TicketToolRegistry
from tests.support.fake_jwt import make_unsigned_jwt


class FakeIdp:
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
        if not p.email_verified:
            raise EmailNotVerified("Email not verified")
        return p

    async def exchange_token(
        self,
        subject_token: str,
        audience: str,
        scope: str,
        requested_token_type: RequestedTokenType,
    ) -> ExchangedToken:
        del subject_token, requested_token_type
        return ExchangedToken(
            access_token=make_unsigned_jwt(
                {"azp": "mcp-gateway", "aud": audience, "scope": scope, "exp": 1900000000}
            ),
            expires_at=datetime(2026, 12, 12, 12, 5, 0, tzinfo=UTC),
            scope=scope,
        )


class UpstreamWithRealSchemas:
    def __init__(self) -> None:
        self.called: list[tuple[str, str, dict[str, Any]]] = []
        self._registry = TicketToolRegistry(load_config(profile="test"), mode="standard")

    async def list_tools(self, server_id: str, _bearer_token: str) -> list[ToolDescriptor]:
        return [mcp_tool_to_descriptor(server_id, tool) for tool in self._registry.list_tools()]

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


class InMemoryAudit:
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


def mcp_rpc(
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


def make_principal(
    role: str,
    perms: set[str],
    exp_ts: int,
    *,
    aud: str = "mcp-gateway",
    email_verified: bool = True,
) -> VerifiedPrincipal:
    return VerifiedPrincipal(
        sub=f"{role}-sub",
        azp="ai-agent",
        aud=[aud],
        sid="sid-1",
        email=f"{role}@support.local",
        email_verified=email_verified,
        roles=frozenset({role}),
        scopes=frozenset(perms),
        effective_permissions=frozenset(perms),
        exp=exp_ts,
    )
