"""Focused unit tests for T-17d: MCP _meta.idempotency_key propagation, web-bff forwarding, and audit attribution."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from fastapi.testclient import TestClient

from src.ai_agent.mcp_client import GatewayMcpClient
from src.mcp_gateway.main import create_app as create_gateway_app
from src.mcp_gateway.pin_repository import InMemoryToolPinRepository, build_authoritative_tool_pins
from src.mcp_gateway.repository import InMemoryHitlRepository
from src.mcp_gateway.upstream_client import extract_safe_mcp_meta
from src.shared.audit_client import sanitize_meta_id
from src.shared.config import load_config
from src.shared.mcp_session import mcp_tool_to_descriptor
from src.shared.schemas import (
    AuditEventRecord,
    ExchangedToken,
    RequestedTokenType,
    ToolDescriptor,
    TriggerType,
    VerifiedPrincipal,
)
from src.shared.token_cache import TokenExchangeCache
from src.tickets_mcp_server.api_client import TicketsApiClient
from src.tickets_mcp_server.main import create_app as create_mcp_app
from src.tickets_mcp_server.tools import TicketToolRegistry
from src.web_bff.main import create_app as create_bff_app
from tests.support.clocks import FrozenClock
from tests.support.fake_jwt import make_unsigned_jwt
from tests.support.rate_limiters import UnlimitedRateLimiter


class _FakeIdp:
    def __init__(self, tokens: dict[str, VerifiedPrincipal]) -> None:
        self._tokens = tokens

    async def verify_access_token(self, token: str, expected_audience: str) -> VerifiedPrincipal:
        del expected_audience
        return self._tokens[token]

    async def exchange_token(
        self,
        subject_token: str,
        audience: str,
        scope: str,
        requested_token_type: RequestedTokenType,
    ) -> ExchangedToken:
        del subject_token, requested_token_type
        tok = make_unsigned_jwt(
            {
                "azp": "mcp-gateway",
                "aud": audience,
                "scope": scope,
                "exp": 1900000000,
            }
        )
        return ExchangedToken(
            access_token=tok,
            expires_at=datetime(2026, 12, 19, 12, 5, 0, tzinfo=UTC),
            scope=scope,
        )


def test_extract_safe_mcp_meta_and_sanitize_meta_id() -> None:
    assert sanitize_meta_id("550e8400-e29b-41d4-a716-446655440000") == "550e8400-e29b-41d4-a716-446655440000"
    assert sanitize_meta_id("grant:abc-123_v1.0") == "grant:abc-123_v1.0"
    assert sanitize_meta_id("bad value with spaces") is None
    assert sanitize_meta_id("bad\r\nheader") is None
    assert sanitize_meta_id("x" * 129) is None
    assert sanitize_meta_id(123) is None

    safe = extract_safe_mcp_meta(
        {
            "idempotency_key": "550e8400-e29b-41d4-a716-446655440000",
            "grant_id": "grant-1",
            "schedule_id": "sched-1",
            "run_id": "sched-1:2026-12-19T12:00Z",
            "trigger_type": "scheduled",
            "evil_extra": "should-be-dropped",
        }
    )
    assert safe == {
        "idempotency_key": "550e8400-e29b-41d4-a716-446655440000",
        "grant_id": "grant-1",
        "schedule_id": "sched-1",
        "run_id": "sched-1:2026-12-19T12:00Z",
        "trigger_type": "scheduled",
    }
    assert extract_safe_mcp_meta({"trigger_type": "bogus"}) == {}


def test_ai_agent_mcp_client_generates_and_propagates_idempotency_key() -> None:
    cfg = load_config(profile="test")
    captured: list[dict[str, Any]] = []

    class _FakeSessionMcp:
        async def call_tool(
            self,
            url: str,
            tool_name: str,
            arguments: dict[str, Any],
            headers: dict[str, str],
            *,
            meta: dict[str, Any] | None = None,
        ) -> dict[str, Any]:
            captured.append(
                {
                    "url": url,
                    "tool_name": tool_name,
                    "arguments": arguments,
                    "headers": headers,
                    "meta": meta,
                }
            )
            return {"content": [], "structuredContent": {}, "isError": False}

        async def aclose(self) -> None:
            return None

    client = GatewayMcpClient(cfg, mcp_client=_FakeSessionMcp())  # type: ignore[arg-type]

    async def _run() -> None:
        await client.call_tool("tok-a", "corr-1", "tickets-mcp-server.create_ticket", {"subject": "s", "body": "b"})
        await client.call_tool(
            "tok-a",
            "corr-2",
            "tickets-mcp-server.create_ticket",
            {"subject": "s", "body": "b"},
            idempotency_key="explicit-key-123",
        )

    asyncio.run(_run())
    assert len(captured) == 2
    assert captured[0]["meta"] is not None
    assert len(captured[0]["meta"]["idempotency_key"]) == 36
    assert captured[1]["meta"]["idempotency_key"] == "explicit-key-123"


def test_gateway_forwards_meta_and_records_trigger_attribution() -> None:
    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC))
    exp_ts = int((clock.now() + timedelta(minutes=5)).timestamp())
    tok_interactive = VerifiedPrincipal(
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
    tok_scheduler = tok_interactive.model_copy(update={"azp": "agent-scheduler"})
    idp = _FakeIdp({"tok-i": tok_interactive, "tok-s": tok_scheduler})
    upstream_calls: list[dict[str, Any]] = []

    class _CapturingUpstream:
        async def list_tools(self, server_id: str, _bearer_token: str) -> list[ToolDescriptor]:
            reg = TicketToolRegistry(cfg, mode="standard")
            return [
                mcp_tool_to_descriptor(server_id, t)
                for t in reg.list_tools()
                if t.name == "list_my_tickets"
            ]

        async def call_tool(
            self,
            server_id: str,
            tool_name: str,
            arguments: dict[str, Any],
            bearer_token: str,
            correlation_id: str,
            hitl_assertion: str | None = None,
            meta: dict[str, Any] | None = None,
        ) -> dict[str, Any]:
            del server_id, arguments, bearer_token, correlation_id, hitl_assertion
            upstream_calls.append({"tool": tool_name, "meta": meta})
            payload = {"tickets": []}
            return {
                "content": [{"type": "text", "text": json.dumps(payload)}],
                "structuredContent": payload,
                "isError": False,
            }

    class _MemoryAudit:
        def __init__(self) -> None:
            self.events: list[AuditEventRecord] = []

        async def append_event(self, event: AuditEventRecord) -> None:
            self.events.append(event)

        async def query_events(self, lab_run_id: int, correlation_id: str | None = None, human_sub: str | None = None) -> list[AuditEventRecord]:
            del lab_run_id, correlation_id, human_sub
            return self.events

        async def current_lab_run_id(self) -> int:
            return 1

        async def advance_lab_run_id(self) -> int:
            return 2

    class _ActiveIntrospector:
        async def introspect_token(self, _token: str) -> dict[str, Any]:
            return {"active": True}

    class _TriageActionResolver:
        async def resolve_action(
            self, *, grant_id: str, schedule_id: str | None, offline_sid: str
        ) -> str | None:
            del grant_id, schedule_id, offline_sid
            return "triage_new_open_tickets"

    audit = _MemoryAudit()
    app = create_gateway_app(
        rate_limiter=UnlimitedRateLimiter(),
        unattended_rate_limiter=UnlimitedRateLimiter(),
        introspector=_ActiveIntrospector(),
        action_resolver=_TriageActionResolver(),
        cfg=cfg,
        clock=clock,
        idp=idp,
        upstream=_CapturingUpstream(),
        audit=audit,
        hmac_key_provider=lambda: asyncio.sleep(0, result=b"h" * 32),
        hitl_repo=InMemoryHitlRepository(clock=clock),
        tool_pin_repo=InMemoryToolPinRepository(initial_pins=build_authoritative_tool_pins(cfg)),
    )

    with TestClient(app) as client:
        headers_base = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-11-25",
        }
        # Interactive call with spoofed trigger_type=scheduled must stay interactive in audit
        r1 = client.post(
            "/mcp",
            headers={**headers_base, "Authorization": "Bearer tok-i"},
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "tickets-mcp-server.list_my_tickets",
                    "arguments": {},
                    "_meta": {
                        "idempotency_key": "idem-interactive-1",
                        "trigger_type": "scheduled",
                        "dropped_key": "nope",
                    },
                },
            },
        )
        assert r1.status_code == 200
        assert upstream_calls[0]["meta"] == {
            "idempotency_key": "idem-interactive-1",
            "trigger_type": "scheduled",
        }
        assert audit.events[0].trigger_type == TriggerType.INTERACTIVE

        # Scheduler call preserves trigger_type=run_now + grant_id/schedule_id/run_id
        r2 = client.post(
            "/mcp",
            headers={**headers_base, "Authorization": "Bearer tok-s"},
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "tickets-mcp-server.list_my_tickets",
                    "arguments": {},
                    "_meta": {
                        "idempotency_key": "idem-sched-1",
                        "trigger_type": "run_now",
                        "grant_id": "grant-42",
                        "schedule_id": "sched-9",
                        "run_id": "sched-9:slot-1",
                    },
                },
            },
        )
        assert r2.status_code == 200
        assert upstream_calls[1]["meta"]["idempotency_key"] == "idem-sched-1"
        assert audit.events[1].trigger_type == TriggerType.RUN_NOW
        assert audit.events[1].grant_id == "grant-42"
        assert audit.events[1].schedule_id == "sched-9"
        assert audit.events[1].run_id == "sched-9:slot-1"


def test_tickets_mcp_server_forwards_meta_idempotency_key_as_header() -> None:
    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC))
    tok_g = VerifiedPrincipal(
        sub="alice-sub",
        azp="mcp-gateway",
        aud=["tickets-mcp-server"],
        sid="sid-1",
        email="alice@support.local",
        email_verified=True,
        roles=frozenset({"customer"}),
        scopes=frozenset({"tickets:create"}),
        effective_permissions=frozenset({"tickets:create"}),
        exp=int((clock.now() + timedelta(minutes=5)).timestamp()),
    )
    idp = _FakeIdp({"tok-g": tok_g})
    seen_headers: list[dict[str, str]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(dict(request.headers))
        return httpx.Response(201, json={"ticket": {"ticket_id": "T-100"}})

    mock_http = httpx.AsyncClient(
        base_url="http://apisix:9080",
        transport=httpx.MockTransport(_handler),
    )
    api_client = TicketsApiClient(
        cfg=cfg,
        idp=idp,
        token_cache=TokenExchangeCache.from_config(cfg, clock=clock),
        http_client=mock_http,
    )
    app = create_mcp_app(cfg=cfg, mode="standard", clock=clock, idp=idp, api_client=api_client)
    with TestClient(app) as client:
        r = client.post(
            "/mcp",
            headers={
                "Authorization": "Bearer tok-g",
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": "2025-11-25",
            },
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "create_ticket",
                    "arguments": {"subject": "Help", "body": "Details"},
                    "_meta": {"idempotency_key": "mcp-idem-uuid-1"},
                },
            },
        )
        assert r.status_code == 200
        assert r.json()["result"]["isError"] is False
    assert seen_headers[0]["idempotency-key"] == "mcp-idem-uuid-1"


def test_web_bff_forwards_idempotency_key_header_to_tickets_api() -> None:
    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC))
    exp = int((clock.now() + timedelta(seconds=300)).timestamp())
    user = VerifiedPrincipal(
        sub="alice-sub",
        azp="web-app",
        aud=["web-app"],
        sid="sid-alice",
        email="alice@support.local",
        email_verified=True,
        roles=frozenset({"customer"}),
        scopes=frozenset({"lab-claims"}),
        effective_permissions=frozenset(),
        exp=exp,
    )
    idp = _FakeIdp({"user-tok": user})
    seen: list[tuple[str, str, str | None]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/protocol/openid-connect/token"):
            return httpx.Response(200, json={"access_token": "user-tok", "refresh_token": "r-1"})
        seen.append((request.method, request.url.path, request.headers.get("Idempotency-Key")))
        return httpx.Response(201, json={"ticket": {"ticket_id": "T-101"}})

    app = create_bff_app(
        cfg=cfg,
        clock=clock,
        idp=idp,
        client_secret_provider=lambda: asyncio.sleep(0, result="secret"),
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(_handler)),
        session_secret="test-secret",
    )
    with TestClient(app, base_url=cfg.session.allowed_origins[0]) as client:
        login = client.get("/auth/login", follow_redirects=False)
        state = login.headers["location"].split("state=")[1].split("&")[0]
        assert client.get(f"/auth/callback?code=c1&state={state}", follow_redirects=False).status_code == 303
        client.headers.update(
            {cfg.session.csrf_header_name: cfg.session.csrf_header_value, "Origin": cfg.session.allowed_origins[0]}
        )
        r = client.post(
            "/api/tickets",
            json={"subject": "Hi", "body": "Body"},
            headers={"Idempotency-Key": "ui-idem-uuid-1"},
        )
        assert r.status_code == 201
    assert seen == [("POST", "/api/v1/tickets", "ui-idem-uuid-1")]
