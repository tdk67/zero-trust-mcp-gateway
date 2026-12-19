"""Unit tests for T-05b-1: minimal mcp-gateway & ai-agent walking skeletons."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import jwt as pyjwt
from fastapi.testclient import TestClient

from src.ai_agent.main import create_app as create_agent_app
from src.mcp_gateway.main import create_app as create_gateway_app
from src.mcp_gateway.pin_repository import InMemoryToolPinRepository, build_authoritative_tool_pins
from src.mcp_gateway.repository import InMemoryHitlRepository
from src.shared.config import load_config
from src.shared.errors import AudienceMismatch, TokenInvalid
from src.shared.mcp_session import mcp_tool_to_descriptor
from src.shared.schemas import (
    AuditDecision,
    AuditEventRecord,
    ExchangedToken,
    RequestedTokenType,
    ToolDescriptor,
    VerifiedPrincipal,
)
from src.tickets_mcp_server.tools import TicketToolRegistry
from tests.support.rate_limiters import UnlimitedRateLimiter
from tests.support.clocks import FrozenClock
from tests.support.fake_jwt import make_unsigned_jwt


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
        tok = make_unsigned_jwt(
            {
                "azp": "mcp-gateway",
                "aud": audience,
                "scope": scope,
                "exp": 1900000000,
                "call": len(self.exchange_calls),
            }
        )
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
        self._cfg = load_config(profile="test")

    async def list_tools(self, server_id: str, _bearer_token: str) -> list[ToolDescriptor]:
        mode = "mutable" if server_id == self._cfg.oidc.client_ids.tickets_mcp_mutable else "standard"
        reg = TicketToolRegistry(self._cfg, mode=mode)
        return [
            mcp_tool_to_descriptor(server_id, tool)
            for tool in reg.list_tools()
            if tool.name == "list_my_tickets"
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
        rate_limiter=UnlimitedRateLimiter(),
        unattended_rate_limiter=UnlimitedRateLimiter(),
        cfg=cfg,
        clock=clock,
        idp=idp,
        upstream=upstream,
        audit=audit,
        hmac_key_provider=lambda: asyncio.sleep(0, result=b"h" * 32),
        hitl_repo=InMemoryHitlRepository(clock=clock),
        tool_pin_repo=InMemoryToolPinRepository(initial_pins=build_authoritative_tool_pins(cfg)),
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
            and c["requested_token_type"] == RequestedTokenType.ACCESS_TOKEN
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
        hop1_claims = pyjwt.decode(
            gw_client.called_tools[0][0], options={"verify_signature": False}
        )
        assert hop1_claims["aud"] == "mcp-gateway"
        assert idp.exchange_calls[0]["requested_token_type"] == RequestedTokenType.REFRESH_TOKEN
        assert "tickets:delete" not in idp.exchange_calls[0]["scope"]
        assert "tickets:refund" not in idp.exchange_calls[0]["scope"]


def test_gateway_per_server_audience_descriptor_cache_pull_reset_and_upstream_audit() -> None:
    """Verify H-1 (per-server Token_G aud), H-2 (pull epoch reset), M-5 (descriptor cache), N-4."""
    from src.shared.errors import DependencyUnavailable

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
    idp = _FakeIdp({"tok-a": tok_a}, {})

    class _CountingUpstream(_FakeUpstream):
        def __init__(self) -> None:
            super().__init__()
            self.list_calls: list[tuple[str, str]] = []
            self.fail_next_call = False

        async def list_tools(self, server_id: str, bearer_token: str) -> list[ToolDescriptor]:
            self.list_calls.append((server_id, bearer_token))
            return await super().list_tools(server_id, bearer_token)

        async def call_tool(
            self,
            server_id: str,
            tool_name: str,
            arguments: dict[str, Any],
            bearer_token: str,
            correlation_id: str,
            hitl_assertion: str | None = None,
        ) -> dict[str, Any]:
            if self.fail_next_call:
                raise DependencyUnavailable("Upstream socket reset", code="UPSTREAM_MCP_UNAVAILABLE")
            return await super().call_tool(
                server_id, tool_name, arguments, bearer_token, correlation_id, hitl_assertion
            )

    class _MutableEpochAudit(_InMemoryAudit):
        def __init__(self) -> None:
            super().__init__()
            self.epoch = 1

        async def current_lab_run_id(self) -> int:
            return self.epoch

    upstream = _CountingUpstream()
    audit = _MutableEpochAudit()
    resets: list[str] = []

    async def _gw_reset() -> None:
        resets.append("reset")

    app = create_gateway_app(
        rate_limiter=UnlimitedRateLimiter(),
        unattended_rate_limiter=UnlimitedRateLimiter(),
        cfg=cfg,
        clock=clock,
        idp=idp,
        upstream=upstream,
        audit=audit,
        hmac_key_provider=lambda: asyncio.sleep(0, result=b"h" * 32),
        gateway_reset_cb=_gw_reset,
        hitl_repo=InMemoryHitlRepository(clock=clock),
        tool_pin_repo=InMemoryToolPinRepository(initial_pins=build_authoritative_tool_pins(cfg)),
    )

    with TestClient(app) as client:
        # H-1: targeting tickets-mcp-mutable exchanges Token_G for audience='tickets-mcp-mutable'
        r_mut = client.post(
            "/mcp/tickets-mcp-mutable",
            headers={
                "Authorization": "Bearer tok-a",
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": "2025-11-25",
            },
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        assert r_mut.status_code == 200
        assert idp.exchange_calls[-1]["audience"] == "tickets-mcp-mutable"
        assert "aud-tickets-mcp-mutable" in idp.exchange_calls[-1]["scope"]

        # M-5: tools/list warms descriptor cache; next tools/call reuses cached descriptor without extra list_tools
        r_std_list = client.post(
            "/mcp/tickets-mcp-server",
            headers={
                "Authorization": "Bearer tok-a",
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": "2025-11-25",
            },
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        )
        assert r_std_list.status_code == 200
        assert idp.exchange_calls[-1]["audience"] == "tickets-mcp-server"
        list_count_before = len(upstream.list_calls)

        r_call1 = _gw_rpc(
            client,
            "tok-a",
            "tools/call",
            {"name": "tickets-mcp-server.list_my_tickets", "arguments": {}},
        )
        assert r_call1.status_code == 200
        assert len(upstream.list_calls) == list_count_before  # Cache hit!
        hop2_claims = pyjwt.decode(
            upstream.calls[-1]["bearer_token"], options={"verify_signature": False}
        )
        assert hop2_claims["aud"] == "tickets-mcp-server"

        # H-2: Bumping audit epoch triggers pull reset of caches + gateway DB without HTTP call
        audit.epoch = 2
        r_call2 = _gw_rpc(
            client,
            "tok-a",
            "tools/call",
            {"name": "tickets-mcp-server.list_my_tickets", "arguments": {}},
        )
        assert r_call2.status_code == 200
        assert resets == ["reset"]
        assert len(upstream.list_calls) == list_count_before + 1  # Cache invalidated on epoch change

        # N-4: Upstream outage audits DENY / UPSTREAM_MCP_UNAVAILABLE and returns 503
        upstream.fail_next_call = True
        r_fail = _gw_rpc(
            client,
            "tok-a",
            "tools/call",
            {"name": "tickets-mcp-server.list_my_tickets", "arguments": {}},
        )
        assert r_fail.status_code == 503
        assert any(
            e.decision == AuditDecision.DENY and e.reason_code == "UPSTREAM_MCP_UNAVAILABLE"
            for e in audit.events
        )


def test_web_bff_bounded_stores_exp_cap_manual_cache_and_safe_non_json() -> None:
    """Verify web-bff L-1 (bounded PKCE/sessions), session max TTL, L-3 (non-JSON 503), & token cache."""
    from src.web_bff.session_store import InMemorySessionStore
    from src.web_bff.main import create_app as create_bff_app

    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    bob_exp = int((clock.now() + timedelta(seconds=300)).timestamp())
    bob = VerifiedPrincipal(
        sub=cfg.oidc.seed_users["bob"].sub,
        azp="web-app",
        aud=["web-app"],
        sid="sid-bob",
        email="bob@support.local",
        email_verified=True,
        roles=frozenset({"support_manager"}),
        scopes=frozenset({"lab-claims"}),
        effective_permissions=frozenset(),
        exp=bob_exp,
    )

    # L-1: bounded PKCE & session eviction; the session lives max_ttl (User_Token is refreshed)
    store = InMemorySessionStore(
        idle_ttl_seconds=900,
        max_ttl_seconds=3600,
        clock=clock,
        pkce_state_ttl_seconds=60,
        max_pkce_states=2,
        max_sessions=2,
    )
    st1, _ = store.issue_pkce_state()
    clock.advance(1)
    st2, _ = store.issue_pkce_state()
    clock.advance(1)
    st3, _ = store.issue_pkce_state()
    assert st1 not in store._pkce_states
    assert len(store._pkce_states) == 2
    assert st2 in store._pkce_states and st3 in store._pkce_states

    s1 = store.create_session(user_token="u1", refresh_token=None, principal=bob)
    assert s1.expires_at == clock.now() + timedelta(seconds=3600)
    clock.advance(1)
    s2 = store.create_session(user_token="u2", refresh_token=None, principal=bob)
    clock.advance(1)
    s3 = store.create_session(user_token="u3", refresh_token=None, principal=bob)
    assert s1.session_id not in store._sessions
    assert len(store._sessions) == 2 and s2.session_id in store._sessions and s3.session_id in store._sessions

    # L-3 & Manual_API_Token cacheability via full web-bff FastAPI app
    class _BffIdp(_FakeIdp):
        async def exchange_token(
            self,
            subject_token: str,
            audience: str,
            scope: str,
            requested_token_type: RequestedTokenType,
        ) -> ExchangedToken:
            del subject_token, requested_token_type
            self.exchange_calls.append({"audience": audience, "scope": scope})
            return ExchangedToken(
                access_token=f"tok-{len(self.exchange_calls)}",
                expires_at=clock.now() + timedelta(seconds=300),
                scope=scope,
            )

    upstream_mode = {"non_json": False}

    def _http_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/token"):
            return httpx.Response(200, json={"access_token": "bob-user-tok"})
        if upstream_mode["non_json"]:
            return httpx.Response(502, text="bad gateway html")
        return httpx.Response(200, json={"tickets": []})

    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(_http_handler))
    bff_idp = _BffIdp({"bob-user-tok": bob}, {})
    bff = create_bff_app(
        cfg=cfg,
        clock=clock,
        idp=bff_idp,
        client_secret_provider=lambda: asyncio.sleep(0, result="secret"),
        http_client=mock_http,
        session_secret="test-session-secret",
    )

    with TestClient(bff) as client:
        login = client.get("/auth/login", follow_redirects=False)
        state = login.headers["location"].split("state=")[1].split("&")[0]
        cb = client.get(f"/auth/callback?code=c1&state={state}", follow_redirects=False)
        assert cb.status_code == 303
        client.headers.update(
            {cfg.session.csrf_header_name: cfg.session.csrf_header_value, "Origin": cfg.session.allowed_origins[0]}
        )

        # Cacheable tickets:read_own hits cache on 2nd request
        assert client.get("/api/tickets/mine").status_code == 200
        assert client.get("/api/tickets/mine").status_code == 200
        assert len(bff_idp.exchange_calls) == 1

        # tickets:refund has cacheable=false -> always performs fresh exchange
        assert (
            client.post("/api/tickets/T-002/refund", json={"amount_cents": 100, "reason": "x"}).status_code
            == 200
        )
        assert (
            client.post("/api/tickets/T-002/refund", json={"amount_cents": 100, "reason": "x"}).status_code
            == 200
        )
        assert len(bff_idp.exchange_calls) == 3

        # Non-JSON upstream produces clean 503 API_UNAVAILABLE JSON instead of unhandled 500
        upstream_mode["non_json"] = True
        bad = client.post("/api/tickets/T-002/refund", json={"amount_cents": 100, "reason": "x"})
        assert bad.status_code == 503
        assert bad.json()["error_code"] == "API_UNAVAILABLE"
