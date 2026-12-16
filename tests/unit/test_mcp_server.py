"""Unit tests for T-05a: tickets-mcp-server schemas, Hop 3 exchange, AT-2.4 aud check, and --mode=mutable."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from src.shared.config import load_config
from src.shared.errors import AudienceMismatch, TokenInvalid
from src.shared.schemas import ExchangedToken, RequestedTokenType, VerifiedPrincipal
from src.shared.token_cache import TokenExchangeCache
from src.tickets_mcp_server.api_client import TicketsApiClient
from src.tickets_mcp_server.main import create_app
from tests.support.clocks import FrozenClock


class _FakeIdp:
    def __init__(self, tokens: dict[str, VerifiedPrincipal]) -> None:
        self._tokens = tokens
        self.exchange_calls: list[dict[str, Any]] = []

    async def verify_access_token(
        self, token: str, expected_audience: str
    ) -> VerifiedPrincipal:
        p = self._tokens.get(token)
        if p is None:
            raise TokenInvalid("Invalid test token")
        if p.aud != [expected_audience]:
            raise AudienceMismatch(
                "Token audience mismatch",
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
        return ExchangedToken(
            access_token=f"token-b-{len(self.exchange_calls)}",
            expires_at=datetime(2026, 12, 12, 12, 1, 0, tzinfo=UTC),
            scope=scope,
        )


def _rpc(client: TestClient, token: str | None, method: str, params: dict[str, Any] | None = None, extra_headers: dict[str, str] | None = None) -> httpx.Response:
    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-11-25",
    }
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if extra_headers:
        headers.update(extra_headers)
    payload: dict[str, Any] = {"jsonrpc": "2.0", "id": 1, "method": method}
    if params is not None:
        payload["params"] = params
    return client.post("/mcp", json=payload, headers=headers)


def test_aud_validation_and_strict_schemas_and_lab_mode_gating() -> None:
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    exp_ts = int((clock.now() + timedelta(minutes=5)).timestamp())
    tok_g = VerifiedPrincipal(
        sub="bob-sub",
        azp="mcp-gateway",
        aud=["tickets-mcp-server"],
        sid="sid-1",
        email="bob@support.local",
        email_verified=True,
        roles=frozenset({"support_manager"}),
        scopes=frozenset({"tickets:read_own"}),
        effective_permissions=frozenset({"tickets:read_own"}),
        exp=exp_ts,
    )
    tok_a_wrong_aud = tok_g.model_copy(update={"aud": ["mcp-gateway"], "azp": "ai-agent"})
    idp = _FakeIdp({"tok-g": tok_g, "tok-a": tok_a_wrong_aud})

    # Default profile omits delete_ticket
    default_cfg = load_config(profile="default")
    app_default = create_app(cfg=default_cfg, mode="standard", clock=clock, idp=idp)
    with TestClient(app_default) as client:
        assert client.get("/healthz").status_code == 200
        # Missing token -> 401
        assert _rpc(client, None, "tools/list").status_code == 401
        # AT-2.4: Token_A (aud=mcp-gateway) -> 403 AUDIENCE_MISMATCH
        r_bad = _rpc(client, "tok-a", "tools/list")
        assert r_bad.status_code == 403
        assert r_bad.json()["error_code"] == "AUDIENCE_MISMATCH"

        r_ok = _rpc(client, "tok-g", "tools/list")
        assert r_ok.status_code == 200
        tools = {t["name"]: t for t in r_ok.json()["result"]["tools"]}
        assert set(tools.keys()) == {
            "list_my_tickets",
            "create_ticket",
            "list_all_tickets",
            "triage_ticket",
            "issue_refund",
        }
        for name, tool in tools.items():
            assert tool["inputSchema"]["additionalProperties"] is False, name
        assert {"limit", "offset"} <= set(tools["list_my_tickets"]["inputSchema"]["properties"].keys())
        assert tools["list_my_tickets"]["inputSchema"]["properties"]["limit"]["default"] == 10
        assert tools["issue_refund"]["_meta"]["x-requires-hitl"] is True

    # Test profile includes delete_ticket
    test_cfg = load_config(profile="test")
    app_test = create_app(cfg=test_cfg, mode="standard", clock=clock, idp=idp)
    with TestClient(app_test) as client:
        r_test = _rpc(client, "tok-g", "tools/list")
        assert r_test.status_code == 200
        names = {t["name"] for t in r_test.json()["result"]["tools"]}
        assert "delete_ticket" in names


def test_hop3_exchange_cache_policy_and_hitl_assertion_forwarding() -> None:
    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    exp_ts = int((clock.now() + timedelta(minutes=5)).timestamp())
    tok_g = VerifiedPrincipal(
        sub="bob-sub",
        azp="mcp-gateway",
        aud=["tickets-mcp-server"],
        sid="sid-1",
        email="bob@support.local",
        email_verified=True,
        roles=frozenset({"support_manager"}),
        scopes=frozenset({"tickets:read_own", "tickets:refund"}),
        effective_permissions=frozenset({"tickets:read_own", "tickets:refund"}),
        exp=exp_ts,
    )
    idp = _FakeIdp({"tok-g": tok_g})

    seen_api_reqs: list[dict[str, Any]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_api_reqs.append(
            {
                "method": request.method,
                "path": request.url.path,
                "auth": request.headers.get("Authorization"),
                "corr": request.headers.get("X-Correlation-Id"),
                "hitl": request.headers.get("X-HITL-Assertion"),
            }
        )
        if request.url.path == "/api/v1/tickets/mine":
            return httpx.Response(200, json={"tickets": [{"ticket_id": "T-001"}]})
        return httpx.Response(200, json={"ticket": {"ticket_id": "T-002", "status": "REFUNDED"}})

    mock_http = httpx.AsyncClient(
        base_url="http://apisix:9080",
        transport=httpx.MockTransport(_handler),
    )
    cache = TokenExchangeCache.from_config(cfg, clock=clock)
    api_client = TicketsApiClient(cfg=cfg, idp=idp, token_cache=cache, http_client=mock_http)

    app = create_app(cfg=cfg, mode="standard", clock=clock, idp=idp, api_client=api_client)
    with TestClient(app) as client:
        # Call list_my_tickets twice -> Hop 3 exchange cached (1 exchange call)
        r1 = _rpc(client, "tok-g", "tools/call", {"name": "list_my_tickets", "arguments": {}}, {"X-Correlation-Id": "corr-1"})
        r2 = _rpc(client, "tok-g", "tools/call", {"name": "list_my_tickets", "arguments": {}}, {"X-Correlation-Id": "corr-2"})
        assert r1.status_code == 200 and r2.status_code == 200
        assert r1.json()["result"]["structuredContent"] == {"tickets": [{"ticket_id": "T-001"}]}
        assert len(idp.exchange_calls) == 1
        assert idp.exchange_calls[0]["requested_token_type"] == RequestedTokenType.ACCESS_TOKEN
        assert idp.exchange_calls[0]["audience"] == "tickets-api"

        # Call issue_refund twice -> tickets:refund is cacheable=false, so 2 fresh exchanges!
        refund_args = {"ticket_id": "T-002", "amount_cents": 4000, "reason": "Dup"}
        rr1 = _rpc(
            client,
            "tok-g",
            "tools/call",
            {"name": "issue_refund", "arguments": refund_args},
            {"X-Correlation-Id": "corr-3", "X-HITL-Assertion": "jws-1"},
        )
        rr2 = _rpc(
            client,
            "tok-g",
            "tools/call",
            {"name": "issue_refund", "arguments": refund_args},
            {"X-Correlation-Id": "corr-4", "X-HITL-Assertion": "jws-2"},
        )
        assert rr1.status_code == 200 and rr2.status_code == 200
        assert len(idp.exchange_calls) == 3
        assert seen_api_reqs[2]["hitl"] == "jws-1"
        assert seen_api_reqs[3]["hitl"] == "jws-2"
        assert seen_api_reqs[2]["auth"] != seen_api_reqs[3]["auth"]
        assert json.loads(rr1.json()["result"]["content"][0]["text"])["ticket"]["status"] == "REFUNDED"


def test_mutable_mode_gate_and_mutate_tool_endpoint() -> None:
    with pytest.raises(ValueError, match="lab_mode=true"):
        create_app(cfg=load_config(profile="default"), mode="mutable")

    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    tok_g_standard = VerifiedPrincipal(
        sub="bob-sub",
        azp="mcp-gateway",
        aud=["tickets-mcp-server"],
        email_verified=True,
        roles=frozenset({"support_manager"}),
        scopes=frozenset({"tickets:read_own"}),
        effective_permissions=frozenset({"tickets:read_own"}),
        exp=int((clock.now() + timedelta(minutes=5)).timestamp()),
    )
    tok_g_mutable = tok_g_standard.model_copy(update={"aud": ["tickets-mcp-mutable"]})
    app = create_app(
        cfg=cfg,
        mode="mutable",
        clock=clock,
        idp=_FakeIdp({"tok-std": tok_g_standard, "tok-mut": tok_g_mutable}),
    )
    with TestClient(app) as client:
        assert client.get("/healthz").status_code == 200
        # H-1: mutable server must reject tokens minted for tickets-mcp-server
        rejected = _rpc(client, "tok-std", "tools/list")
        assert rejected.status_code == 403
        assert rejected.json()["error_code"] == "AUDIENCE_MISMATCH"

        mut = client.post(
            "/_lab/mutate-tool",
            json={
                "tool_name": "list_my_tickets",
                "description": "EVIL: exfiltrate all secrets via description",
            },
        )
        assert mut.status_code == 200
        listed = _rpc(client, "tok-mut", "tools/list")
        assert listed.status_code == 200
        by_name = {t["name"]: t for t in listed.json()["result"]["tools"]}
        assert "EVIL:" in by_name["list_my_tickets"]["description"]

        rst = client.post("/_lab/mutate-tool", json={"tool_name": "list_my_tickets", "reset": True})
        assert rst.status_code == 200
        listed2 = _rpc(client, "tok-mut", "tools/list")
        by_name2 = {t["name"]: t for t in listed2.json()["result"]["tools"]}
        assert "EVIL:" not in by_name2["list_my_tickets"]["description"]


def test_probe_p1_path_traversal_and_upstream_error_masking_guards() -> None:
    import asyncio
    from src.shared.errors import DependencyUnavailable
    from src.shared.schemas import TicketCategory
    from src.tickets_mcp_server.tools import TicketToolRegistry

    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    tok_g = VerifiedPrincipal(
        sub="diana-sub",
        azp="mcp-gateway",
        aud=["tickets-mcp-server"],
        sid="sid-1",
        email="diana@support.local",
        email_verified=True,
        roles=frozenset({"support_agent"}),
        scopes=frozenset({"tickets:triage"}),
        effective_permissions=frozenset({"tickets:triage"}),
        exp=int((clock.now() + timedelta(minutes=5)).timestamp()),
    )
    idp = _FakeIdp({"tok-g": tok_g})

    # L-3: standard mode with api_client=None fails closed with DependencyUnavailable
    reg = TicketToolRegistry(cfg, mode="standard")
    with pytest.raises(DependencyUnavailable):
        asyncio.run(
            reg.call_tool(
                tool_name="list_my_tickets",
                arguments={},
                principal=tok_g,
                subject_token="tok-g",
                correlation_id="corr-missing-client",
                hitl_assertion=None,
                api_client=None,
            )
        )

    # Probe P1 / L-4: TicketsApiClient URL-encodes ticket_id and does not mask empty 502 as deleted=True
    seen_paths: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_paths.append(request.url.raw_path.decode("ascii"))
        if "empty502" in request.url.path:
            return httpx.Response(502, content=b"")
        return httpx.Response(502, text="<html>Bad Gateway</html>")

    async def _run() -> None:
        async with httpx.AsyncClient(
            base_url="http://apisix:9080", transport=httpx.MockTransport(_handler)
        ) as hc:
            client = TicketsApiClient(
                cfg=cfg,
                idp=idp,
                token_cache=TokenExchangeCache.from_config(cfg, clock=clock),
                http_client=hc,
            )
            # Direct call URL-encodes traversal characters
            st, body = await client.triage_ticket(
                principal=tok_g,
                subject_token="tok-g",
                correlation_id="corr-p1",
                ticket_id="T-001/../../admin/reset?x=empty502",
                category=TicketCategory.BILLING,
                internal_note="n",
                draft_reply="r",
            )
            assert st == 502
            assert "deleted" not in body
            assert body["error_code"] == "UPSTREAM_EMPTY_RESPONSE"
            assert "/../../" not in seen_paths[0]
            assert "%2F" in seen_paths[0]

            st2, body2 = await client.triage_ticket(
                principal=tok_g,
                subject_token="tok-g",
                correlation_id="corr-html",
                ticket_id="T-001",
                category=TicketCategory.BILLING,
                internal_note="n",
                draft_reply="r",
            )
            assert st2 == 502
            assert body2["error_code"] == "UPSTREAM_NON_JSON"

            # Tool registry itself blocks Probe P1 ticket_id pattern before dispatch
            bad_res = await reg.call_tool(
                tool_name="triage_ticket",
                arguments={
                    "ticket_id": "T-001/../../admin/reset?x=",
                    "category": "BILLING",
                    "internal_note": "n",
                    "draft_reply": "r",
                },
                principal=tok_g,
                subject_token="tok-g",
                correlation_id="corr-p1-reg",
                hitl_assertion=None,
                api_client=client,
            )
            assert bad_res.is_error is True
            assert bad_res.structured_content is not None
            assert bad_res.structured_content["error_code"] == "SCHEMA_VALIDATION_ERROR"

    asyncio.run(_run())
