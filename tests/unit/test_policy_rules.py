"""Unit tests for T-06a: PolicyRegistry, JwtAuthRule, AllowlistRule, PrivilegeCeilingRule, SchemaValidationRule."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from src.mcp_gateway.main import create_app
from src.mcp_gateway.pin_repository import InMemoryToolPinRepository, build_authoritative_tool_pins
from src.mcp_gateway.policy_registry import PolicyRegistry
from src.mcp_gateway.repository import InMemoryHitlRepository
from src.mcp_gateway.rules.jwt_auth import JwtAuthRule
from src.shared.config import load_config
from src.shared.errors import (
    AudienceMismatch,
    EmailNotVerified,
    RateLimitExceededError,
    TokenInvalid,
)
from src.shared.mcp_session import mcp_tool_to_descriptor
from src.shared.ports import PolicyContext
from src.shared.schemas import (
    AuditDecision,
    AuditEventRecord,
    ExchangedToken,
    PolicyDecision,
    RequestedTokenType,
    ToolDescriptor,
    VerifiedPrincipal,
)
from src.tickets_mcp_server.tools import TicketToolRegistry
from tests.support.clocks import FrozenClock
from tests.support.fake_jwt import make_unsigned_jwt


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


class _UpstreamWithRealSchemas:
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


def _principal(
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


def _build_gateway_harness() -> tuple[Any, _UpstreamWithRealSchemas, _InMemoryAudit]:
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
    upstream = _UpstreamWithRealSchemas()
    audit = _InMemoryAudit()
    app = create_app(
        cfg=cfg,
        clock=clock,
        idp=_FakeIdp(tokens),
        upstream=upstream,
        audit=audit,
        hmac_key_provider=lambda: asyncio.sleep(0, result=b"h" * 32),
        hitl_repo=InMemoryHitlRepository(clock=clock),
        tool_pin_repo=InMemoryToolPinRepository(initial_pins=build_authoritative_tool_pins(cfg)),
    )
    return app, upstream, audit


def test_gateway_http_auth_and_allowlist_gates() -> None:
    app, upstream, _ = _build_gateway_harness()
    with TestClient(app) as client:
        assert _rpc(client, None, "tools/list").status_code == 401
        assert _rpc(client, "wrong-aud", "tools/list").status_code == 403
        unapproved = _rpc(client, "bob", "tools/list", path="/mcp/unapproved-mcp")
        assert unapproved.status_code == 403
        assert unapproved.json()["error_code"] == "UNAPPROVED_SERVER"
        assert upstream.called == []


def test_jwt_auth_rule_direct_evaluation_and_error_branches() -> None:
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    exp_ok = int((clock.now() + timedelta(minutes=5)).timestamp())
    exp_past = int((clock.now() - timedelta(seconds=10)).timestamp())
    idp = _FakeIdp(
        {
            "ok": _principal("customer", {"tickets:read_own"}, exp_ok),
            "wrong-aud": _principal("customer", {"tickets:read_own"}, exp_ok, aud="tickets-api"),
            "unverified": _principal("customer", {"tickets:read_own"}, exp_ok, email_verified=False),
            "expired": _principal("customer", {"tickets:read_own"}, exp_past),
        }
    )
    rule = JwtAuthRule(expected_audience="mcp-gateway", idp=idp, clock=clock, leeway_seconds=0)

    async def _run() -> None:
        d_missing = await rule.evaluate(PolicyContext("c1", "tools/list", "tickets-mcp-server", None, {}))
        assert d_missing is not None and d_missing.http_status == 401

        d_aud = await rule.evaluate(
            PolicyContext("c2", "tools/list", "tickets-mcp-server", None, {}, metadata={"bearer_token": "wrong-aud"})
        )
        assert d_aud is not None and d_aud.reason_code == "AUDIENCE_MISMATCH" and d_aud.http_status == 403

        d_email = await rule.evaluate(
            PolicyContext("c3", "tools/list", "tickets-mcp-server", None, {}, metadata={"bearer_token": "unverified"})
        )
        assert d_email is not None and d_email.reason_code == "EMAIL_NOT_VERIFIED" and d_email.http_status == 403

        d_exp = await rule.evaluate(
            PolicyContext("c4", "tools/list", "tickets-mcp-server", None, {}, metadata={"bearer_token": "expired"})
        )
        assert d_exp is not None and d_exp.http_status == 401

        d_ok = await rule.evaluate(
            PolicyContext("c5", "tools/list", "tickets-mcp-server", None, {}, metadata={"bearer_token": "ok"})
        )
        assert d_ok is None

    asyncio.run(_run())


@pytest.mark.parametrize(
    ("token", "expected_names", "expect_hitl"),
    [
        (
            "alice",
            {
                "tickets-mcp-server.list_my_tickets",
                "tickets-mcp-server.create_ticket",
            },
            False,
        ),
        (
            "diana",
            {
                "tickets-mcp-server.list_my_tickets",
                "tickets-mcp-server.create_ticket",
                "tickets-mcp-server.list_all_tickets",
                "tickets-mcp-server.triage_ticket",
            },
            False,
        ),
        (
            "bob",
            {
                "tickets-mcp-server.list_my_tickets",
                "tickets-mcp-server.create_ticket",
                "tickets-mcp-server.list_all_tickets",
                "tickets-mcp-server.triage_ticket",
                "tickets-mcp-server.issue_refund",
            },
            True,
        ),
    ],
)
def test_tools_list_filtered_per_role(
    token: str, expected_names: set[str], expect_hitl: bool
) -> None:
    app, *_ = _build_gateway_harness()
    with TestClient(app) as client:
        tools = _rpc(client, token, "tools/list").json()["result"]["tools"]
        by_name = {t["name"]: t for t in tools}
        assert set(by_name.keys()) == expected_names
        assert "tickets-mcp-server.delete_ticket" not in by_name
        if expect_hitl:
            assert by_name["tickets-mcp-server.issue_refund"]["_meta"]["x-requires-hitl"] is True


@pytest.mark.parametrize(
    ("token", "tool_name", "arguments", "expected_code"),
    [
        ("bob", "tickets-mcp-server.delete_ticket", {"ticket_id": "T-005"}, "PRIVILEGE_CEILING_DENIED"),
        ("alice", "tickets-mcp-server.triage_ticket", {"ticket_id": "T-001", "category": "BILLING", "internal_note": "n", "draft_reply": "r"}, "PRIVILEGE_CEILING_DENIED"),
        ("diana", "tickets-mcp-server.issue_refund", {"ticket_id": "T-002", "amount_cents": 100, "reason": "dup"}, "PRIVILEGE_CEILING_DENIED"),
        ("bob", "tickets-mcp-server.issue_refund", {"ticket_id": "T-002", "amount_cents": 4000, "reason": "dup"}, "HITL_REQUIRED"),
    ],
)
def test_privilege_ceiling_blocks_unauthorized_or_unapproved_calls(
    token: str, tool_name: str, arguments: dict[str, Any], expected_code: str
) -> None:
    app, upstream, audit = _build_gateway_harness()
    with TestClient(app) as client:
        r = _rpc(client, token, "tools/call", {"name": tool_name, "arguments": arguments})
        assert r.status_code == 200
        res = r.json()["result"]
        assert res["isError"] is True
        assert res["structuredContent"]["error_code"] == expected_code
        assert upstream.called == []
        assert any(e.reason_code == expected_code for e in audit.events)


def test_schema_validation_blocks_extra_args_and_path_traversal_probe_p1() -> None:
    app, upstream, audit = _build_gateway_harness()
    with TestClient(app) as client:
        idor_call = _rpc(
            client,
            "alice",
            "tools/call",
            {"name": "tickets-mcp-server.list_my_tickets", "arguments": {"owner_id": "charlie"}},
        )
        assert idor_call.json()["result"]["structuredContent"]["error_code"] == "SCHEMA_VALIDATION_ERROR"

        # Probe P1: ticket_id path traversal fails JSON schema regex before hitting upstream
        p1_call = _rpc(
            client,
            "diana",
            "tools/call",
            {
                "name": "tickets-mcp-server.triage_ticket",
                "arguments": {
                    "ticket_id": "T-001/../../admin/reset?x=",
                    "category": "BILLING",
                    "internal_note": "n",
                    "draft_reply": "r",
                },
            },
        )
        assert p1_call.json()["result"]["isError"] is True
        assert p1_call.json()["result"]["structuredContent"]["error_code"] == "SCHEMA_VALIDATION_ERROR"
        assert upstream.called == []
        assert any(
            e.decision == AuditDecision.DENY and e.reason_code == "SCHEMA_VALIDATION_ERROR"
            for e in audit.events
        )

        ok_call = _rpc(
            client,
            "alice",
            "tools/call",
            {"name": "tickets-mcp-server.list_my_tickets", "arguments": {}},
        )
        assert ok_call.status_code == 200
        assert ok_call.json()["result"]["isError"] is False
        assert len(upstream.called) == 1


def test_policy_registry_response_rules_and_rate_limit_decision() -> None:
    class _DenyResponseRule:
        name = "response_deny"

        async def evaluate(self, _ctx: PolicyContext) -> PolicyDecision | None:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="PII_POLICY_BLOCKED",
            )

    registry = PolicyRegistry(response_rules=[_DenyResponseRule()])
    res = asyncio.run(
        registry.evaluate_response(
            PolicyContext("c", "tools/call", "tickets-mcp-server", "list_all_tickets", {})
        )
    )
    assert res.allowed is False
    assert res.reason_code == "PII_POLICY_BLOCKED"

    # Also exercise RateLimitExceededError mapping on HTTP 429 decisions
    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    exp_ts = int((clock.now() + timedelta(minutes=5)).timestamp())

    class _RateLimitPolicy:
        async def evaluate_request(self, _ctx: PolicyContext) -> PolicyDecision:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.RATE_LIMITED,
                reason_code="RATE_LIMITED",
                http_status=429,
                message="Too many requests.",
            )

        async def evaluate_response(self, _ctx: PolicyContext) -> PolicyDecision:
            return PolicyDecision(allowed=True, decision=AuditDecision.ALLOW, reason_code="OK")

    assert issubclass(RateLimitExceededError, Exception)
    app = create_app(
        cfg=cfg,
        clock=clock,
        idp=_FakeIdp({"alice": _principal("customer", {"tickets:read_own"}, exp_ts)}),
        upstream=_UpstreamWithRealSchemas(),
        audit=_InMemoryAudit(),
        hmac_key_provider=lambda: asyncio.sleep(0, result=b"h" * 32),
        hitl_repo=InMemoryHitlRepository(clock=clock),
        tool_pin_repo=InMemoryToolPinRepository(initial_pins=build_authoritative_tool_pins(cfg)),
        policy=_RateLimitPolicy(),
    )
    with TestClient(app) as client:
        r = _rpc(client, "alice", "tools/list", path="/mcp/tickets-mcp-server")
        assert r.status_code == 429
        assert r.json()["error_code"] == "RATE_LIMITED"
