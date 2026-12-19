"""Unit tests for T-18a: UnattendedCeilingRule, HttpTokenIntrospector, and unattended rate limit."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest

from src.mcp_gateway.rules.rate_limit import RateLimiter, RateLimitRule
from src.mcp_gateway.rules.unattended_ceiling import UnattendedCeilingRule
from src.shared.config import load_config
from src.shared.errors import IdpUnavailable
from src.shared.jwt_auth import HttpTokenIntrospector
from src.shared.ports import PolicyContext
from src.shared.schemas import AuditDecision, VerifiedPrincipal
from tests.support.clocks import FrozenClock

CFG = load_config(profile="test")
SCHEDULER_AZP = CFG.oidc.client_ids.agent_scheduler
AI_AGENT_AZP = CFG.oidc.client_ids.ai_agent


class _FakeIntrospector:
    def __init__(self, response: dict[str, Any] | Exception) -> None:
        self._response = response
        self.calls: list[str] = []

    async def introspect_token(self, token: str) -> dict[str, Any]:
        self.calls.append(token)
        if isinstance(self._response, Exception):
            raise self._response
        return self._response


class _FakeRateLimitPool:
    def __init__(self) -> None:
        self.counters: dict[tuple[str, str, datetime], int] = {}

    async def fetchrow(self, _query: str, *args: Any, **_kw: Any) -> dict[str, Any]:
        human_sub, agent_client_id, window_start = args[0], args[1], args[2]
        key = (human_sub, agent_client_id, window_start)
        current = self.counters.get(key, 0)
        self.counters[key] = current + 1
        return {"request_count": self.counters[key]}

    async def execute(self, _query: str, *_args: Any, **_kw: Any) -> str:
        return "DELETE 0"


def _principal(azp: str, sub: str = "diana-sub") -> VerifiedPrincipal:
    return VerifiedPrincipal(
        sub=sub,
        azp=azp,
        aud=[CFG.oidc.client_ids.mcp_gateway],
        email="diana@support.local",
        email_verified=True,
        roles=frozenset({"support_manager"}),
        scopes=frozenset({"tickets:read_own", "tickets:read_all", "tickets:triage"}),
        effective_permissions=frozenset({"tickets:read_own", "tickets:read_all", "tickets:triage"}),
        exp=int(datetime(2026, 12, 19, 12, 30, 0, tzinfo=UTC).timestamp()),
    )


def _ctx(
    *,
    azp: str,
    tool_name: str | None = "list_all_tickets",
    method: str = "tools/call",
    bearer_token: str | None = "tok-123",
) -> PolicyContext:
    meta: dict[str, Any] = {}
    if bearer_token is not None:
        meta["bearer_token"] = bearer_token
    return PolicyContext(
        correlation_id="corr-t18a",
        method=method,
        server_id="tickets-mcp-server",
        tool_name=tool_name,
        arguments={},
        principal=_principal(azp),
        metadata=meta,
    )


def test_interactive_caller_bypassed_without_introspection() -> None:
    introspector = _FakeIntrospector(RuntimeError("must not be called"))
    rule = UnattendedCeilingRule(cfg=CFG, introspector=introspector)

    decision = asyncio.run(rule.evaluate(_ctx(azp=AI_AGENT_AZP, tool_name="create_ticket")))
    assert decision is None
    assert introspector.calls == []


def test_inactive_token_denied_with_grant_revoked() -> None:
    introspector = _FakeIntrospector({"active": False})
    rule = UnattendedCeilingRule(cfg=CFG, introspector=introspector)

    decision = asyncio.run(rule.evaluate(_ctx(azp=SCHEDULER_AZP, bearer_token="revoked-tok")))
    assert decision is not None
    assert decision.allowed is False
    assert decision.decision == AuditDecision.DENY
    assert decision.reason_code == "GRANT_REVOKED"
    assert decision.http_status == 401
    assert introspector.calls == ["revoked-tok"]


def test_missing_bearer_token_fails_closed_grant_revoked() -> None:
    introspector = _FakeIntrospector({"active": True})
    rule = UnattendedCeilingRule(cfg=CFG, introspector=introspector)

    decision = asyncio.run(rule.evaluate(_ctx(azp=SCHEDULER_AZP, bearer_token=None)))
    assert decision is not None
    assert decision.allowed is False
    assert decision.reason_code == "GRANT_REVOKED"
    assert decision.http_status == 401
    assert introspector.calls == []


def test_introspection_error_fails_closed_503_grant_revoked() -> None:
    introspector = _FakeIntrospector(IdpUnavailable("timeout contacting keycloak"))
    rule = UnattendedCeilingRule(cfg=CFG, introspector=introspector)

    decision = asyncio.run(rule.evaluate(_ctx(azp=SCHEDULER_AZP)))
    assert decision is not None
    assert decision.allowed is False
    assert decision.decision == AuditDecision.DENY
    assert decision.reason_code == "GRANT_REVOKED"
    assert decision.http_status == 503


@pytest.mark.parametrize(
    "tool_name",
    [
        "create_ticket",
        "delete_ticket",
        "tickets-mcp-server.create_ticket",
        "tickets-mcp-server.delete_ticket",
    ],
)
def test_create_and_delete_always_denied_raw_and_namespaced(tool_name: str) -> None:
    introspector = _FakeIntrospector({"active": True})
    rule = UnattendedCeilingRule(cfg=CFG, introspector=introspector)

    decision = asyncio.run(rule.evaluate(_ctx(azp=SCHEDULER_AZP, tool_name=tool_name)))
    assert decision is not None
    assert decision.allowed is False
    assert decision.decision == AuditDecision.DENY
    assert decision.reason_code == "UNATTENDED_TOOL_DENIED"
    assert decision.http_status == 403


def test_unknown_non_allowlisted_tool_denied() -> None:
    introspector = _FakeIntrospector({"active": True})
    rule = UnattendedCeilingRule(cfg=CFG, introspector=introspector)

    decision = asyncio.run(rule.evaluate(_ctx(azp=SCHEDULER_AZP, tool_name="reset_database")))
    assert decision is not None
    assert decision.allowed is False
    assert decision.reason_code == "UNATTENDED_TOOL_DENIED"
    assert decision.http_status == 403


@pytest.mark.parametrize(
    "tool_name",
    [
        "list_my_tickets",
        "list_all_tickets",
        "get_ticket",
        "triage_ticket",
        "tickets-mcp-server.triage_ticket",
    ],
)
def test_allowlisted_read_and_triage_tools_allowed(tool_name: str) -> None:
    introspector = _FakeIntrospector({"active": True})
    rule = UnattendedCeilingRule(cfg=CFG, introspector=introspector)

    decision = asyncio.run(rule.evaluate(_ctx(azp=SCHEDULER_AZP, tool_name=tool_name)))
    assert decision is None
    assert introspector.calls == ["tok-123"]


def test_issue_refund_allowed_through_ceiling_for_hitl() -> None:
    introspector = _FakeIntrospector({"active": True})
    rule = UnattendedCeilingRule(cfg=CFG, introspector=introspector)

    decision = asyncio.run(rule.evaluate(_ctx(azp=SCHEDULER_AZP, tool_name="issue_refund")))
    assert decision is None
    assert introspector.calls == ["tok-123"]


def test_rate_limit_rule_uses_unattended_bucket_for_scheduler() -> None:
    clock = FrozenClock(datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC))
    pool = _FakeRateLimitPool()
    interactive_limiter = RateLimiter(pool=pool, clock=clock, count=4, time_window_seconds=60)
    unattended_limiter = RateLimiter(pool=pool, clock=clock, count=2, time_window_seconds=60)
    rule = RateLimitRule(
        limiter=interactive_limiter,
        unattended_limiter=unattended_limiter,
        unattended_azp=SCHEDULER_AZP,
    )

    async def _run() -> None:
        # Scheduler uses unattended limit (2): first 2 allowed, 3rd denied with quota=2.
        assert await rule.evaluate(_ctx(azp=SCHEDULER_AZP)) is None
        assert await rule.evaluate(_ctx(azp=SCHEDULER_AZP)) is None
        sched_denied = await rule.evaluate(_ctx(azp=SCHEDULER_AZP))
        assert sched_denied is not None
        assert sched_denied.http_status == 429
        assert sched_denied.reason_code == "RATE_LIMITED"
        assert sched_denied.details["quota"] == 2

        # Interactive ai-agent uses its separate bucket and limit (4).
        for _ in range(4):
            assert await rule.evaluate(_ctx(azp=AI_AGENT_AZP)) is None
        agent_denied = await rule.evaluate(_ctx(azp=AI_AGENT_AZP))
        assert agent_denied is not None
        assert agent_denied.http_status == 429
        assert agent_denied.details["quota"] == 4

    asyncio.run(_run())


def test_http_token_introspector_posts_rfc7662_form() -> None:
    seen: list[tuple[str, str]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        seen.append((str(request.url), request.content.decode("utf-8")))
        return httpx.Response(200, text=json.dumps({"active": True, "sub": "diana-sub"}))

    async def _run() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
            introspector = HttpTokenIntrospector.from_config(
                CFG,
                client_id="mcp-gateway",
                client_secret="test-secret",
                client=client,
            )
            body = await introspector.introspect_token("opaque-tok")
            assert body == {"active": True, "sub": "diana-sub"}

    asyncio.run(_run())
    assert len(seen) == 1
    url, form = seen[0]
    assert url.endswith("/protocol/openid-connect/token/introspect")
    assert "client_id=mcp-gateway" in form
    assert "client_secret=test-secret" in form
    assert "token=opaque-tok" in form
