"""Unit tests for T-18a: UnattendedCeilingRule per-action allowlist, introspection, and rate limit."""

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


class _FakeActionResolver:
    def __init__(self, action: str | None | Exception) -> None:
        self._action = action
        self.calls: list[tuple[str, str | None, str]] = []

    async def resolve_action(
        self, *, grant_id: str, schedule_id: str | None, offline_sid: str
    ) -> str | None:
        self.calls.append((grant_id, schedule_id, offline_sid))
        if isinstance(self._action, Exception):
            raise self._action
        return self._action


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


def _principal(azp: str, sub: str = "diana-sub", sid: str = "sid-off-1") -> VerifiedPrincipal:
    return VerifiedPrincipal(
        sub=sub,
        azp=azp,
        aud=[CFG.oidc.client_ids.mcp_gateway],
        sid=sid,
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
    grant_id: str | None = "gr-1",
    schedule_id: str | None = "sch-1",
    claimed_action: str | None = None,
) -> PolicyContext:
    meta: dict[str, Any] = {}
    if bearer_token is not None:
        meta["bearer_token"] = bearer_token
    mcp_meta: dict[str, Any] = {}
    if grant_id is not None:
        mcp_meta["grant_id"] = grant_id
    if schedule_id is not None:
        mcp_meta["schedule_id"] = schedule_id
    if claimed_action is not None:
        mcp_meta["action"] = claimed_action
    meta["mcp_meta"] = mcp_meta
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
    resolver = _FakeActionResolver(RuntimeError("must not be called"))
    rule = UnattendedCeilingRule(cfg=CFG, introspector=introspector, action_resolver=resolver)

    decision = asyncio.run(rule.evaluate(_ctx(azp=AI_AGENT_AZP, tool_name="create_ticket")))
    assert decision is None
    assert introspector.calls == []
    assert resolver.calls == []


def test_inactive_token_denied_with_grant_revoked() -> None:
    introspector = _FakeIntrospector({"active": False})
    resolver = _FakeActionResolver("triage_new_open_tickets")
    rule = UnattendedCeilingRule(cfg=CFG, introspector=introspector, action_resolver=resolver)

    decision = asyncio.run(rule.evaluate(_ctx(azp=SCHEDULER_AZP, bearer_token="revoked-tok")))
    assert decision is not None
    assert decision.allowed is False
    assert decision.decision == AuditDecision.DENY
    assert decision.reason_code == "GRANT_REVOKED"
    assert decision.http_status == 401
    assert introspector.calls == ["revoked-tok"]


def test_missing_bearer_token_fails_closed_grant_revoked() -> None:
    introspector = _FakeIntrospector({"active": True})
    resolver = _FakeActionResolver("triage_new_open_tickets")
    rule = UnattendedCeilingRule(cfg=CFG, introspector=introspector, action_resolver=resolver)

    decision = asyncio.run(rule.evaluate(_ctx(azp=SCHEDULER_AZP, bearer_token=None)))
    assert decision is not None
    assert decision.allowed is False
    assert decision.reason_code == "GRANT_REVOKED"
    assert decision.http_status == 401
    assert introspector.calls == []


def test_introspection_error_fails_closed_503_grant_revoked() -> None:
    introspector = _FakeIntrospector(IdpUnavailable("timeout contacting keycloak"))
    resolver = _FakeActionResolver("triage_new_open_tickets")
    rule = UnattendedCeilingRule(cfg=CFG, introspector=introspector, action_resolver=resolver)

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
    resolver = _FakeActionResolver("propose_billing_refunds")
    rule = UnattendedCeilingRule(cfg=CFG, introspector=introspector, action_resolver=resolver)

    decision = asyncio.run(rule.evaluate(_ctx(azp=SCHEDULER_AZP, tool_name=tool_name)))
    assert decision is not None
    assert decision.allowed is False
    assert decision.decision == AuditDecision.DENY
    assert decision.reason_code == "UNATTENDED_TOOL_DENIED"
    assert decision.http_status == 403


def test_triage_grant_denied_issue_refund_and_spoofed_action_rejected() -> None:
    introspector = _FakeIntrospector({"active": True})
    resolver = _FakeActionResolver("triage_new_open_tickets")
    rule = UnattendedCeilingRule(cfg=CFG, introspector=introspector, action_resolver=resolver)

    # Triage grant cannot call issue_refund even though another action allows it.
    denied = asyncio.run(
        rule.evaluate(
            _ctx(
                azp=SCHEDULER_AZP,
                tool_name="tickets-mcp-server.issue_refund",
                claimed_action="triage_new_open_tickets",
            )
        )
    )
    assert denied is not None
    assert denied.allowed is False
    assert denied.reason_code == "UNATTENDED_TOOL_DENIED"
    assert denied.http_status == 403
    assert denied.details["action"] == "triage_new_open_tickets"

    # Spoofed _meta.action claiming propose_billing_refunds is rejected.
    spoofed = asyncio.run(
        rule.evaluate(
            _ctx(
                azp=SCHEDULER_AZP,
                tool_name="tickets-mcp-server.issue_refund",
                claimed_action="propose_billing_refunds",
            )
        )
    )
    assert spoofed is not None
    assert spoofed.allowed is False
    assert spoofed.reason_code == "UNATTENDED_TOOL_DENIED"
    assert spoofed.http_status == 403


def test_refund_grant_allows_issue_refund_through_to_hitl_rule() -> None:
    introspector = _FakeIntrospector({"active": True})
    resolver = _FakeActionResolver("propose_billing_refunds")
    rule = UnattendedCeilingRule(cfg=CFG, introspector=introspector, action_resolver=resolver)

    decision = asyncio.run(
        rule.evaluate(
            _ctx(
                azp=SCHEDULER_AZP,
                tool_name="tickets-mcp-server.issue_refund",
                claimed_action="propose_billing_refunds",
            )
        )
    )
    assert decision is None
    assert resolver.calls == [("gr-1", "sch-1", "sid-off-1")]


def test_missing_grant_id_or_resolver_error_fails_closed() -> None:
    introspector = _FakeIntrospector({"active": True})
    rule_no_resolver = UnattendedCeilingRule(
        cfg=CFG, introspector=introspector, action_resolver=None
    )
    d_unconf = asyncio.run(rule_no_resolver.evaluate(_ctx(azp=SCHEDULER_AZP)))
    assert d_unconf is not None and d_unconf.http_status == 503

    rule_err = UnattendedCeilingRule(
        cfg=CFG,
        introspector=introspector,
        action_resolver=_FakeActionResolver(RuntimeError("scheduler down")),
    )
    d_err = asyncio.run(rule_err.evaluate(_ctx(azp=SCHEDULER_AZP)))
    assert d_err is not None and d_err.http_status == 503

    rule_ok = UnattendedCeilingRule(
        cfg=CFG,
        introspector=introspector,
        action_resolver=_FakeActionResolver("triage_new_open_tickets"),
    )
    d_no_grant = asyncio.run(rule_ok.evaluate(_ctx(azp=SCHEDULER_AZP, grant_id=None)))
    assert d_no_grant is not None and d_no_grant.http_status == 403


def test_unknown_non_allowlisted_tool_denied() -> None:
    introspector = _FakeIntrospector({"active": True})
    resolver = _FakeActionResolver("triage_new_open_tickets")
    rule = UnattendedCeilingRule(cfg=CFG, introspector=introspector, action_resolver=resolver)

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
    resolver = _FakeActionResolver("triage_new_open_tickets")
    rule = UnattendedCeilingRule(cfg=CFG, introspector=introspector, action_resolver=resolver)

    decision = asyncio.run(rule.evaluate(_ctx(azp=SCHEDULER_AZP, tool_name=tool_name)))
    assert decision is None


def test_unattended_rate_limiter_isolated_from_interactive_bucket() -> None:
    clock = FrozenClock(datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC))
    pool = _FakeRateLimitPool()
    interactive = RateLimiter(pool=pool, clock=clock, count=10, time_window_seconds=60)  # type: ignore[arg-type]
    unattended = RateLimiter(pool=pool, clock=clock, count=2, time_window_seconds=60)  # type: ignore[arg-type]
    rule = RateLimitRule(
        limiter=interactive,
        unattended_limiter=unattended,
        unattended_azp=SCHEDULER_AZP,
    )

    assert asyncio.run(rule.evaluate(_ctx(azp=SCHEDULER_AZP))) is None
    assert asyncio.run(rule.evaluate(_ctx(azp=SCHEDULER_AZP))) is None
    blocked = asyncio.run(rule.evaluate(_ctx(azp=SCHEDULER_AZP)))
    assert blocked is not None
    assert blocked.http_status == 429
    assert blocked.reason_code == "RATE_LIMITED"
    assert asyncio.run(rule.evaluate(_ctx(azp=AI_AGENT_AZP))) is None


def test_http_token_introspector_posts_rfc7662_form() -> None:
    captured: dict[str, Any] = {}

    def _handler(req: httpx.Request) -> httpx.Response:
        captured["url"] = str(req.url)
        captured["body"] = req.content.decode("utf-8")
        return httpx.Response(200, content=json.dumps({"active": True}))

    async def _run() -> dict[str, Any]:
        async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
            intro = HttpTokenIntrospector.from_config(
                CFG,
                client_id=CFG.oidc.client_ids.mcp_gateway,
                client_secret="s3cr3t",
                client=client,
            )
            return await intro.introspect_token("tok-xyz")

    res = asyncio.run(_run())
    assert res == {"active": True}
    assert captured["url"].endswith("/protocol/openid-connect/token/introspect")
    assert "token=tok-xyz" in captured["body"]
    assert "client_id=mcp-gateway" in captured["body"]
