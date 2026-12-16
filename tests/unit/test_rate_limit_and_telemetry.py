"""Unit tests for T-12: fixed-window rate limiter and the gateway telemetry API.

Verifies:
  1. The PostgreSQL-backed limiter keyed on ``(human_sub, agent_client_id)`` returns
     ``429`` (RATE_LIMITED, ceil Retry-After) after the quota and resets per window.
  2. ``GET /api/v1/telemetry`` enforces aud/azp/scope (DESIGN §3.5), applies RBAC from
     ``mcp_gateway.telemetry_see_all_roles`` and returns audit events without arg HMACs.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.mcp_gateway.rules.rate_limit import RateLimiter, RateLimitRule
from src.mcp_gateway.telemetry_routes import TelemetryService, build_telemetry_router
from src.shared.config import load_config
from src.shared.errors import AudienceMismatch, ForbiddenError
from src.shared.ports import PolicyContext
from src.shared.schemas import AuditDecision, AuditEventRecord, TokenSummary, VerifiedPrincipal
from src.shared.service_runtime import register_service_error_handler
from tests.support.clocks import FrozenClock

CFG = load_config(profile="test")
TELEMETRY_AUD = CFG.oidc.client_ids.mcp_gateway_telemetry
WEB_APP = CFG.oidc.client_ids.web_app
SCOPE = CFG.mcp_gateway.telemetry_scope


class _FakeRateLimitPool:
    """In-memory DB double emulating the atomic upsert + RETURNING counter."""

    def __init__(self) -> None:
        self.counters: dict[tuple[str, str, datetime], int] = {}

    async def fetchrow(self, query: str, *args: Any, **_kw: Any) -> dict[str, Any] | None:
        assert "ON CONFLICT" in query and "RETURNING request_count" in query
        human_sub, agent_client_id, window_start = args[0], args[1], args[2]
        key = (human_sub, agent_client_id, window_start)
        current = self.counters.get(key, 0)
        self.counters[key] = current + 1
        return {"request_count": self.counters[key]}

    async def execute(self, _query: str, *_args: Any, **_kw: Any) -> str:
        return "DELETE 0"


def _principal(sub: str = "alice-sub") -> VerifiedPrincipal:
    return VerifiedPrincipal(
        sub=sub,
        azp="ai-agent",
        aud=[TELEMETRY_AUD],
        email="alice@support.local",
        email_verified=True,
        roles=frozenset({"support_manager"}),
        scopes=frozenset({"audit:read"}),
        effective_permissions=frozenset({"audit:read"}),
        exp=int(datetime(2026, 12, 12, 12, 30, 0, tzinfo=UTC).timestamp()),
    )


def test_rate_limiter_fixed_window_and_429_after_quota() -> None:
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    pool = _FakeRateLimitPool()
    limiter = RateLimiter(pool=pool, clock=clock, count=3, time_window_seconds=60)

    async def _run() -> None:
        for i in range(3):
            check = await limiter.check(human_sub="alice-sub", agent_client_id="ai-agent")
            assert check.allowed is True
            assert check.request_count == i + 1

        denied = await limiter.check(human_sub="alice-sub", agent_client_id="ai-agent")
        assert denied.allowed is False
        assert denied.request_count == 4
        assert 0 < denied.retry_after_seconds <= 60

        rule = RateLimitRule(limiter=limiter)
        ctx = PolicyContext(
            correlation_id="corr-1",
            method="tools/call",
            server_id="tickets-mcp-server",
            tool_name="list_my_tickets",
            arguments={},
            principal=_principal(),
        )
        decision = await rule.evaluate(ctx)
        assert decision is not None
        assert decision.allowed is False
        assert decision.decision == AuditDecision.RATE_LIMITED
        assert decision.http_status == 429
        assert decision.reason_code == "RATE_LIMITED"
        assert decision.details["retry_after_seconds"] == denied.retry_after_seconds

        other = await limiter.check(human_sub="bob-sub", agent_client_id="ai-agent")
        assert other.allowed is True
        assert other.request_count == 1

        clock.advance(61)
        fresh = await limiter.check(human_sub="alice-sub", agent_client_id="ai-agent")
        assert fresh.allowed is True
        assert fresh.request_count == 1

    asyncio.run(_run())


def test_rate_limiter_validates_configuration() -> None:
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    pool = _FakeRateLimitPool()
    with pytest.raises(ValueError):
        RateLimiter(pool=pool, clock=clock, count=0, time_window_seconds=60)
    with pytest.raises(ValueError):
        RateLimiter(pool=pool, clock=clock, count=3, time_window_seconds=0)


class _Idp:
    """Verifies only tokens it knows, enforcing the expected audience like JwtAuthAdapter."""

    def __init__(self, tokens: dict[str, VerifiedPrincipal]) -> None:
        self._tokens = tokens

    async def verify_access_token(self, token: str, expected_audience: str) -> VerifiedPrincipal:
        principal = self._tokens[token]
        if expected_audience not in principal.aud:
            raise AudienceMismatch("audience mismatch")
        return principal


class _Audit:
    def __init__(self, events: list[AuditEventRecord]) -> None:
        self._events = events
        self.queries: list[tuple[int, str | None, str | None]] = []

    async def current_lab_run_id(self) -> int:
        return 7

    async def query_events(
        self, lab_run_id: int, correlation_id: str | None = None, human_sub: str | None = None
    ) -> list[AuditEventRecord]:
        self.queries.append((lab_run_id, correlation_id, human_sub))
        return [
            e
            for e in self._events
            if (correlation_id is None or e.correlation_id == correlation_id)
            and (human_sub is None or e.human_sub == human_sub)
        ]


def _user(sub: str, role: str, *, azp: str = WEB_APP, scopes: frozenset[str] = frozenset({SCOPE})) -> VerifiedPrincipal:
    return VerifiedPrincipal(
        sub=sub,
        azp=azp,
        aud=[TELEMETRY_AUD],
        sid=f"sid-{sub}",
        email=f"{sub}@support.local",
        email_verified=True,
        roles=frozenset({role}),
        scopes=scopes,
        effective_permissions=scopes,
        exp=1900000000,
    )


def _event(human_sub: str, corr: str) -> AuditEventRecord:
    return AuditEventRecord(
        event_id=f"evt-{human_sub}-{corr}",
        lab_run_id=7,
        correlation_id=corr,
        timestamp_utc=datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC),
        human_sub=human_sub,
        agent_client_id="ai-agent",
        source_layer="mcp-gateway",
        server_id="tickets-mcp-server",
        tool_or_route="tickets-mcp-server.list_my_tickets",
        args_hmac_sha256="hmac:deadbeef",
        token_summary=TokenSummary(azp="mcp-gateway", aud=["tickets-mcp-server"], scope="tickets:read_own", exp=1900000000),
        decision=AuditDecision.ALLOW,
        reason_code="ALLOW",
        latency_ms=3,
    )


TOKENS = {
    "alice": _user("alice", "customer"),
    "diana": _user("diana", "support_agent"),
    "agent-token": _user("alice", "customer", azp="ai-agent"),
    "no-scope": _user("alice", "customer", scopes=frozenset()),
}
EVENTS = [_event("alice", "corr-a"), _event("charlie", "corr-c")]


def _service(audit: _Audit) -> TelemetryService:
    return TelemetryService(
        idp=_Idp(TOKENS),
        audit=audit,
        telemetry_audience=TELEMETRY_AUD,
        web_app_azp=WEB_APP,
        see_all_roles=frozenset(CFG.mcp_gateway.telemetry_see_all_roles),
        host_scope=SCOPE,
    )


def test_telemetry_rbac_customer_sees_own_staff_sees_all() -> None:
    audit = _Audit(EVENTS)
    svc = _service(audit)
    own = asyncio.run(svc.list_events(bearer_token="alice"))
    assert {e["human_sub"] for e in own} == {"alice"}
    assert audit.queries[-1] == (7, None, "alice")
    everything = asyncio.run(svc.list_events(bearer_token="diana"))
    assert {e["human_sub"] for e in everything} == {"alice", "charlie"}
    filtered = asyncio.run(svc.list_events(bearer_token="diana", correlation_id="corr-c"))
    assert [e["correlation_id"] for e in filtered] == ["corr-c"]


def test_telemetry_events_carry_token_summary_but_no_hmac_or_epoch() -> None:
    events = asyncio.run(_service(_Audit(EVENTS)).list_events(bearer_token="alice"))
    assert events[0]["token_summary"]["aud"] == ["tickets-mcp-server"]
    assert events[0]["decision"] == "ALLOW"
    assert "args_hmac_sha256" not in events[0] and "lab_run_id" not in events[0]


@pytest.mark.parametrize(
    ("token", "code"),
    [("agent-token", "TELEMETRY_AZP_MISMATCH"), ("no-scope", "TELEMETRY_SCOPE_MISSING")],
)
def test_telemetry_rejects_wrong_azp_and_missing_scope(token: str, code: str) -> None:
    with pytest.raises(ForbiddenError) as exc:
        asyncio.run(_service(_Audit(EVENTS)).list_events(bearer_token=token))
    assert exc.value.code == code


def test_telemetry_router_auth_validation_and_shape() -> None:
    app = FastAPI()
    register_service_error_handler(app)
    app.include_router(build_telemetry_router(get_service=lambda: _service(_Audit(EVENTS))))
    with TestClient(app) as client:
        ok = client.get(
            "/api/v1/telemetry?correlation_id=corr-a",
            headers={"Authorization": "Bearer alice", "X-Correlation-Id": "corr-abc"},
        )
        assert ok.status_code == 200
        assert ok.headers["X-Correlation-Id"] == "corr-abc"
        assert [e["event_id"] for e in ok.json()["events"]] == ["evt-alice-corr-a"]
        assert client.get("/api/v1/telemetry").status_code == 401
        bad = client.get(
            "/api/v1/telemetry?correlation_id=bad%20id", headers={"Authorization": "Bearer alice"}
        )
        assert bad.status_code == 400
