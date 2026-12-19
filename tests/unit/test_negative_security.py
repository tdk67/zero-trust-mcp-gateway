"""T-15 negative suite (unit tier): fail-closed rejections at the mcp-gateway HTTP edge.

Complements test_policy_rules.py (401 missing token, wrong audience, allowlist,
privilege ceiling, schema/IDOR/path-traversal) with expired tokens, unverified email,
unknown tools, FR-9 quota exhaustion through the full app, and upstream outages.
Expiry and quotas are enforced by the request policy chain on ``tools/call``; at the
HTTP edge the real JwtAuthAdapter also rejects expired tokens (test_jwt_auth.py).
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi.testclient import TestClient

from src.mcp_gateway.main import create_app
from src.mcp_gateway.pin_repository import InMemoryToolPinRepository, build_authoritative_tool_pins
from src.mcp_gateway.repository import InMemoryHitlRepository
from src.shared.config import load_config
from src.shared.errors import DependencyUnavailable
from src.mcp_gateway.rules.rate_limit import RateLimiterPort
from src.shared.schemas import ToolDescriptor
from tests.support.clocks import FrozenClock
from tests.support.gateway_harness import (
    FakeIdp,
    InMemoryAudit,
    UpstreamWithRealSchemas,
    make_principal,
    mcp_rpc,
)
from tests.support.rate_limiters import InMemoryRateLimiter, UnlimitedRateLimiter

CFG = load_config(profile="test")
CLOCK_START = datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC)
LIST_MINE = "tickets-mcp-server.list_my_tickets"


class _DownUpstream(UpstreamWithRealSchemas):
    async def list_tools(self, _server_id: str, _bearer_token: str) -> list[ToolDescriptor]:
        raise DependencyUnavailable("tickets-mcp-server down", code="UPSTREAM_UNAVAILABLE")

    async def call_tool(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise DependencyUnavailable("tickets-mcp-server down", code="UPSTREAM_UNAVAILABLE")


def _app(
    *,
    upstream: UpstreamWithRealSchemas | None = None,
    rate_limiter: RateLimiterPort | None = None,
) -> tuple[Any, UpstreamWithRealSchemas, InMemoryAudit]:
    clock = FrozenClock(CLOCK_START)
    live = int((clock.now() + timedelta(minutes=5)).timestamp())
    past = int((clock.now() - timedelta(minutes=5)).timestamp())
    tokens = {
        "alice": make_principal("customer", {"tickets:read_own", "tickets:create"}, live),
        "diana": make_principal("support_agent", {"tickets:read_own", "tickets:read_all"}, live),
        "expired": make_principal("customer", {"tickets:read_own"}, past),
        "unverified": make_principal("customer", {"tickets:read_own"}, live, email_verified=False),
    }
    up = upstream or UpstreamWithRealSchemas()
    audit = InMemoryAudit()
    app = create_app(
        cfg=CFG,
        clock=clock,
        idp=FakeIdp(tokens),
        upstream=up,
        audit=audit,
        hmac_key_provider=lambda: asyncio.sleep(0, result=b"h" * 32),
        hitl_repo=InMemoryHitlRepository(clock=clock),
        tool_pin_repo=InMemoryToolPinRepository(initial_pins=build_authoritative_tool_pins(CFG)),
        rate_limiter=rate_limiter or UnlimitedRateLimiter(),
        unattended_rate_limiter=UnlimitedRateLimiter(),
    )
    return app, up, audit


def test_expired_token_is_401_with_protected_resource_metadata_hint() -> None:
    app, up, _ = _app()
    with TestClient(app) as client:
        r = mcp_rpc(client, "expired", "tools/call", {"name": LIST_MINE, "arguments": {}})
        assert r.status_code == 401
        assert CFG.mcp_gateway.prm_metadata_url in r.headers["WWW-Authenticate"]
        assert up.called == []


def test_unverified_email_is_403() -> None:
    app, up, _ = _app()
    with TestClient(app) as client:
        r = mcp_rpc(client, "unverified", "tools/call", {"name": LIST_MINE, "arguments": {}})
        assert r.status_code == 403
        assert r.json()["error_code"] == "EMAIL_NOT_VERIFIED"
        assert up.called == []


def test_unknown_tool_is_denied_and_never_forwarded() -> None:
    app, up, audit = _app()
    with TestClient(app) as client:
        r = mcp_rpc(client, "alice", "tools/call", {"name": "tickets-mcp-server.drop_tables", "arguments": {}})
        body = r.json()
        denied = r.status_code >= 400 or body["result"]["isError"] is True
        assert denied, body
        assert up.called == []
        assert audit.events and audit.events[-1].decision.value != "ALLOW"


def test_quota_exhaustion_is_429_with_retry_after_and_isolated_per_subject() -> None:
    limiter = InMemoryRateLimiter(count=2, time_window_seconds=60)
    app, _, audit = _app(rate_limiter=limiter)
    with TestClient(app) as client:
        call = {"name": LIST_MINE, "arguments": {}}
        for _ in range(2):
            assert mcp_rpc(client, "alice", "tools/call", call).status_code == 200
        limited = mcp_rpc(client, "alice", "tools/call", call)
        assert limited.status_code == 429
        assert limited.json()["error_code"] == "RATE_LIMITED"
        assert limited.headers["Retry-After"] == "60"
        assert limited.headers["X-Correlation-Id"]
        assert mcp_rpc(client, "diana", "tools/call", call).status_code == 200
    assert any(e.decision.value == "RATE_LIMITED" for e in audit.events)


def test_upstream_outage_fails_closed_503() -> None:
    app, _, _ = _app(upstream=_DownUpstream())
    with TestClient(app) as client:
        r = mcp_rpc(client, "alice", "tools/list")
        assert r.status_code == 503
        assert "tools" not in r.text
