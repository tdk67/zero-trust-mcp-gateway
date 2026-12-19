"""T-15 NFR checks runnable in-process (unit tier).

The live-stack measurements (cold boot <= 120 s, 3 consecutive same-stack runs, live
UI refresh) stay in the compose integration suite; these tests pin the budgets that
can be measured without containers:

- NFR-3: steady-state gateway ``tools/call`` p95 <= 100 ms; response scan of a full page
  within ``response_scan_timeout_seconds``.
- NFR-4: config fails fast on invalid input; ``secret_scan`` finds 0 hits.
- NFR-6: reset budget <= 2 s.
"""

from __future__ import annotations

import asyncio
import json
import statistics
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from scripts.secret_scan import scan_repository
from src.mcp_gateway.main import create_app
from src.mcp_gateway.pin_repository import InMemoryToolPinRepository, build_authoritative_tool_pins
from src.mcp_gateway.repository import InMemoryHitlRepository
from src.mcp_gateway.rules.response_scan import ResponseScanRule
from src.shared.config import load_config
from src.shared.ports import PolicyContext
from tests.support.clocks import FrozenClock
from tests.support.gateway_harness import (
    FakeIdp,
    InMemoryAudit,
    UpstreamWithRealSchemas,
    make_principal,
    mcp_rpc,
)
from tests.support.rate_limiters import UnlimitedRateLimiter

CFG = load_config(profile="test")
STEADY_STATE_P95_MS = 100.0  # DESIGN §2.4 / NFR-3
RESET_BUDGET_SECONDS = 2  # NFR-6


def test_nfr3_steady_state_gateway_tool_call_p95() -> None:
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    exp = int((clock.now() + timedelta(minutes=5)).timestamp())
    app = create_app(
        cfg=CFG,
        clock=clock,
        idp=FakeIdp({"alice": make_principal("customer", {"tickets:read_own"}, exp)}),
        upstream=UpstreamWithRealSchemas(),
        audit=InMemoryAudit(),
        hmac_key_provider=lambda: asyncio.sleep(0, result=b"h" * 32),
        hitl_repo=InMemoryHitlRepository(clock=clock),
        tool_pin_repo=InMemoryToolPinRepository(initial_pins=build_authoritative_tool_pins(CFG)),
        rate_limiter=UnlimitedRateLimiter(),
        unattended_rate_limiter=UnlimitedRateLimiter(),
    )
    call = {"name": "tickets-mcp-server.list_my_tickets", "arguments": {}}
    samples: list[float] = []
    with TestClient(app) as client:
        for _ in range(5):  # warm-up: descriptor cache, token cache
            assert mcp_rpc(client, "alice", "tools/call", call).status_code == 200
        for _ in range(40):
            started = time.perf_counter()
            assert mcp_rpc(client, "alice", "tools/call", call).status_code == 200
            samples.append((time.perf_counter() - started) * 1000)
    p95 = statistics.quantiles(samples, n=20)[-1]
    assert p95 <= STEADY_STATE_P95_MS, f"gateway p95 {p95:.1f} ms > {STEADY_STATE_P95_MS} ms"


def test_nfr3_response_scan_of_full_default_page_within_budget() -> None:
    rule = ResponseScanRule(CFG)
    ticket = {
        "ticket_id": "T-001",
        "subject": "Card 4111 1111 1111 1111",
        "body": ("Mail me at user@example.com, SSN 123-45-6789. " * 90)[:4000],
    }
    page = {"tickets": [dict(ticket) for _ in range(CFG.tickets.default_page_size)]}
    raw = {
        "content": [{"type": "text", "text": json.dumps(page)}],
        "structuredContent": page,
        "isError": False,
    }
    ctx = PolicyContext(
        correlation_id="corr-scan",
        method="tools/call",
        server_id="tickets-mcp-server",
        tool_name="list_my_tickets",
        arguments={},
        raw_result=raw,
    )

    async def _scan() -> float:
        started = time.perf_counter()
        decision = await rule.evaluate(ctx)
        assert decision is None or decision.allowed, decision
        return time.perf_counter() - started

    try:
        elapsed = asyncio.run(_scan())
    finally:
        asyncio.run(rule.aclose())
    assert elapsed < CFG.mcp_gateway.response_scan_timeout_seconds


def test_nfr4_config_fails_fast_on_missing_section(tmp_path: Path) -> None:
    raw = json.loads((Path(__file__).resolve().parents[2] / "config.json").read_text(encoding="utf-8"))
    del raw["llm"]["system_prompt"]
    bad = tmp_path / "config.json"
    bad.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(ValidationError) as exc:
        load_config(config_path=bad)
    assert "system_prompt" in str(exc.value)


def test_nfr4_repository_secret_scan_is_clean() -> None:
    assert scan_repository() == []


def test_nfr6_reset_budget_configured() -> None:
    assert CFG.timeouts.reset_budget_seconds <= RESET_BUDGET_SECONDS
