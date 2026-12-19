"""T-14 live compose tests: AT-6a dual-identity audit trace, AT-6b gateway 429, AT-6b-apigw."""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from src.shared.config import AppConfig
from tests.support.oidc_harness import (
    REFRESH_TOKEN_TYPE,
    decode_unverified,
    headless_pkce_login,
    mint_chain,
    token_exchange,
)

LIST_MINE = "tickets-mcp-server.list_my_tickets"


def _mcp_call(app_cfg: AppConfig, base_url: str, tok_a: str, corr_id: str) -> httpx.Response:
    """One MCP ``tools/call`` of list_my_tickets with Token_A (what FR-9 meters)."""
    return httpx.post(
        f"{base_url}/mcp",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": app_cfg.mcp_gateway.protocol_version,
            "Authorization": f"Bearer {tok_a}",
            "X-Correlation-Id": corr_id,
        },
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": LIST_MINE, "arguments": {}}},
        timeout=float(app_cfg.timeouts.http_seconds),
    )


def _apisix_headers(token: str, corr_id: str | None = None) -> dict[str, str]:
    h = {"Authorization": f"Bearer {token}"}
    if corr_id is not None:
        h["X-Correlation-Id"] = corr_id
    return h


def _telemetry(app_cfg: AppConfig, base_url: str, telemetry_tok: str, corr_id: str) -> httpx.Response:
    return httpx.get(
        f"{base_url}/api/v1/telemetry",
        params={"correlation_id": corr_id},
        headers={"Authorization": f"Bearer {telemetry_tok}"},
        timeout=float(app_cfg.timeouts.http_seconds),
    )


# ---------------------------------------------------------------------------
# AT-6a: dual-identity trace through the Telemetry API
# ---------------------------------------------------------------------------


def test_at_6a_telemetry_links_human_and_agent_without_secrets(
    app_cfg: AppConfig,
    client_secrets: dict[str, str],
    mcp_gateway_base_url: str,
    reset_lab: Callable[[], dict[str, Any]],
) -> None:
    """AT-6a: the audit feed for a tool call's correlation id links human sub and agent."""
    reset_lab()
    alice = mint_chain(app_cfg, client_secrets, "alice", op_scope="tickets:read_own", agent_scopes="tickets:read_own")
    corr_id = f"corr-{uuid.uuid4()}"
    assert _mcp_call(app_cfg, mcp_gateway_base_url, alice["tok_a"], corr_id).status_code == 200

    r = _telemetry(app_cfg, mcp_gateway_base_url, alice["telemetry_tok"], corr_id)
    assert r.status_code == 200, r.text
    events = r.json()["events"]
    assert events, f"no audit events for {corr_id}"
    alice_sub = decode_unverified(alice["user_tok"])["sub"]
    for ev in events:
        assert ev["correlation_id"] == corr_id
        assert ev["human_sub"] == alice_sub  # the human is carried across every hop
        assert "args_hmac_sha256" not in ev
    call_ev = next(
        e for e in events if e["source_layer"] == "mcp-gateway" and e["tool_or_route"] == LIST_MINE
    )
    assert call_ev["agent_client_id"] == app_cfg.oidc.client_ids.ai_agent
    summary = call_ev["token_summary"]  # Hop 2 Token_G summary proving zero passthrough
    assert summary["azp"] == app_cfg.oidc.client_ids.mcp_gateway
    assert app_cfg.oidc.client_ids.tickets_mcp_server in summary["aud"]
    assert "tickets:read_own" in summary["scope"]
    feed = json.dumps(events)
    assert "eyJ" not in feed and "access_token" not in feed  # no raw JWTs

    # Customer RBAC: charlie cannot read alice's trace.
    charlie = mint_chain(app_cfg, client_secrets, "charlie", op_scope="tickets:read_own", agent_scopes="tickets:read_own")
    other = _telemetry(app_cfg, mcp_gateway_base_url, charlie["telemetry_tok"], corr_id)
    assert other.status_code == 200 and other.json()["events"] == []
    # Agent tokens are not telemetry tokens.
    assert _telemetry(app_cfg, mcp_gateway_base_url, alice["tok_a"], corr_id).status_code in (401, 403)


# ---------------------------------------------------------------------------
# AT-6b: mcp-gateway 429 isolation (per sub+azp)
# ---------------------------------------------------------------------------


def test_at_6b_mcp_gateway_429_isolation(
    app_cfg: AppConfig,
    client_secrets: dict[str, str],
    mcp_gateway_base_url: str,
    apisix_base_url: str,
    reset_lab: Callable[[], dict[str, Any]],
) -> None:
    """AT-6b: Alice's burst gets 429 + Retry-After; Bob and the manual API stay 200; reset clears."""
    reset_lab()
    quota = app_cfg.rate_limits.mcp_gateway.count
    alice = mint_chain(app_cfg, client_secrets, "alice", op_scope="tickets:read_own", agent_scopes="tickets:read_own")
    bob = mint_chain(app_cfg, client_secrets, "bob", op_scope="tickets:read_own", agent_scopes="tickets:read_own")

    statuses = [
        _mcp_call(app_cfg, mcp_gateway_base_url, alice["tok_a"], f"corr-burst-{i}-{uuid.uuid4()}")
        for i in range(quota + 1)
    ]
    assert [r.status_code for r in statuses[:quota]] == [200] * quota
    limited = statuses[quota]
    assert limited.status_code == 429, limited.text
    assert limited.json()["error_code"] == "RATE_LIMITED"
    assert int(limited.headers["Retry-After"]) >= 1

    assert _mcp_call(app_cfg, mcp_gateway_base_url, bob["tok_a"], f"corr-bob-{uuid.uuid4()}").status_code == 200
    manual = httpx.get(
        f"{apisix_base_url}/api/v1/tickets/mine",
        headers=_apisix_headers(bob["manual_api"]),
        timeout=float(app_cfg.timeouts.http_seconds),
    )
    assert manual.status_code == 200, manual.text

    reset_lab()
    after = _mcp_call(app_cfg, mcp_gateway_base_url, alice["tok_a"], f"corr-fresh-{uuid.uuid4()}")
    assert after.status_code == 200, after.text


# ---------------------------------------------------------------------------
# AT-6b-apigw: APISIX ephemeral-sub rate limiting
# ---------------------------------------------------------------------------


def _get_apisix_rate_limit(app_cfg: AppConfig) -> tuple[int, int]:
    """Return (count, time_window_seconds) for the APISIX rate limit."""
    rl = app_cfg.rate_limits.apisix
    return rl.count, rl.time_window_seconds


def test_at_6b_apigw_ephemeral_sub_ratelimit(
    app_cfg: AppConfig,
    client_secrets: dict[str, str],
    apisix_base_url: str,
    kc_admin: Any,
    reset_lab: Callable[[], dict[str, Any]],
) -> None:
    """AT-6b-apigw: Ephemeral-sub throttling on apisix (20/60s per sub:azp);
    429 across 21st request; group tickets-api.
    """
    reset_lab()

    apisix_count, apisix_window = _get_apisix_rate_limit(app_cfg)
    burst_count = apisix_count + 2  # Exceed quota to verify 429

    # Create an ephemeral user to avoid collisions with other tests
    ephem_username, ephem_uid = kc_admin.create_ephemeral_user(
        "rl-ephem", client_secrets["user_password"], role="customer"
    )

    try:
        # Get a user token via headless PKCE login
        web_app_secret = client_secrets[app_cfg.oidc.client_ids.web_app]
        user_tok_resp = headless_pkce_login(
            app_cfg,
            web_app_secret,
            ephem_username,
            client_secrets["user_password"],
            scope="openid aud-web-app",
        )
        user_tok = user_tok_resp["access_token"]

        # Exchange for tickets-api token
        api_tok_resp = token_exchange(
            app_cfg,
            app_cfg.oidc.client_ids.web_app,
            web_app_secret,
            user_tok,
            app_cfg.oidc.client_ids.tickets_api,
            f"aud-{app_cfg.oidc.client_ids.tickets_api} tickets:read_own",
            REFRESH_TOKEN_TYPE,
        )
        assert api_tok_resp.status_code == 200, (
            f"API token exchange failed: {api_tok_resp.text}"
        )
        api_tok = api_tok_resp.json()["access_token"]

        timeout = float(app_cfg.timeouts.http_seconds)

        # Rapidly fire GET /api/v1/tickets/mine through APISIX
        apisix_429_seen = False
        apisix_200_count = 0
        for i in range(burst_count):
            corr_id = f"corr-apigw-{uuid.uuid4()}"
            r = httpx.get(
                f"{apisix_base_url}/api/v1/tickets/mine",
                headers=_apisix_headers(api_tok, corr_id),
                timeout=timeout,
            )
            if r.status_code in (429, 402):
                apisix_429_seen = True
            elif r.status_code == 200:
                apisix_200_count += 1
            else:
                pytest.fail(
                    f"Unexpected status {r.status_code} at request {i}: {r.text[:200]}"
                )

        assert apisix_429_seen, (
            f"APISIX did not return 429/402 after {burst_count} requests "
            f"(count={apisix_count}, got {apisix_200_count} OK)"
        )
        assert (
            apisix_200_count <= apisix_count
        ), f"Got {apisix_200_count} OK but APISIX limit is {apisix_count}"
    finally:
        # Clean up ephemeral user
        kc_admin.delete_user(ephem_uid)