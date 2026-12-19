"""T-08a Integration Tests: AT-2.1..AT-2.4 Zero Token Passthrough & Audience Binding."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from pathlib import Path

import httpx
import pytest

from src.shared.audit_client import AsyncpgAuditPool, AuditClient
from src.shared.config import AppConfig
from src.shared.openbao_client import OpenBaoClient
from src.shared.schemas import AuditEventRecord
from tests.support.oidc_harness import REFRESH_TOKEN_TYPE, mint_chain, token_exchange

pytestmark = pytest.mark.integration

# T-17b / DESIGN §10.3: Planned AT-2.5 network reachability matrix rows for `agent-scheduler`.
# Executed once the `agent-scheduler` runtime service is added in T-18c.
AGENT_SCHEDULER_AT_2_5_MATRIX: dict[str, list[tuple[str, int]]] = {
    "allowed": [
        ("mcp-gateway", 8000),
        ("keycloak", 8080),
        ("openbao", 8200),
        ("postgres", 5432),
    ],
    "blocked": [
        ("apisix", 9080),
        ("tickets-api", 8001),
        ("tickets-mcp-server", 8002),
        ("ai-agent", 8004),
        ("mailpit", 1025),
    ],
}


def test_at_2_1_2_2_2_4_cross_hop_audience_replay_rejected(
    app_cfg: AppConfig,
    client_secrets: dict[str, str],
    apisix_base_url: str,
    mcp_gateway_base_url: str,
    tickets_mcp_base_url: str,
    tickets_api_base_url: str,
) -> None:
    """AT-2.1, AT-2.2, AT-2.4: Tokens presented outside their target audience return 403 AUDIENCE_MISMATCH."""
    toks = mint_chain(app_cfg, client_secrets, "bob", op_scope="tickets:read_all")
    timeout = float(app_cfg.timeouts.http_seconds)
    mcp_headers_base = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-11-25",
    }

    # AT-2.1: web/API tokens presented to mcp-gateway -> 403 AUDIENCE_MISMATCH
    for bad_tok in (toks["user_tok"], toks["manual_api"], toks["agent_handoff"]):
        r = httpx.post(
            f"{mcp_gateway_base_url}/mcp",
            headers={**mcp_headers_base, "Authorization": f"Bearer {bad_tok}"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            timeout=timeout,
        )
        assert r.status_code == 403
        assert r.json()["error_code"] == "AUDIENCE_MISMATCH"

    # AT-2.2: Token_A and Token_G presented to APISIX and tickets-api directly -> 403 AUDIENCE_MISMATCH
    for bad_tok in (toks["tok_a"], toks["tok_g"]):
        r_apx = httpx.get(
            f"{apisix_base_url}/api/v1/tickets",
            headers={"Authorization": f"Bearer {bad_tok}"},
            timeout=timeout,
        )
        assert r_apx.status_code == 403
        assert r_apx.json()["error_code"] == "AUDIENCE_MISMATCH"

        r_api = httpx.get(
            f"{tickets_api_base_url}/api/v1/tickets",
            headers={"Authorization": f"Bearer {bad_tok}"},
            timeout=timeout,
        )
        assert r_api.status_code == 403
        assert r_api.json()["error_code"] == "AUDIENCE_MISMATCH"

    # AT-2.4: Token_A presented directly to tickets-mcp-server -> 403 AUDIENCE_MISMATCH
    r_tmcp = httpx.post(
        f"{tickets_mcp_base_url}/mcp",
        headers={**mcp_headers_base, "Authorization": f"Bearer {toks['tok_a']}"},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        timeout=timeout,
    )
    assert r_tmcp.status_code == 403
    assert r_tmcp.json()["error_code"] == "AUDIENCE_MISMATCH"

    # H-1 live check: Token_G for tickets-mcp-server is rejected 403 by tickets-mcp-mutable and vice versa
    mutable_url = app_cfg.mcp_gateway.servers[app_cfg.oidc.client_ids.tickets_mcp_mutable].base_url
    r_cross_mut = httpx.post(
        mutable_url,
        headers={**mcp_headers_base, "Authorization": f"Bearer {toks['tok_g']}"},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        timeout=timeout,
    )
    assert r_cross_mut.status_code == 403
    assert r_cross_mut.json()["error_code"] == "AUDIENCE_MISMATCH"

    ex_mut = token_exchange(
        app_cfg,
        app_cfg.oidc.client_ids.mcp_gateway,
        client_secrets[app_cfg.oidc.client_ids.mcp_gateway],
        toks["tok_a"],
        app_cfg.oidc.client_ids.tickets_mcp_mutable,
        f"aud-{app_cfg.oidc.client_ids.tickets_mcp_mutable} tickets:read_all",
        REFRESH_TOKEN_TYPE,
    )
    assert ex_mut.status_code == 200, ex_mut.text
    tok_g_mut = ex_mut.json()["access_token"]

    r_mut_ok = httpx.post(
        mutable_url,
        headers={**mcp_headers_base, "Authorization": f"Bearer {tok_g_mut}"},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        timeout=timeout,
    )
    assert r_mut_ok.status_code == 200

    r_cross_std = httpx.post(
        f"{tickets_mcp_base_url}/mcp",
        headers={**mcp_headers_base, "Authorization": f"Bearer {tok_g_mut}"},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        timeout=timeout,
    )
    assert r_cross_std.status_code == 403
    assert r_cross_std.json()["error_code"] == "AUDIENCE_MISMATCH"


def test_at_2_3_downstream_token_summaries_differ_across_hops(
    app_cfg: AppConfig,
    bff_base_url: str,
    bff_login: Callable[[str, str | None], httpx.Client],
) -> None:
    """AT-2.3: Audit events prove mcp-gateway (Token_G) and tickets-api (Token_B) use distinct exchanged tokens."""
    alice = bff_login("alice", None)
    corr_id = "corr-at23-hop-audit-1"
    chat_r = alice.post(
        f"{bff_base_url}/api/chat",
        headers={"X-Correlation-Id": corr_id},
        json={"prompt": "List my tickets"},
    )
    assert chat_r.status_code == 200, chat_r.text
    assert chat_r.json()["token_a_summary"]["azp"] == "ai-agent"
    assert chat_r.json()["token_a_summary"]["aud"] == ["mcp-gateway"]

    async def _fetch_events() -> list[AuditEventRecord]:
        approle_path = Path(app_cfg.openbao.secrets_dir) / "approle.json"
        async with OpenBaoClient.from_config(app_cfg) as bao:
            await bao.startup_from_file(approle_path, start_background_tasks=False)
            lease = await bao.get_db_credentials(app_cfg.openbao.db_roles.audit_reader_inspector)
            pool = AsyncpgAuditPool.from_config(app_cfg)
            await pool.swap_lease(lease)
            try:
                client = AuditClient(reader_pool=pool)
                epoch = await client.current_lab_run_id()
                return await client.query_events(epoch, correlation_id=corr_id)
            finally:
                await pool.close()

    events = asyncio.run(_fetch_events())
    by_layer = {e.source_layer: e for e in events}
    assert "mcp-gateway" in by_layer
    assert "tickets-api" in by_layer

    gw_tok = by_layer["mcp-gateway"].token_summary
    api_tok = by_layer["tickets-api"].token_summary
    assert gw_tok is not None and api_tok is not None
    assert gw_tok.azp == "mcp-gateway"
    assert gw_tok.aud == ["tickets-mcp-server"]
    assert api_tok.azp == "tickets-mcp-server"
    assert api_tok.aud == ["tickets-api"]
    assert gw_tok != api_tok
