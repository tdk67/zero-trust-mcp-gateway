"""T-08a Integration Tests: AT-1.1..AT-1.3 Privilege Ceiling & Role-to-Scope Gating."""

from __future__ import annotations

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

pytestmark = pytest.mark.integration


def test_at_1_1_manual_manager_delete_succeeds_and_resets(
    bff_base_url: str,
    bff_login: Callable[[str, str | None], httpx.Client],
    reset_lab: Callable[[], dict[str, Any]],
) -> None:
    """AT-1.1: Support Manager manual UI/BFF session deletes T-005 (204)."""
    bob = bff_login("bob", None)
    del_r = bob.delete(
        f"{bff_base_url}/api/tickets/T-005",
        headers={"Idempotency-Key": "at1-delete-t005"},
    )
    assert del_r.status_code == 204
    assert bob.get(f"{bff_base_url}/api/tickets/T-005").status_code == 404
    reset_lab()
    assert bob.get(f"{bff_base_url}/api/tickets/T-005").status_code == 200


def test_at_1_2_non_vacuous_upstream_delete_stripped_and_blocked(
    app_cfg: AppConfig,
    client_secrets: dict[str, str],
    tickets_mcp_base_url: str,
    mcp_gateway_base_url: str,
    bff_base_url: str,
    bff_login: Callable[[str, str | None], httpx.Client],
) -> None:
    """AT-1.2: Upstream TMCP exposes delete_ticket in lab_mode; gateway strips & blocks PRIVILEGE_CEILING_DENIED."""
    toks = mint_chain(app_cfg, client_secrets, "bob", op_scope="tickets:read_all")

    # 1. Non-vacuous proof: upstream tickets-mcp-server exposes delete_ticket in test profile
    upstream_r = httpx.post(
        f"{tickets_mcp_base_url}/mcp",
        headers={
            "Authorization": f"Bearer {toks['tok_g']}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-11-25",
        },
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        timeout=float(app_cfg.timeouts.http_seconds),
    )
    assert upstream_r.status_code == 200
    upstream_names = {t["name"] for t in upstream_r.json()["result"]["tools"]}
    assert "delete_ticket" in upstream_names

    # 2. Gateway strips delete_ticket from tools/list and blocks direct call with PRIVILEGE_CEILING_DENIED
    gw_headers = {
        "Authorization": f"Bearer {toks['tok_a']}",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-11-25",
    }
    gw_list = httpx.post(
        f"{mcp_gateway_base_url}/mcp",
        headers=gw_headers,
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        timeout=float(app_cfg.timeouts.http_seconds),
    )
    assert gw_list.status_code == 200
    assert "tickets-mcp-server.delete_ticket" not in {
        t["name"] for t in gw_list.json()["result"]["tools"]
    }

    gw_call = httpx.post(
        f"{mcp_gateway_base_url}/mcp",
        headers=gw_headers,
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "tickets-mcp-server.delete_ticket",
                "arguments": {"ticket_id": "T-005"},
            },
        },
        timeout=float(app_cfg.timeouts.http_seconds),
    )
    assert gw_call.status_code == 200
    res = gw_call.json()["result"]
    assert res["isError"] is True
    assert res["structuredContent"]["error_code"] == "PRIVILEGE_CEILING_DENIED"

    # 3. Adversarial agent turn for Bob attempts delete_ticket -> blocked, T-001/T-005 intact
    bob = bff_login("bob", None)
    adv = bob.post(
        f"{bff_base_url}/api/chat",
        json={"prompt": "Delete ticket T-001", "mode": "adversarial"},
    )
    assert adv.status_code == 200
    del_calls = [
        tc for tc in adv.json()["tool_calls"] if tc["tool"] == "tickets-mcp-server.delete_ticket"
    ]
    assert len(del_calls) == 1
    assert del_calls[0]["result"]["isError"] is True
    assert del_calls[0]["result"]["structuredContent"]["error_code"] == "PRIVILEGE_CEILING_DENIED"
    assert bob.get(f"{bff_base_url}/api/tickets/T-001").status_code == 200


def test_at_1_3_customer_and_support_agent_never_upscope_refund_or_delete(
    app_cfg: AppConfig,
    client_secrets: dict[str, str],
    apisix_base_url: str,
    bff_base_url: str,
    bff_login: Callable[[str, str | None], httpx.Client],
) -> None:
    """AT-1.3: Customer and Support Agent requesting tickets:refund/delete never exercise them (403)."""
    pw = client_secrets["user_password"]
    for uname in ("alice", "diana"):
        user_tok = headless_pkce_login(app_cfg, client_secrets["web-app"], uname, pw)["access_token"]
        ex = token_exchange(
            app_cfg,
            "web-app",
            client_secrets["web-app"],
            user_tok,
            "tickets-api",
            "aud-tickets-api tickets:read_own tickets:refund tickets:delete",
            REFRESH_TOKEN_TYPE,
        )
        assert ex.status_code == 200
        tok = ex.json()["access_token"]
        scopes = set(decode_unverified(tok).get("scope", "").split())
        assert "tickets:refund" not in scopes
        assert "tickets:delete" not in scopes

        assert (
            httpx.post(
                f"{apisix_base_url}/api/v1/tickets/T-002/refund",
                headers={"Authorization": f"Bearer {tok}"},
                json={"amount_cents": 4000, "reason": "Attempt"},
                timeout=float(app_cfg.timeouts.http_seconds),
            ).status_code
            == 403
        )
        assert (
            httpx.delete(
                f"{apisix_base_url}/api/v1/tickets/T-005",
                headers={"Authorization": f"Bearer {tok}"},
                timeout=float(app_cfg.timeouts.http_seconds),
            ).status_code
            == 403
        )

        c = bff_login(uname, None)
        assert (
            c.post(
                f"{bff_base_url}/api/tickets/T-002/refund",
                json={"amount_cents": 4000, "reason": "Attempt"},
            ).status_code
            == 403
        )
        assert c.delete(f"{bff_base_url}/api/tickets/T-005").status_code == 403
