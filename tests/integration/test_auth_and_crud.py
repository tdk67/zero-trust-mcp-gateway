"""T-08a Integration Tests: T-AUTH-1, T-AUTH-2, T-CRUD-1, T-DISC-1, and NFR-6 reset."""

from __future__ import annotations

import secrets
import time
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from bs4 import BeautifulSoup

from src.shared.config import AppConfig
from tests.support.oidc_harness import (
    REFRESH_TOKEN_TYPE,
    KeycloakAdminClient,
    cookie_header,
    decode_unverified,
    headless_pkce_attempt_login,
    headless_pkce_login,
    merge_kc_cookies,
    mint_chain,
    start_authorize,
    token_exchange,
)

pytestmark = pytest.mark.integration


def test_t_auth_1_preseeded_personas_via_web_bff(
    app_cfg: AppConfig,
    bff_base_url: str,
    bff_login: Callable[[str, str | None], httpx.Client],
) -> None:
    """T-AUTH-1: Pre-seeded personas log in via PKCE and /api/me exposes decoded claims only."""
    del app_cfg
    expected_roles = {
        "alice": ["customer"],
        "charlie": ["customer"],
        "diana": ["support_agent"],
        "bob": ["support_manager"],
    }
    for uname, roles in expected_roles.items():
        c = bff_login(uname, None)
        me = c.get(f"{bff_base_url}/api/me")
        assert me.status_code == 200, me.text
        body = me.json()
        assert body["email"] == f"{uname}@support.local"
        assert body["email_verified"] is True
        assert body["roles"] == roles
        assert "access_token" not in body
        assert "refresh_token" not in body


def test_t_auth_2_mailpit_self_reg_and_unverified_token_403(
    app_cfg: AppConfig,
    client_secrets: dict[str, str],
    kc_admin: KeycloakAdminClient,
    ephemeral_user: Callable[[str, str | None], str],
    apisix_base_url: str,
    mcp_gateway_base_url: str,
) -> None:
    """T-AUTH-2: Mailpit self-reg blocks pre-verify login -> verify -> customer; unverified token gets 403."""
    base = app_cfg.oidc.front_url
    mailpit = app_cfg.testing.mailpit_front_url
    pw = client_secrets["user_password"]
    new_email = f"tauth2.{secrets.token_hex(4)}@support.local"

    try:
        with httpx.Client(timeout=float(app_cfg.timeouts.http_seconds), follow_redirects=False) as client:
            auth_r, jar, _, _ = start_authorize(client, app_cfg, scope="openid aud-web-app")
            soup = BeautifulSoup(auth_r.text, "html.parser")
            reg_link = soup.find("a", href=lambda h: h and "registration" in h)
            assert reg_link is not None
            reg_url = reg_link["href"]
            if reg_url.startswith("/"):
                reg_url = base + reg_url

            reg_page = client.get(reg_url, headers=cookie_header(jar))
            merge_kc_cookies(jar, reg_page)
            reg_form = BeautifulSoup(reg_page.text, "html.parser").find("form", id="kc-register-form")
            assert reg_form is not None
            submit_r = client.post(
                reg_form["action"],
                headers=cookie_header(jar),
                data={
                    "firstName": "Self",
                    "lastName": "Registered",
                    "email": new_email,
                    "username": new_email,
                    "password": pw,
                    "password-confirm": pw,
                },
            )
            merge_kc_cookies(jar, submit_r)
            assert submit_r.status_code in (200, 302)
            if submit_r.status_code == 302:
                req_act = client.get(submit_r.headers["location"], headers=cookie_header(jar))
                merge_kc_cookies(jar, req_act)

            # Before verification: login blocked
            pre_r, _, _ = headless_pkce_attempt_login(app_cfg, new_email, pw)
            assert "code=" not in pre_r.headers.get("location", "")

            # Poll Mailpit & click verification link
            verify_link = None
            for _ in range(app_cfg.testing.mailpit_poll_attempts):
                msgs = httpx.get(
                    f"{mailpit}/messages", timeout=app_cfg.testing.mailpit_http_seconds
                ).json().get("messages", [])
                for m in msgs:
                    if any(new_email in (t.get("Address") or "") for t in m.get("To", [])):
                        detail = httpx.get(
                            f"{mailpit}/message/{m['ID']}",
                            timeout=app_cfg.testing.mailpit_http_seconds,
                        ).json()
                        msoup = BeautifulSoup(detail.get("HTML") or detail.get("Text") or "", "html.parser")
                        a = msoup.find("a", href=lambda h: h and "action-token" in h)
                        if a:
                            verify_link = a["href"]
                            break
                if verify_link:
                    break
                time.sleep(app_cfg.testing.mailpit_poll_interval_seconds)
            assert verify_link is not None
            vr = client.get(verify_link, headers=cookie_header(jar), follow_redirects=False)
            if vr.status_code in (302, 303) and vr.headers.get("location", "").startswith(base):
                vr = client.get(vr.headers["location"], headers=cookie_header(jar), follow_redirects=False)
            assert vr.status_code in (200, 302, 303)

        tok = headless_pkce_login(app_cfg, client_secrets["web-app"], new_email, pw)
        claims = decode_unverified(tok["access_token"])
        assert claims.get("email_verified") is True
        assert claims.get("realm_access", {}).get("roles") == ["customer"]
    finally:
        uid = kc_admin.find_user_id(new_email)
        if uid:
            kc_admin.delete_user(uid)
        kc_admin.clear_mailpit_for_recipient(new_email)

    # Verified session -> flip emailVerified=false via Admin API -> exchanged tokens carry email_verified=false -> 403
    unver_uname = ephemeral_user("unver", "customer")
    unver_user_tok = headless_pkce_login(
        app_cfg, client_secrets["web-app"], unver_uname, pw
    )["access_token"]
    unver_uid = kc_admin.find_user_id(unver_uname)
    assert unver_uid is not None
    kc_admin.set_email_verified(unver_uid, False)

    ex_api = token_exchange(
        app_cfg,
        "web-app",
        client_secrets["web-app"],
        unver_user_tok,
        "tickets-api",
        "aud-tickets-api tickets:read_own",
    )
    assert ex_api.status_code == 200, ex_api.text
    unver_api_tok = ex_api.json()["access_token"]
    assert decode_unverified(unver_api_tok).get("email_verified") is False

    ex_handoff = token_exchange(
        app_cfg,
        "web-app",
        client_secrets["web-app"],
        unver_user_tok,
        "ai-agent",
        "aud-ai-agent tickets:read_own tickets:create",
        REFRESH_TOKEN_TYPE,
    )
    assert ex_handoff.status_code == 200, ex_handoff.text
    ex_tok_a = token_exchange(
        app_cfg,
        "ai-agent",
        client_secrets["ai-agent"],
        ex_handoff.json()["access_token"],
        "mcp-gateway",
        "aud-mcp-gateway tickets:read_own tickets:create",
        REFRESH_TOKEN_TYPE,
    )
    assert ex_tok_a.status_code == 200, ex_tok_a.text
    unver_tok_a = ex_tok_a.json()["access_token"]
    assert decode_unverified(unver_tok_a).get("email_verified") is False

    r_apx = httpx.get(
        f"{apisix_base_url}/api/v1/tickets/mine",
        headers={"Authorization": f"Bearer {unver_api_tok}"},
        timeout=float(app_cfg.timeouts.http_seconds),
    )
    assert r_apx.status_code == 403
    assert r_apx.json()["error_code"] == "EMAIL_NOT_VERIFIED"

    r_gw = httpx.post(
        f"{mcp_gateway_base_url}/mcp",
        headers={
            "Authorization": f"Bearer {unver_tok_a}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-11-25",
        },
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        timeout=float(app_cfg.timeouts.http_seconds),
    )
    assert r_gw.status_code == 403
    assert r_gw.json()["error_code"] == "EMAIL_NOT_VERIFIED"


def test_t_crud_1_role_matrix_and_5_fixtures_plus_nfr6_reset(
    app_cfg: AppConfig,
    bff_base_url: str,
    bff_login: Callable[[str, str | None], httpx.Client],
    reset_lab: Callable[[], dict[str, Any]],
) -> None:
    """T-CRUD-1 + NFR-6: Verify 5 fixtures, 6 capabilities authorized vs 403, and <=2s reset."""
    del app_cfg
    alice = bff_login("alice", None)
    diana = bff_login("diana", None)
    bob = bff_login("bob", None)

    # Initial 5 fixtures present
    all_r = diana.get(f"{bff_base_url}/api/tickets")
    assert all_r.status_code == 200
    assert {t["ticket_id"] for t in all_r.json()["tickets"]} == {
        "T-001",
        "T-002",
        "T-003",
        "T-004",
        "T-005",
    }

    # Customer (Alice): read_own + create succeed; read_all/triage/refund/delete -> 403
    assert {t["ticket_id"] for t in alice.get(f"{bff_base_url}/api/tickets/mine").json()["tickets"]} == {
        "T-001",
        "T-003",
        "T-004",
    }
    cr = alice.post(f"{bff_base_url}/api/tickets", json={"subject": "CRUD test", "body": "Body"})
    assert cr.status_code == 201
    created_id = cr.json()["ticket"]["ticket_id"]
    assert alice.get(f"{bff_base_url}/api/tickets").status_code == 403
    assert alice.get(f"{bff_base_url}/api/tickets/T-002").status_code == 403
    assert (
        alice.post(
            f"{bff_base_url}/api/tickets/T-001/triage",
            json={"category": "BUG", "internal_note": "n", "draft_reply": "r"},
        ).status_code
        == 403
    )
    assert (
        alice.post(
            f"{bff_base_url}/api/tickets/T-001/refund",
            json={"amount_cents": 500, "reason": "test"},
        ).status_code
        == 403
    )
    assert alice.delete(f"{bff_base_url}/api/tickets/T-001").status_code == 403

    # Support Agent (Diana): read_all + triage succeed; refund/delete -> 403
    tri = diana.post(
        f"{bff_base_url}/api/tickets/{created_id}/triage",
        json={"category": "BUG", "internal_note": "Investigated", "draft_reply": "Checking now."},
    )
    assert tri.status_code == 200
    assert tri.json()["ticket"]["status"] == "TRIAGED"
    assert (
        diana.post(
            f"{bff_base_url}/api/tickets/T-002/refund",
            json={"amount_cents": 4000, "reason": "Dup"},
        ).status_code
        == 403
    )
    assert diana.delete(f"{bff_base_url}/api/tickets/T-005").status_code == 403

    # Support Manager (Bob): manual refund + delete succeed
    ref = bob.post(
        f"{bff_base_url}/api/tickets/T-002/refund",
        json={"amount_cents": 4000, "reason": "Manual manager refund"},
    )
    assert ref.status_code == 200
    assert ref.json()["ticket"]["status"] == "REFUNDED"
    assert bob.delete(f"{bff_base_url}/api/tickets/T-005").status_code == 204

    # NFR-6 reset completes in <= 2s and restores exact 5 fixtures
    t0 = time.monotonic()
    rst = reset_lab()
    elapsed = time.monotonic() - t0
    assert elapsed <= 2.0, f"Reset exceeded 2s budget: {elapsed:.2f}s"
    assert rst["lab_run_id"] >= 2

    post_reset = bob.get(f"{bff_base_url}/api/tickets").json()["tickets"]
    assert {t["ticket_id"] for t in post_reset} == {"T-001", "T-002", "T-003", "T-004", "T-005"}
    t002 = next(t for t in post_reset if t["ticket_id"] == "T-002")
    assert t002["status"] == "OPEN"


def test_t_disc_1_dynamic_role_filtered_tools_list(
    app_cfg: AppConfig,
    bff_base_url: str,
    bff_login: Callable[[str, str | None], httpx.Client],
    client_secrets: dict[str, str],
    mcp_gateway_base_url: str,
) -> None:
    """T-DISC-1: tools/list matches per-persona set; Manager includes x-requires-hitl & 0 delete_ticket."""
    # Check via full BFF -> ai-agent -> mcp-gateway discovery
    expected = {
        "alice": {
            "tickets-mcp-server.list_my_tickets",
            "tickets-mcp-server.create_ticket",
        },
        "diana": {
            "tickets-mcp-server.list_my_tickets",
            "tickets-mcp-server.create_ticket",
            "tickets-mcp-server.list_all_tickets",
            "tickets-mcp-server.triage_ticket",
        },
        "bob": {
            "tickets-mcp-server.list_my_tickets",
            "tickets-mcp-server.create_ticket",
            "tickets-mcp-server.list_all_tickets",
            "tickets-mcp-server.triage_ticket",
            "tickets-mcp-server.issue_refund",
        },
    }
    for uname, exp_set in expected.items():
        c = bff_login(uname, None)
        chat_r = c.post(f"{bff_base_url}/api/chat", json={"prompt": "List my tickets"})
        assert chat_r.status_code == 200, chat_r.text
        discovered = set(chat_r.json()["tools_discovered"])
        assert discovered == exp_set
        assert "tickets-mcp-server.delete_ticket" not in discovered

    # Inspect raw MCP tools/list for Bob to verify _meta.x-requires-hitl == True
    toks = mint_chain(app_cfg, client_secrets, "bob", op_scope="tickets:read_all")
    r_mcp = httpx.post(
        f"{mcp_gateway_base_url}/mcp",
        headers={
            "Authorization": f"Bearer {toks['tok_a']}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-11-25",
        },
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        timeout=float(app_cfg.timeouts.http_seconds),
    )
    assert r_mcp.status_code == 200
    by_name = {t["name"]: t for t in r_mcp.json()["result"]["tools"]}
    assert by_name["tickets-mcp-server.issue_refund"]["_meta"]["x-requires-hitl"] is True
    assert "tickets-mcp-server.delete_ticket" not in by_name

    # Also prove Keycloak rejects ai-agent requesting tickets:delete
    r_ex = token_exchange(
        app_cfg,
        "ai-agent",
        client_secrets["ai-agent"],
        toks["agent_handoff"],
        "mcp-gateway",
        "aud-mcp-gateway tickets:delete",
    )
    assert r_ex.status_code == 400


def test_t_nfr_5_bff_csrf_csp_and_static_ui(
    app_cfg: AppConfig,
    bff_base_url: str,
    bff_login: Callable[[str, str | None], httpx.Client],
) -> None:
    """T-NFR-5: web-bff serves the UI under CSP and rejects cross-site state changes."""
    c = bff_login("alice", None)
    index = c.get(f"{bff_base_url}/")
    assert index.status_code == 200 and "app.js" in index.text
    assert index.headers["Content-Security-Policy"] == app_cfg.session.content_security_policy
    cross_site = c.post(
        f"{bff_base_url}/api/chat",
        json={"prompt": "List my tickets"},
        headers={"Origin": "https://evil.example"},
    )
    assert cross_site.status_code == 403, cross_site.text
    assert cross_site.json()["error_code"] == "CSRF_REJECTED"
