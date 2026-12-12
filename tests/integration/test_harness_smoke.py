"""T-02c Harness Smoke: tester loopback forwarders, OpenBao tester-role, Mailpit & PG isolation."""

from __future__ import annotations

import asyncio
import secrets
import socket
import time
from typing import Any
from urllib.parse import urlparse

import asyncpg
import httpx
import pytest
from bs4 import BeautifulSoup

from src.shared.config import AppConfig
from tests.support.oidc_harness import (
    KeycloakAdminClient,
    cookie_header,
    decode_unverified,
    headless_pkce_attempt_login,
    headless_pkce_login,
    merge_kc_cookies,
    start_authorize,
)

pytestmark = pytest.mark.integration


def test_tester_loopback_forwarders_and_openbao_auth(
    app_cfg: AppConfig,
    tester_openbao_auth: tuple[str, dict[str, Any]],
    client_secrets: dict[str, str],
) -> None:
    _, lookup = tester_openbao_auth
    assert lookup["period"] == app_cfg.openbao.approle_token_period_seconds
    assert lookup["explicit_max_ttl"] == 0
    assert lookup["renewable"] is True

    expected_cids = {
        "web-app",
        "ai-agent",
        "mcp-gateway",
        "tickets-mcp-server",
        "lab-admin",
        "test-short-ttl",
    }
    assert expected_cids <= set(client_secrets.keys())

    # Loopback forwarder 1: Keycloak front_url (127.0.0.1:8080 -> keycloak:8080)
    disc_r = httpx.get(
        f"{app_cfg.oidc.front_url}/realms/{app_cfg.oidc.realm}/.well-known/openid-configuration",
        timeout=float(app_cfg.timeouts.http_seconds),
    )
    assert disc_r.status_code == 200
    assert disc_r.json()["issuer"] == app_cfg.oidc.issuer

    # Loopback forwarder 2: Mailpit UI/API (127.0.0.1:8025 -> mailpit:8025)
    mp_r = httpx.get(
        f"{app_cfg.testing.mailpit_front_url}/messages",
        timeout=app_cfg.testing.mailpit_http_seconds,
    )
    assert mp_r.status_code == 200


def test_tester_web_bff_loopback_listener_bind_only(app_cfg: AppConfig) -> None:
    """Verify only that 127.0.0.1:3000 is bound; replace/extend with HTTP assertion in T-05b-2."""
    bff_port = urlparse(app_cfg.oidc.web_app_redirect_uri).port
    assert bff_port is not None
    with socket.create_connection(("127.0.0.1", bff_port), timeout=2.0):
        pass


def test_pkce_login_and_mailpit_self_registration_smoke(
    app_cfg: AppConfig,
    client_secrets: dict[str, str],
    kc_admin: KeycloakAdminClient,
) -> None:
    web_app_secret = client_secrets["web-app"]
    pw = client_secrets["user_password"]

    alice_tok = headless_pkce_login(app_cfg, web_app_secret, "alice", pw)
    alice_claims = decode_unverified(alice_tok["access_token"])
    assert alice_claims["email_verified"] is True
    assert "customer" in alice_claims["realm_access"]["roles"]

    new_email = f"smoke.{secrets.token_hex(4)}@support.local"
    base = app_cfg.oidc.front_url.rstrip("/")
    mailpit = app_cfg.testing.mailpit_front_url.rstrip("/")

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
                    "firstName": "Smoke",
                    "lastName": "Tester",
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
                assert req_act.status_code == 200

            pre_verify_resp, _, _ = headless_pkce_attempt_login(app_cfg, new_email, pw)
            assert "code=" not in pre_verify_resp.headers.get("location", "")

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
                        html_or_text = detail.get("HTML") or detail.get("Text") or ""
                        a = BeautifulSoup(html_or_text, "html.parser").find(
                            "a", href=lambda h: h and "action-token" in h
                        )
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

        tok = headless_pkce_login(app_cfg, web_app_secret, new_email, pw)
        claims = decode_unverified(tok["access_token"])
        roles = claims["realm_access"]["roles"]
        assert claims["email_verified"] is True
        assert "customer" in roles
        assert "support_agent" not in roles
        assert "support_manager" not in roles
    finally:
        uid = kc_admin.find_user_id(new_email)
        if uid:
            kc_admin.delete_user(uid)
        kc_admin.clear_mailpit_for_recipient(new_email)


def test_postgres_database_isolation_and_dynamic_roles(
    app_cfg: AppConfig,
    tester_openbao_auth: tuple[str, dict[str, Any]],
) -> None:
    bao_token, _ = tester_openbao_auth
    db_mount = app_cfg.openbao.database_mount.strip("/")
    timeout = float(app_cfg.timeouts.http_seconds)

    with httpx.Client(
        base_url=app_cfg.openbao.url.rstrip("/"),
        headers={"X-Vault-Token": bao_token},
        timeout=timeout,
    ) as bao:
        lease_r = bao.get(f"/v1/{db_mount}/creds/tickets-api-role")
        assert lease_r.status_code == 200, f"DB lease failed: {lease_r.status_code} {lease_r.text}"
        lease_body = lease_r.json()
        assert lease_body["lease_duration"] <= 300
        pg_user = lease_body["data"]["username"]
        pg_pass = lease_body["data"]["password"]

    pg = app_cfg.services.postgres

    async def _verify_pg() -> None:
        conn = await asyncpg.connect(
            host=pg.host,
            port=pg.port,
            user=pg_user,
            password=pg_pass,
            database="tickets",
        )
        try:
            assert await conn.fetchval("SELECT 1") == 1

            expected_connect = {
                "tickets_app": {"tickets"},
                "gateway_app": {"gateway"},
                "audit_writer": {"audit"},
                "audit_reader": {"audit"},
            }
            all_dbs = ("postgres", "keycloak", "tickets", "gateway", "audit")
            for role, allowed_dbs in expected_connect.items():
                for db_name in all_dbs:
                    can_connect = await conn.fetchval(
                        "SELECT has_database_privilege($1, $2, 'CONNECT')",
                        role,
                        db_name,
                    )
                    assert can_connect is (db_name in allowed_dbs), (
                        f"Privilege mismatch for {role} on {db_name}: got {can_connect}"
                    )
        finally:
            await conn.close()

        for forbidden_db in ("postgres", "keycloak", "gateway", "audit"):
            with pytest.raises(asyncpg.PostgresError):
                bad_conn = await asyncpg.connect(
                    host=pg.host,
                    port=pg.port,
                    user=pg_user,
                    password=pg_pass,
                    database=forbidden_db,
                )
                await bad_conn.close()

    asyncio.run(_verify_pg())
