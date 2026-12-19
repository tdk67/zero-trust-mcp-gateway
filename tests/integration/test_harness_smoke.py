"""T-02c Harness Smoke: tester loopback forwarders, OpenBao tester-role, Mailpit & PG isolation."""

from __future__ import annotations

import asyncio
import secrets
import socket
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

import asyncpg
import httpx
import pytest

from src.shared.config import AppConfig
from tests.support.oidc_harness import (
    KeycloakAdminClient,
    complete_mailpit_self_registration,
    decode_unverified,
    headless_pkce_login,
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

    try:
        complete_mailpit_self_registration(
            app_cfg,
            email=new_email,
            password=pw,
            first_name="Smoke",
            last_name="Tester",
        )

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
    fresh_openbao_login: Callable[[], tuple[str, dict[str, Any]]],
) -> None:
    bao_token, _ = fresh_openbao_login()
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
