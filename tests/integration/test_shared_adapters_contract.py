"""T-03a Live Contract Tests: JwtAuthAdapter & OpenBaoClient against live Keycloak & OpenBao."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import asyncpg
import httpx
import pytest
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from src.shared.config import AppConfig
from src.shared.errors import AudienceMismatch
from src.shared.jwt_auth import JwtAuthAdapter
from src.shared.openbao_client import OpenBaoClient, load_approle_credentials, verify_hitl_jws
from src.shared.ports import SystemClock
from src.shared.schemas import HitlAssertionClaims, RequestedTokenType
from tests.support.oidc_harness import (
    REFRESH_TOKEN_TYPE,
    headless_pkce_login,
    token_exchange,
)

pytestmark = pytest.mark.integration


def test_live_jwt_auth_adapter_verify_and_exchange(
    app_cfg: AppConfig,
    client_secrets: dict[str, str],
) -> None:
    pw = client_secrets["user_password"]
    bob_user_tok = headless_pkce_login(app_cfg, client_secrets["web-app"], "bob", pw)["access_token"]
    alice_user_tok = headless_pkce_login(app_cfg, client_secrets["web-app"], "alice", pw)[
        "access_token"
    ]

    def _get_handoff(user_tok: str) -> str:
        r = token_exchange(
            app_cfg,
            "web-app",
            client_secrets["web-app"],
            user_tok,
            "ai-agent",
            scope="aud-ai-agent tickets:read_own tickets:create tickets:read_all tickets:triage",
            requested_token_type=REFRESH_TOKEN_TYPE,
        )
        assert r.status_code == 200, f"Handoff exchange failed: {r.status_code} {r.text}"
        return r.json()["access_token"]

    bob_handoff = _get_handoff(bob_user_tok)
    alice_handoff = _get_handoff(alice_user_tok)

    async def _verify() -> None:
        async with JwtAuthAdapter.from_config(
            app_cfg,
            client_id="ai-agent",
            client_secret=client_secrets["ai-agent"],
        ) as adapter:
            bob_ex = await adapter.exchange_token(
                bob_handoff,
                "mcp-gateway",
                "aud-mcp-gateway tickets:read_own tickets:create tickets:read_all tickets:triage",
                RequestedTokenType.REFRESH_TOKEN,
            )
            bob_p = await adapter.verify_access_token(bob_ex.access_token, "mcp-gateway")
            assert bob_p.azp == "ai-agent"
            assert bob_p.aud == ["mcp-gateway"]
            assert bob_p.email_verified is True
            assert bob_p.sid
            assert "support_manager" in bob_p.roles
            assert bob_p.effective_permissions == frozenset(
                {"tickets:read_own", "tickets:create", "tickets:read_all", "tickets:triage"}
            )

            alice_ex = await adapter.exchange_token(
                alice_handoff,
                "mcp-gateway",
                "aud-mcp-gateway tickets:read_own tickets:create tickets:read_all tickets:triage",
                RequestedTokenType.REFRESH_TOKEN,
            )
            alice_p = await adapter.verify_access_token(alice_ex.access_token, "mcp-gateway")
            assert "customer" in alice_p.roles
            assert alice_p.effective_permissions == frozenset(
                {"tickets:read_own", "tickets:create"}
            )

            with pytest.raises(AudienceMismatch) as exc_aud:
                await adapter.verify_access_token(bob_ex.access_token, "tickets-api")
            assert exc_aud.value.http_status == 403

    asyncio.run(_verify())


def test_live_openbao_client_unwrap_login_renew_db_and_transit(
    app_cfg: AppConfig,
    client_secrets: dict[str, str],
    tmp_path: Path,
) -> None:
    approle_path = Path(app_cfg.openbao.secrets_dir) / "approle.json"
    plain_creds = load_approle_credentials(approle_path)
    assert plain_creds.wrapped is False and plain_creds.secret_id

    async def _run() -> None:
        async with OpenBaoClient.from_config(app_cfg) as helper_client:
            await helper_client.startup_from_file(approle_path, start_background_tasks=False)
            helper_tok = await helper_client.ensure_token()

        # Wrap tester's reusable secret_id using OpenBao's real wrapping API
        async with httpx.AsyncClient(
            base_url=app_cfg.openbao.url.rstrip("/"),
            timeout=float(app_cfg.timeouts.http_seconds),
        ) as raw_bao:
            wrap_resp = await raw_bao.post(
                "/v1/sys/wrapping/wrap",
                headers={"X-Vault-Token": helper_tok, "X-Vault-Wrap-TTL": "30s"},
                json={"secret_id": plain_creds.secret_id},
            )
            assert wrap_resp.status_code == 200, (
                f"OpenBao sys/wrapping/wrap failed: {wrap_resp.status_code} {wrap_resp.text}"
            )
            wrap_token = wrap_resp.json()["wrap_info"]["token"]

        wrapped_file = tmp_path / "wrapped_approle.json"
        wrapped_file.write_text(
            json.dumps(
                {
                    "role_name": plain_creds.role_name,
                    "role_id": plain_creds.role_id,
                    "wrapped_secret_id": wrap_token,
                    "wrapped": True,
                }
            ),
            encoding="utf-8",
        )

        async with OpenBaoClient.from_config(app_cfg) as client:
            await client.startup_from_file(wrapped_file, start_background_tasks=False)

            ttl = await client.renew_token_once()
            assert 0 < ttl <= app_cfg.openbao.approle_token_period_seconds

            sec = await client.get_client_secret("web-app")
            assert sec == client_secrets["web-app"]

            tickets_role = app_cfg.openbao.db_roles.tickets_api
            lease = await client.get_db_credentials(tickets_role)
            assert tickets_role in lease.lease_id
            assert 1 <= lease.ttl_seconds <= app_cfg.openbao.db_max_ttl_seconds

            pg = app_cfg.services.postgres
            conn = await asyncpg.connect(
                host=pg.host,
                port=pg.port,
                user=lease.username,
                password=lease.password,
                database=pg.databases.tickets,
            )
            try:
                assert await conn.fetchval("SELECT 1") == 1
            finally:
                await conn.close()

            pem = await client.get_transit_public_key_pem(app_cfg.hitl.transit_key_name)
            load_pem_public_key(pem.encode("ascii"))

            keys_map = await client.get_transit_public_keys(app_cfg.hitl.transit_key_name)
            clock = SystemClock()
            now_ts = int(clock.now().timestamp())
            claims = HitlAssertionClaims(
                iss="mcp-gateway",
                aud=app_cfg.apisix.audience_client_id,
                jti="live-contract-hitl-001",
                sub="bob",
                ticket_id="T-002",
                amount_cents=4000,
                reason_sha256="ab" * 32,
                iat=now_ts,
                exp=now_ts + app_cfg.hitl.assertion_ttl_seconds,
            )
            jws_token = await client.sign_hitl_jws(claims)
            verified = verify_hitl_jws(
                jws_token,
                keys_map,
                expected_issuer="mcp-gateway",
                expected_audience=app_cfg.apisix.audience_client_id,
                clock=clock,
                leeway_seconds=app_cfg.oidc.jwt_leeway_seconds,
            )
            assert verified == claims

            await client.revoke_lease(lease.lease_id)

    asyncio.run(_run())
