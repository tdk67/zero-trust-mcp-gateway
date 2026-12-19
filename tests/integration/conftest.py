"""Shared fixtures for Tier 2 integration tests running inside the tester container."""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import asyncpg
import httpx
import pytest

from bs4 import BeautifulSoup

from src.shared.config import AppConfig, ConfidentialOidcClientConfig, load_config
from src.shared.openbao_client import OpenBaoClient
from tests.support.oidc_harness import (
    KeycloakAdminClient,
    cookie_header,
    headless_pkce_login,
    merge_kc_cookies,
    require_env,
)


@pytest.fixture(scope="session")
def app_cfg() -> AppConfig:
    cfg = load_config()
    assert cfg.lab_mode is True, f"Integration suite requires lab_mode=true, got profile={cfg.profile!r}"
    return cfg


@pytest.fixture(scope="session")
def tester_openbao_auth(app_cfg: AppConfig) -> tuple[str, dict[str, Any]]:
    return openbao_approle_login(app_cfg)


@pytest.fixture
def fresh_openbao_login(app_cfg: AppConfig) -> Callable[[], tuple[str, dict[str, Any]]]:
    """A new, independent tester AppRole token (safe to revoke inside one test)."""
    return lambda: openbao_approle_login(app_cfg)


def openbao_approle_login(app_cfg: AppConfig) -> tuple[str, dict[str, Any]]:
    """Log in with the tester AppRole; returns (client_token, lookup-self data)."""
    approle_path = Path(app_cfg.openbao.secrets_dir) / "approle.json"
    assert approle_path.exists(), f"Missing tester AppRole credentials at {approle_path}"
    creds = json.loads(approle_path.read_text(encoding="utf-8"))
    assert creds.get("wrapped") is False
    ar_mount = app_cfg.openbao.approle_mount.strip("/")
    timeout = float(app_cfg.timeouts.http_seconds)

    with httpx.Client(base_url=app_cfg.openbao.url.rstrip("/"), timeout=timeout) as bao:
        login_r = bao.post(
            f"/v1/auth/{ar_mount}/login",
            json={"role_id": creds["role_id"], "secret_id": creds["secret_id"]},
        )
        assert login_r.status_code == 200, f"Tester AppRole login failed: {login_r.status_code} {login_r.text}"
        token = login_r.json()["auth"]["client_token"]

        lookup_r = bao.get("/v1/auth/token/lookup-self", headers={"X-Vault-Token": token})
        assert lookup_r.status_code == 200, f"Token lookup-self failed: {lookup_r.status_code} {lookup_r.text}"
        return token, lookup_r.json()["data"]


@pytest.fixture(scope="session")
def client_secrets(
    app_cfg: AppConfig, tester_openbao_auth: tuple[str, dict[str, Any]]
) -> dict[str, str]:
    bao_token, _ = tester_openbao_auth
    kv = app_cfg.openbao.kv_mount.strip("/")
    kc_prefix = app_cfg.openbao.keycloak_clients_kv_prefix.strip("/")
    timeout = float(app_cfg.timeouts.http_seconds)

    sec: dict[str, str] = {"user_password": require_env("LAB_DEMO_USER_PASSWORD")}
    with httpx.Client(
        base_url=app_cfg.openbao.url.rstrip("/"),
        headers={"X-Vault-Token": bao_token},
        timeout=timeout,
    ) as bao:
        for cid, ccfg in app_cfg.active_clients().items():
            if not isinstance(ccfg, ConfidentialOidcClientConfig):
                continue
            r = bao.get(f"/v1/{kv}/data/{kc_prefix}/{cid}")
            assert r.status_code == 200, f"Failed reading KV secret for {cid!r}: {r.status_code} {r.text}"
            val = r.json()["data"]["data"]["client_secret"]
            assert isinstance(val, str) and val
            sec[cid] = val
    return sec


@pytest.fixture(scope="session")
def kc_admin(app_cfg: AppConfig) -> KeycloakAdminClient:
    return KeycloakAdminClient(app_cfg)


@pytest.fixture(scope="session")
def apisix_base_url(app_cfg: AppConfig) -> str:
    return f"http://{app_cfg.services.apisix.host}:{app_cfg.services.apisix.port}"


@pytest.fixture(scope="session")
def bff_base_url() -> str:
    return "http://localhost:3000"


@pytest.fixture(scope="session")
def agent_base_url(app_cfg: AppConfig) -> str:
    return f"http://{app_cfg.services.ai_agent.host}:{app_cfg.services.ai_agent.port}"


@pytest.fixture(scope="session")
def mcp_gateway_base_url(app_cfg: AppConfig) -> str:
    return f"http://{app_cfg.services.mcp_gateway.host}:{app_cfg.services.mcp_gateway.port}"


@pytest.fixture(scope="session")
def tickets_mcp_base_url(app_cfg: AppConfig) -> str:
    return f"http://{app_cfg.services.tickets_mcp_server.host}:{app_cfg.services.tickets_mcp_server.port}"


@pytest.fixture(scope="session")
def tickets_mcp_mutable_base_url(app_cfg: AppConfig) -> str:
    return (
        f"http://{app_cfg.services.tickets_mcp_mutable.host}"
        f":{app_cfg.services.tickets_mcp_mutable.port}"
    )


@pytest.fixture(scope="session")
def query_audit_events(
    app_cfg: AppConfig,
) -> Callable[..., list[dict[str, Any]]]:
    """Query `audit.audit_events` rows using dynamic OpenBao `audit-reader-inspector-role` creds."""
    approle_path = Path(app_cfg.openbao.secrets_dir) / "approle.json"
    pg = app_cfg.services.postgres
    columns = (
        "event_id, lab_run_id, correlation_id, timestamp_utc, human_sub, agent_client_id, "
        "source_layer, server_id, tool_or_route, args_hmac_sha256, token_summary, "
        "decision, reason_code, injection_flags, pii_redacted_count, latency_ms, "
        "grant_id, schedule_id, run_id, trigger_type"
    )

    def _query(
        *,
        correlation_id: str | None = None,
        lab_run_id: int | None = None,
        source_layer: str | None = None,
    ) -> list[dict[str, Any]]:
        async def _fetch() -> list[dict[str, Any]]:
            async with OpenBaoClient.from_config(app_cfg) as bao:
                await bao.startup_from_file(approle_path, start_background_tasks=False)
                lease = await bao.get_db_credentials(app_cfg.openbao.db_roles.audit_reader_inspector)
                conn = await asyncpg.connect(
                    host=pg.host,
                    port=pg.port,
                    user=lease.username,
                    password=lease.password,
                    database=pg.databases.audit,
                )
                try:
                    clauses: list[str] = []
                    params: list[Any] = []
                    resolved_epoch = lab_run_id
                    if resolved_epoch is None:
                        resolved_epoch = int(
                            await conn.fetchval("SELECT COALESCE(MAX(lab_run_id), 1) FROM lab_epochs")
                        )
                    params.append(resolved_epoch)
                    clauses.append(f"lab_run_id = ${len(params)}")
                    if correlation_id is not None:
                        params.append(correlation_id)
                        clauses.append(f"correlation_id = ${len(params)}")
                    if source_layer is not None:
                        params.append(source_layer)
                        clauses.append(f"source_layer = ${len(params)}")
                    where_sql = f"WHERE {' AND '.join(clauses)}"
                    rows = await conn.fetch(
                        f"SELECT {columns} FROM audit_events {where_sql} ORDER BY timestamp_utc ASC",
                        *params,
                    )
                    out: list[dict[str, Any]] = []
                    for r in rows:
                        d = dict(r)
                        ts = d.get("token_summary")
                        if isinstance(ts, str):
                            d["token_summary"] = json.loads(ts)
                        fl = d.get("injection_flags")
                        if isinstance(fl, str):
                            d["injection_flags"] = json.loads(fl)
                        assert isinstance(d.get("injection_flags"), list), (
                            f"Expected list for injection_flags, got {type(d.get('injection_flags'))}"
                        )
                        out.append(d)
                    return out
                finally:
                    await conn.close()
                    await bao.revoke_lease(lease.lease_id)

        return asyncio.run(_fetch())

    return _query


@pytest.fixture(scope="session")
def tickets_api_base_url(app_cfg: AppConfig) -> str:
    return f"http://{app_cfg.services.tickets_api.host}:{app_cfg.services.tickets_api.port}"


@pytest.fixture
def bff_login(
    app_cfg: AppConfig, bff_base_url: str, client_secrets: dict[str, str]
) -> Iterator[Callable[[str, str | None], httpx.Client]]:
    clients: list[httpx.Client] = []

    def _login(username: str, password: str | None = None) -> httpx.Client:
        pw = password or client_secrets["user_password"]
        c = httpx.Client(timeout=float(app_cfg.timeouts.http_seconds), follow_redirects=False)
        clients.append(c)

        init_r = c.get(f"{bff_base_url}/auth/login")
        assert init_r.status_code in (302, 303), init_r.text
        kc_jar: dict[str, str] = {}
        auth_page = c.get(init_r.headers["location"])
        assert auth_page.status_code == 200, auth_page.text[:300]
        merge_kc_cookies(kc_jar, auth_page)
        soup = BeautifulSoup(auth_page.text, "html.parser")
        form = soup.find("form", id="kc-form-login")
        assert form is not None, f"Login form not found: {auth_page.text[:300]}"

        kc_submit = c.post(
            form["action"],
            data={"username": username, "password": pw},
            headers=cookie_header(kc_jar),
        )
        assert kc_submit.status_code in (302, 303), kc_submit.text[:300]
        cb_r = c.get(kc_submit.headers["location"])
        assert cb_r.status_code == 303, cb_r.text
        assert cb_r.headers["location"] == app_cfg.session.post_login_redirect_path
        assert "zt_session" in c.cookies
        # Same-origin proof web-bff requires on state-changing requests (DESIGN §3.6).
        c.headers.update(
            {
                app_cfg.session.csrf_header_name: app_cfg.session.csrf_header_value,
                "Origin": app_cfg.session.allowed_origins[0],
            }
        )
        return c

    try:
        yield _login
    finally:
        for c in clients:
            c.close()


@pytest.fixture
def reset_lab(
    app_cfg: AppConfig, apisix_base_url: str, client_secrets: dict[str, str]
) -> Callable[[], dict[str, Any]]:
    def _reset() -> dict[str, Any]:
        tok = headless_pkce_login(
            app_cfg,
            client_secrets["lab-admin"],
            "lab-admin",
            client_secrets["user_password"],
            scope="openid aud-tickets-api tickets:admin_reset",
            client_id="lab-admin",
        )["access_token"]
        r = httpx.post(
            f"{apisix_base_url}/api/v1/admin/reset",
            headers={
                "Authorization": f"Bearer {tok}",
                "Idempotency-Key": f"reset-{uuid.uuid4().hex}",
            },
            timeout=float(app_cfg.timeouts.http_seconds),
        )
        assert r.status_code == 200, f"Lab reset failed: {r.status_code} {r.text}"
        return r.json()

    return _reset


@pytest.fixture
def ephemeral_user(
    kc_admin: KeycloakAdminClient, client_secrets: dict[str, str]
) -> Iterator[Callable[[str, str | None], str]]:
    created_ids: list[str] = []

    def _create(prefix: str, role: str | None = None) -> str:
        uname, uid = kc_admin.create_ephemeral_user(prefix, client_secrets["user_password"], role=role)
        created_ids.append(uid)
        return uname

    try:
        yield _create
    finally:
        for uid in created_ids:
            kc_admin.delete_user(uid)
