"""Shared fixtures for Tier 2 integration tests running inside the tester container."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from bs4 import BeautifulSoup

from src.shared.config import AppConfig, ConfidentialOidcClientConfig, load_config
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
        assert cb_r.status_code == 200, cb_r.text
        assert "zt_session" in c.cookies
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
            headers={"Authorization": f"Bearer {tok}"},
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
