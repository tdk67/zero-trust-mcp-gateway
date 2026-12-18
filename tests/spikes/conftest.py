"""Shared Spike 0A/0B pytest fixtures, readiness gate, and cleanup."""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from dotenv import load_dotenv

from tests.support.oidc_harness import KeycloakAdminClient, require_env

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
SPIKE_DIR = Path(__file__).resolve().parent


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Tag all tests under tests/spikes with the `spike` marker."""
    for item in items:
        if Path(item.fspath).resolve().is_relative_to(SPIKE_DIR.resolve()):
            item.add_marker(pytest.mark.spike)


class RedactedSecrets(dict[str, str]):
    """Secret map whose repr never shows values (pytest prints call arguments on failures)."""

    def __repr__(self) -> str:
        return f"RedactedSecrets(keys={sorted(self)})"


@pytest.fixture(scope="session")
def spike_cfg() -> dict[str, Any]:
    load_dotenv(ROOT_DIR / ".env")
    cfg_path = SPIKE_DIR / "spike_config.json"
    if not cfg_path.exists():
        raise RuntimeError(f"Missing spike config: {cfg_path}")
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    # Optional comparison run against a second Keycloak version (Spike 0D only).
    front = os.environ.get("SPIKE_KEYCLOAK_FRONT_URL")
    if front:
        cfg["keycloak_front_url"] = front
        cfg["expected_issuer"] = f"{front}/realms/{cfg['realm']}"
    return cfg


@pytest.fixture(scope="session")
def spike_secrets(spike_cfg: dict[str, Any]) -> dict[str, str]:
    c = spike_cfg["clients"]
    return RedactedSecrets({
        "user_password": require_env("SPIKE_USER_PASSWORD"),
        c["web_app"]: require_env("SPIKE_WEB_APP_SECRET"),
        c["ai_agent"]: require_env("SPIKE_AI_AGENT_SECRET"),
        c["mcp_gateway"]: require_env("SPIKE_MCP_GW_SECRET"),
        c["tickets_mcp_server"]: require_env("SPIKE_TMCP_SECRET"),
        spike_cfg["delegation"]["client_id"]: require_env("SPIKE_SCHEDULER_SECRET"),
    })


@pytest.fixture(scope="session", autouse=True)
def ensure_spike_stack_ready(spike_cfg: dict[str, Any]) -> None:
    """Wait up to startup_seconds for Keycloak, Mailpit, and APISIX; skip cleanly if stack is down."""
    timeouts = spike_cfg["timeouts"]
    startup_limit = float(timeouts["startup_seconds"])
    connect_grace = float(timeouts["readiness_connect_grace_seconds"])
    http_to = float(timeouts["http_seconds"])

    kc_discovery = f"{spike_cfg['keycloak_front_url']}/realms/{spike_cfg['realm']}/.well-known/openid-configuration"
    mailpit_url = f"{spike_cfg['mailpit_api_url']}/messages"
    apisix_probe = f"{spike_cfg['apisix_url']}/api/v1/tickets"

    t0 = time.monotonic()
    last_err = "unknown"
    saw_non_connect_response = False

    with httpx.Client(timeout=min(5.0, http_to)) as client:
        while True:
            elapsed = time.monotonic() - t0
            try:
                r_kc = client.get(kc_discovery)
                saw_non_connect_response = True
                r_mp = client.get(mailpit_url)
                r_apx = client.get(apisix_probe)
                if r_kc.status_code == 200 and r_mp.status_code == 200 and r_apx.status_code == 401:
                    return
                last_err = (
                    f"statuses kc={r_kc.status_code}, mp={r_mp.status_code}, apx={r_apx.status_code}"
                )
            except httpx.ConnectError as exc:
                last_err = str(exc)
                if not saw_non_connect_response and elapsed >= connect_grace:
                    pytest.skip(
                        f"Spike stack is not running ({last_err}). "
                        "Start compose.spike.yml before running `-m spike`."
                    )
            except httpx.HTTPError as exc:
                saw_non_connect_response = True
                last_err = str(exc)

            if elapsed >= startup_limit:
                pytest.fail(
                    f"Spike stack did not become ready within {startup_limit}s (last error: {last_err})"
                )
            time.sleep(1.0)


@pytest.fixture(scope="session")
def kc_admin(spike_cfg: dict[str, Any], ensure_spike_stack_ready: None) -> KeycloakAdminClient:  # noqa: ARG001
    return KeycloakAdminClient(spike_cfg)


@pytest.fixture()
def ephemeral_user(
    kc_admin: KeycloakAdminClient, spike_secrets: dict[str, str]
) -> Iterator[Callable[[str, str | None], str]]:
    """Create ephemeral Keycloak users and delete them after the test."""
    created_ids: list[str] = []

    def _create(prefix: str = "ephem", role: str | None = "support_manager") -> str:
        uname, uid = kc_admin.create_ephemeral_user(
            prefix=prefix, password=spike_secrets["user_password"], role=role
        )
        created_ids.append(uid)
        return uname

    yield _create

    for uid in created_ids:
        kc_admin.delete_user(uid)
