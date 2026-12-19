"""T-14 live compose tests: AT-7.1..AT-7.3 dynamic secrets, active revocation, repo scan.

AT-7.2 is exercised through the real control plane: OpenBao lease revocation runs the
role's revocation statements (``pg_terminate_backend`` + ``DROP ROLE``), and revoking an
AppRole token cascades to every lease it owns. Services must then fail closed (503) or
hot-swap to a fresh lease; they must never keep serving on revoked credentials.
"""

from __future__ import annotations

import asyncio
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import asyncpg
import httpx
import pytest

from src.shared.config import AppConfig
from tests.support.oidc_harness import mint_chain

RECOVERY_ATTEMPTS = 3
DB_ERRORS = (asyncpg.PostgresError, asyncpg.InterfaceError, OSError)


def _bao(app_cfg: AppConfig, token: str) -> httpx.Client:
    return httpx.Client(
        base_url=app_cfg.openbao.url.rstrip("/"),
        headers={"X-Vault-Token": token},
        timeout=float(app_cfg.timeouts.http_seconds),
    )


def _creds_path(app_cfg: AppConfig, role: str) -> str:
    return f"{app_cfg.openbao.database_mount.strip('/')}/creds/{role}"


def _lease(bao: httpx.Client, app_cfg: AppConfig, role: str) -> dict[str, Any]:
    r = bao.get(f"/v1/{_creds_path(app_cfg, role)}")
    assert r.status_code == 200, f"lease for {role} failed: {r.status_code} {r.text}"
    return r.json()


def _role_databases(app_cfg: AppConfig) -> dict[str, str]:
    """DB roles the tester policy may lease (audit-writer-tickets is tickets-api only)."""
    roles, dbs = app_cfg.openbao.db_roles, app_cfg.services.postgres.databases
    return {
        roles.tickets_api: dbs.tickets,
        roles.gateway: dbs.gateway,
        roles.audit_writer_gateway: dbs.audit,
        roles.audit_reader_inspector: dbs.audit,
    }


async def _connect(app_cfg: AppConfig, lease: dict[str, Any], database: str) -> asyncpg.Connection:
    pg = app_cfg.services.postgres
    return await asyncpg.connect(
        host=pg.host,
        port=pg.port,
        user=lease["data"]["username"],
        password=lease["data"]["password"],
        database=database,
        timeout=float(app_cfg.timeouts.http_seconds),
    )


async def _assert_revoked(
    app_cfg: AppConfig,
    conn: asyncpg.Connection,
    lease: dict[str, Any],
    db: str,
    *,
    timeout_seconds: float = 5.0,
) -> None:
    """The open session is gone and the revoked credentials cannot log in again."""
    deadline = time.monotonic() + timeout_seconds
    terminated = False
    while time.monotonic() < deadline:
        try:
            await conn.fetchval("SELECT 1")
        except DB_ERRORS:
            terminated = True
            break
        await asyncio.sleep(0.1)
    assert terminated, f"DB session for lease {lease.get('lease_id')} was still alive after {timeout_seconds}s"
    with pytest.raises(DB_ERRORS):
        await _connect(app_cfg, lease, db)


def test_at_7_1_db_leases_are_short_lived_and_usable(
    app_cfg: AppConfig,
    fresh_openbao_login: Callable[[], tuple[str, dict[str, Any]]],
) -> None:
    """AT-7.1: every service DB role issues leases with TTL <= 300 s that actually log in."""
    bao_token, _ = fresh_openbao_login()

    async def _check(lease: dict[str, Any], db: str) -> int:
        conn = await _connect(app_cfg, lease, db)
        try:
            return int(await conn.fetchval("SELECT 1"))
        finally:
            await conn.close()

    with _bao(app_cfg, bao_token) as bao:
        for role, db in _role_databases(app_cfg).items():
            lease = _lease(bao, app_cfg, role)
            assert 0 < lease["lease_duration"] <= app_cfg.openbao.db_max_ttl_seconds <= 300, role
            assert asyncio.run(_check(lease, db)) == 1, role


def test_at_7_2a_lease_revocation_terminates_sessions_and_services_hot_swap(
    app_cfg: AppConfig,
    client_secrets: dict[str, str],
    apisix_base_url: str,
    fresh_openbao_login: Callable[[], tuple[str, dict[str, Any]]],
) -> None:
    """AT-7.2: revoking a DB lease kills its sessions; tickets-api recovers on a fresh lease."""
    bao_token, _ = fresh_openbao_login()
    role = app_cfg.openbao.db_roles.tickets_api
    db = app_cfg.services.postgres.databases.tickets
    bob = mint_chain(app_cfg, client_secrets, "bob", op_scope="tickets:read_all")
    timeout = float(app_cfg.timeouts.http_seconds)

    def _manual_list() -> httpx.Response:
        return httpx.get(
            f"{apisix_base_url}/api/v1/tickets",
            headers={"Authorization": f"Bearer {bob['manual_api']}"},
            timeout=timeout,
        )

    assert _manual_list().status_code == 200

    with _bao(app_cfg, bao_token) as bao:
        own = _lease(bao, app_cfg, role)

        async def _revoke_own() -> None:
            conn = await _connect(app_cfg, own, db)
            assert await conn.fetchval("SELECT 1") == 1
            r = bao.put("/v1/sys/leases/revoke", json={"lease_id": own["lease_id"]})
            assert r.status_code == 204, r.text
            await _assert_revoked(app_cfg, conn, own, db)

        asyncio.run(_revoke_own())

        # Revoke every live tickets-api lease, including the ones the service holds.
        listing = bao.request("LIST", f"/v1/sys/leases/lookup/{_creds_path(app_cfg, role)}")
        assert listing.status_code == 200, listing.text
        lease_ids = [f"{_creds_path(app_cfg, role)}/{key}" for key in listing.json()["data"]["keys"]]
        assert lease_ids, "tickets-api holds no lease to revoke"
        for lease_id in lease_ids:
            assert bao.put("/v1/sys/leases/revoke", json={"lease_id": lease_id}).status_code == 204

        statuses: list[int] = []
        for _ in range(RECOVERY_ATTEMPTS):
            statuses.append(_manual_list().status_code)
            if statuses[-1] == 200:
                break
        assert set(statuses) <= {200, 503}, f"revoked credentials must fail closed, got {statuses}"
        assert statuses[-1] == 200, f"tickets-api did not hot-swap to a fresh lease: {statuses}"
        fresh = bao.request("LIST", f"/v1/sys/leases/lookup/{_creds_path(app_cfg, role)}").json()["data"]["keys"]
        assert set(fresh).isdisjoint(lid.rsplit("/", 1)[-1] for lid in lease_ids)


def test_at_7_2b_periodic_approle_token_soak(
    app_cfg: AppConfig,
    fresh_openbao_login: Callable[[], tuple[str, dict[str, Any]]],
) -> None:
    """AT-7.2: a periodic AppRole token renewed for > 2x its period keeps DB queries working.

    Takes a little over ``2 * approle_token_period_seconds`` of wall time by design.
    """
    token, data = fresh_openbao_login()
    period = app_cfg.openbao.approle_token_period_seconds
    assert data["period"] == period
    role = app_cfg.openbao.db_roles.gateway
    db = app_cfg.services.postgres.databases.gateway

    async def _query(lease: dict[str, Any]) -> int:
        conn = await _connect(app_cfg, lease, db)
        try:
            return int(await conn.fetchval("SELECT 1"))
        finally:
            await conn.close()

    started = time.monotonic()
    rounds = 0
    with _bao(app_cfg, token) as bao:
        while time.monotonic() - started <= 2 * period:
            renew = bao.post("/v1/auth/token/renew-self")
            assert renew.status_code == 200, renew.text
            assert 0 < renew.json()["auth"]["lease_duration"] <= period
            assert asyncio.run(_query(_lease(bao, app_cfg, role))) == 1
            rounds += 1
            time.sleep(period / 4)
        bao.post("/v1/auth/token/revoke-self")
    assert rounds >= 8


def test_at_7_2c_approle_token_revocation_cascades_to_its_db_sessions(
    app_cfg: AppConfig,
    client_secrets: dict[str, str],
    mcp_gateway_base_url: str,
    fresh_openbao_login: Callable[[], tuple[str, dict[str, Any]]],
) -> None:
    """AT-7.2: revoking an AppRole token revokes its child DB leases and kills their sessions.

    The gateway's own token is independent, so it keeps serving (blast radius = one token).
    The service-side fail-closed 503 on lost secrets is covered in tests/unit
    (test_openbao_client.py, test_negative_security.py).
    """
    token, data = fresh_openbao_login()
    admin_token, _ = fresh_openbao_login()
    role = app_cfg.openbao.db_roles.gateway
    db = app_cfg.services.postgres.databases.gateway

    with _bao(app_cfg, token) as bao:
        child = _lease(bao, app_cfg, role)

    async def _revoke_parent() -> None:
        conn = await _connect(app_cfg, child, db)
        assert await conn.fetchval("SELECT 1") == 1
        with _bao(app_cfg, admin_token) as admin:
            r = admin.post("/v1/auth/token/revoke-accessor", json={"accessor": data["accessor"]})
            assert r.status_code == 204, r.text
        await _assert_revoked(app_cfg, conn, child, db)

    asyncio.run(_revoke_parent())
    with _bao(app_cfg, token) as bao:
        assert bao.get("/v1/auth/token/lookup-self").status_code == 403

    alice = mint_chain(app_cfg, client_secrets, "alice", op_scope="tickets:read_own", agent_scopes="tickets:read_own")
    r = httpx.post(
        f"{mcp_gateway_base_url}/mcp",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": app_cfg.mcp_gateway.protocol_version,
            "Authorization": f"Bearer {alice['tok_a']}",
        },
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "tickets-mcp-server.list_my_tickets", "arguments": {}},
        },
        timeout=float(app_cfg.timeouts.http_seconds),
    )
    assert r.status_code == 200, r.text


def test_at_7_3_secret_scan_zero_hits() -> None:
    """AT-7.3: scripts/secret_scan.py exits 0 with no findings."""
    repo_root = Path(__file__).resolve().parents[2]
    result = subprocess.run(
        [sys.executable, str(repo_root / "scripts" / "secret_scan.py")],
        cwd=repo_root,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, f"{result.stdout}\n{result.stderr}"
