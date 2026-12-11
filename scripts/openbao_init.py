"""OpenBao core provisioning (T-02b-1): mounts, Transit ECDSA P-256, dynamic PG roles, policies, AppRoles."""

from __future__ import annotations

import argparse
import os
import secrets
import sys
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

import httpx

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.shared.config import AppConfig, load_config, validate_required_env  # noqa: E402


@runtime_checkable
class OpenBaoAdminPort(Protocol):
    """Minimal administrative boundary for provisioning OpenBao engines, policies, and AppRoles."""

    def list_mounts(self) -> dict[str, Any]: ...

    def enable_mount(self, path: str, engine_type: str, options: dict[str, Any] | None = None) -> None: ...

    def list_auth(self) -> dict[str, Any]: ...

    def enable_auth(self, path: str, auth_type: str) -> None: ...

    def write(self, path: str, payload: dict[str, Any]) -> None: ...

    def read(self, path: str) -> dict[str, Any] | None: ...


class HttpOpenBaoAdminClient:
    """HTTP OpenBao admin adapter authenticating via X-Vault-Token."""

    def __init__(self, base_url: str, root_token: str, timeout_seconds: float) -> None:
        self._client = httpx.Client(
            base_url=base_url.rstrip("/"),
            headers={"X-Vault-Token": root_token},
            timeout=timeout_seconds,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> HttpOpenBaoAdminClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _unwrap_data(self, resp: httpx.Response) -> dict[str, Any]:
        resp.raise_for_status()
        body = resp.json()
        return dict(body.get("data", body))

    def list_mounts(self) -> dict[str, Any]:
        return self._unwrap_data(self._client.get("/v1/sys/mounts"))

    def enable_mount(
        self, path: str, engine_type: str, options: dict[str, Any] | None = None
    ) -> None:
        payload: dict[str, Any] = {"type": engine_type}
        if options:
            payload["options"] = options
        resp = self._client.post(f"/v1/sys/mounts/{path.strip('/')}", json=payload)
        resp.raise_for_status()

    def list_auth(self) -> dict[str, Any]:
        return self._unwrap_data(self._client.get("/v1/sys/auth"))

    def enable_auth(self, path: str, auth_type: str) -> None:
        resp = self._client.post(
            f"/v1/sys/auth/{path.strip('/')}",
            json={"type": auth_type},
        )
        resp.raise_for_status()

    def write(self, path: str, payload: dict[str, Any]) -> None:
        resp = self._client.post(f"/v1/{path.lstrip('/')}", json=payload)
        resp.raise_for_status()

    def read(self, path: str) -> dict[str, Any] | None:
        resp = self._client.get(f"/v1/{path.lstrip('/')}")
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        return dict(resp.json())


def build_database_connections(cfg: AppConfig, postgres_password: str) -> dict[str, dict[str, Any]]:
    """Build isolated PostgreSQL connection configs for tickets, gateway, and audit databases."""
    pg = cfg.services.postgres
    base_url = f"postgresql://{{{{username}}}}:{{{{password}}}}@{pg.host}:{pg.port}"
    specs = (
        ("tickets-db", "tickets", ["tickets-api-role"]),
        ("gateway-db", "gateway", ["gateway-role"]),
        (
            "audit-db",
            "audit",
            [
                "audit-writer-gateway-role",
                "audit-writer-tickets-role",
                "audit-reader-inspector-role",
            ],
        ),
    )
    return {
        conn_name: {
            "plugin_name": "postgresql-database-plugin",
            "connection_url": f"{base_url}/{db_name}?sslmode=disable",
            "allowed_roles": allowed_roles,
            "username": "postgres",
            "password": postgres_password,
            "verify_connection": True,
        }
        for conn_name, db_name, allowed_roles in specs
    }


def _pg_role_statements(group_role: str) -> tuple[list[str], list[str]]:
    creation = [
        "CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}' INHERIT;",
        f'GRANT {group_role} TO "{{{{name}}}}";',
    ]
    revocation = [
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '{{name}}';",
        f'REVOKE {group_role} FROM "{{{{name}}}}";',
        'DROP ROLE IF EXISTS "{{name}}";',
    ]
    return creation, revocation


def build_database_roles(cfg: AppConfig) -> dict[str, dict[str, Any]]:
    """Build all 5 dynamic PostgreSQL role definitions with <=300s TTLs and active backend termination."""
    default_ttl = f"{cfg.openbao.db_default_ttl_seconds}s"
    max_ttl = f"{cfg.openbao.db_max_ttl_seconds}s"
    role_defs = (
        ("tickets-api-role", "tickets-db", "tickets_app"),
        ("gateway-role", "gateway-db", "gateway_app"),
        ("audit-writer-gateway-role", "audit-db", "audit_writer"),
        ("audit-writer-tickets-role", "audit-db", "audit_writer"),
        ("audit-reader-inspector-role", "audit-db", "audit_reader"),
    )
    roles: dict[str, dict[str, Any]] = {}
    for role_name, db_name, pg_group in role_defs:
        creation, revocation = _pg_role_statements(pg_group)
        roles[role_name] = {
            "db_name": db_name,
            "creation_statements": creation,
            "revocation_statements": revocation,
            "default_ttl": default_ttl,
            "max_ttl": max_ttl,
        }
    return roles


def build_transit_key_spec(cfg: AppConfig) -> dict[str, Any]:
    """Build non-exportable Transit ECDSA key configuration for HITL approval assertions."""
    return {
        "type": cfg.hitl.transit_key_type,
        "exportable": False,
        "allow_plaintext_backup": False,
    }


def _hcl_policy(rules: list[tuple[str, list[str]]]) -> str:
    blocks = []
    for path, caps in rules:
        cap_str = ", ".join(f'"{c}"' for c in caps)
        blocks.append(f'path "{path}" {{\n  capabilities = [{cap_str}]\n}}')
    return "\n\n".join(blocks) + "\n"


def build_policies(cfg: AppConfig) -> dict[str, str]:
    """Build least-privilege HCL ACL policies for runtime services (plus tester when lab_mode)."""
    kv = cfg.openbao.kv_mount.strip("/")
    db = cfg.openbao.database_mount.strip("/")
    tr = cfg.openbao.transit_mount.strip("/")
    kc_prefix = cfg.openbao.keycloak_clients_kv_prefix.strip("/")
    hmac_path = cfg.openbao.audit_hmac_kv_path.strip("/")
    hitl_key = cfg.hitl.transit_key_name

    policies: dict[str, str] = {
        "web-bff-policy": _hcl_policy(
            [(f"{kv}/data/{kc_prefix}/web-app", ["read"])]
        ),
        "ai-agent-policy": _hcl_policy(
            [(f"{kv}/data/{kc_prefix}/ai-agent", ["read"])]
        ),
        "mcp-gateway-policy": _hcl_policy(
            [
                (f"{kv}/data/{kc_prefix}/mcp-gateway", ["read"]),
                (f"{kv}/data/{hmac_path}", ["read"]),
                (f"{db}/creds/gateway-role", ["read"]),
                (f"{db}/creds/audit-writer-gateway-role", ["read"]),
                (f"{db}/creds/audit-reader-inspector-role", ["read"]),
                (f"{tr}/keys/{hitl_key}", ["read"]),
                (f"{tr}/sign/{hitl_key}", ["update"]),
            ]
        ),
        "tickets-mcp-policy": _hcl_policy(
            [(f"{kv}/data/{kc_prefix}/tickets-mcp-server", ["read"])]
        ),
        "tickets-api-policy": _hcl_policy(
            [
                (f"{kv}/data/{hmac_path}", ["read"]),
                (f"{db}/creds/tickets-api-role", ["read"]),
                (f"{db}/creds/audit-writer-tickets-role", ["read"]),
                (f"{tr}/keys/{hitl_key}", ["read"]),
            ]
        ),
    }

    if cfg.lab_mode:
        policies["tester-policy"] = _hcl_policy(
            [
                (f"{kv}/data/{kc_prefix}/*", ["read"]),
                (f"{tr}/keys/{hitl_key}", ["read"]),
                ("sys/leases/lookup", ["update"]),
                ("sys/leases/revoke", ["update"]),
                ("auth/token/revoke-accessor", ["update"]),
            ]
        )
    return policies


def build_approle_specs(cfg: AppConfig) -> dict[str, dict[str, Any]]:
    """Build single-use secret_id AppRole definitions for the 5 services (+ tester when lab_mode)."""
    role_to_policy = [
        ("web-bff-role", "web-bff-policy"),
        ("ai-agent-role", "ai-agent-policy"),
        ("mcp-gateway-role", "mcp-gateway-policy"),
        ("tickets-mcp-role", "tickets-mcp-policy"),
        ("tickets-api-role", "tickets-api-policy"),
    ]
    if cfg.lab_mode:
        role_to_policy.append(("tester-role", "tester-policy"))

    ttl = f"{cfg.openbao.approle_token_ttl_seconds}s"
    max_ttl = f"{cfg.openbao.approle_token_max_ttl_seconds}s"
    return {
        role_name: {
            "bind_secret_id": True,
            "secret_id_num_uses": 1,
            "secret_id_ttl": max_ttl,
            "token_ttl": ttl,
            "token_max_ttl": max_ttl,
            "token_policies": [policy_name],
            "token_type": "service",
        }
        for role_name, policy_name in role_to_policy
    }


def _ensure_mount(
    client: OpenBaoAdminPort,
    mount_path: str,
    engine_type: str,
    options: dict[str, Any] | None = None,
) -> None:
    mounts = client.list_mounts()
    key = f"{mount_path.strip('/')}/"
    if key not in mounts:
        client.enable_mount(mount_path, engine_type, options=options)


def _ensure_auth(client: OpenBaoAdminPort, auth_path: str, auth_type: str) -> None:
    methods = client.list_auth()
    key = f"{auth_path.strip('/')}/"
    if key not in methods:
        client.enable_auth(auth_path, auth_type)


def provision_openbao_core(
    client: OpenBaoAdminPort,
    cfg: AppConfig,
    postgres_password: str,
) -> None:
    """Idempotently provision OpenBao mounts, Transit key, Audit HMAC, dynamic PG roles, policies, and AppRoles."""
    kv = cfg.openbao.kv_mount.strip("/")
    tr = cfg.openbao.transit_mount.strip("/")
    db = cfg.openbao.database_mount.strip("/")
    ar = cfg.openbao.approle_mount.strip("/")

    _ensure_mount(client, kv, "kv", options={"version": "2"})
    _ensure_mount(client, tr, "transit")
    _ensure_mount(client, db, "database")
    _ensure_auth(client, ar, "approle")

    # Transit asymmetric key for HITL assertions
    client.write(
        f"{tr}/keys/{cfg.hitl.transit_key_name}",
        build_transit_key_spec(cfg),
    )

    # Audit HMAC-SHA256 key (generated once via CSPRNG if absent)
    hmac_kv_path = f"{kv}/data/{cfg.openbao.audit_hmac_kv_path.strip('/')}"
    if client.read(hmac_kv_path) is None:
        client.write(hmac_kv_path, {"data": {"key_hex": secrets.token_hex(32)}})

    # Isolated Postgres connections & dynamic roles
    for conn_name, conn_payload in build_database_connections(cfg, postgres_password).items():
        client.write(f"{db}/config/{conn_name}", conn_payload)

    for role_name, role_payload in build_database_roles(cfg).items():
        client.write(f"{db}/roles/{role_name}", role_payload)

    # Least-privilege policies & AppRoles
    for policy_name, hcl in build_policies(cfg).items():
        client.write(f"sys/policies/acl/{policy_name}", {"policy": hcl})

    for role_name, role_payload in build_approle_specs(cfg).items():
        client.write(f"auth/{ar}/role/{role_name}", role_payload)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--profile",
        default=None,
        help="Optional configuration profile override (defaults to APP_PROFILE or config.json profile).",
    )
    args = parser.parse_args(argv)

    cfg = load_config(profile=args.profile)
    env_vals = validate_required_env(["OPENBAO_ROOT_TOKEN", "POSTGRES_PASSWORD"])
    openbao_url = os.getenv("OPENBAO_URL") or cfg.openbao.url

    with HttpOpenBaoAdminClient(
        base_url=openbao_url,
        root_token=env_vals["OPENBAO_ROOT_TOKEN"],
        timeout_seconds=float(cfg.timeouts.http_seconds),
    ) as client:
        provision_openbao_core(client, cfg, env_vals["POSTGRES_PASSWORD"])
    print(f"OpenBao core provisioning complete (profile={cfg.profile}, lab_mode={cfg.lab_mode}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
