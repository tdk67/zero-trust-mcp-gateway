"""OpenBao and Keycloak bootstrap provisioning (T-02b-1 + T-02b-2).

Note: `OpenBaoAdminPort` and `KeycloakAdminSyncPort` are synchronous one-shot
bootstrap ports for provisioning only, distinct from the async runtime ports
in `src/shared/ports.py`.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

import httpx
import jwt

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.shared.config import (  # noqa: E402
    AppConfig,
    ConfidentialOidcClientConfig,
    load_config,
    validate_required_env,
)
from src.shared.openbao_shapes import extract_kv_v2_data, extract_transit_key_type  # noqa: E402


@runtime_checkable
class OpenBaoAdminPort(Protocol):
    """Synchronous bootstrap boundary for provisioning OpenBao engines, policies, and AppRoles."""

    def list_mounts(self) -> dict[str, Any]: ...

    def enable_mount(self, path: str, engine_type: str, options: dict[str, Any] | None = None) -> None: ...

    def list_auth(self) -> dict[str, Any]: ...

    def enable_auth(self, path: str, auth_type: str) -> None: ...

    def write(self, path: str, payload: dict[str, Any]) -> None: ...

    def read(self, path: str) -> dict[str, Any] | None: ...

    def read_role_id(self, approle_mount: str, role_name: str) -> str: ...

    def create_secret_id(
        self,
        approle_mount: str,
        role_name: str,
        wrap_ttl_seconds: int | None = None,
    ) -> str: ...


@runtime_checkable
class KeycloakAdminSyncPort(Protocol):
    """Synchronous bootstrap boundary for syncing client secrets and demo user passwords."""

    def set_client_secret(self, client_id: str, secret: str) -> None: ...

    def set_user_password(self, username: str, password: str) -> None: ...


@dataclass(frozen=True, slots=True)
class DbConnectionSpec:
    conn_name: str
    db_name: str
    allowed_roles: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class DbRoleSpec:
    role_name: str
    conn_name: str
    pg_group: str


@dataclass(frozen=True, slots=True)
class ServiceAccessSpec:
    service_name: str
    approle_name: str
    policy_name: str
    keycloak_client_id: str | None = None
    kv_read_all_clients: bool = False
    read_audit_hmac: bool = False
    db_roles: tuple[str, ...] = ()
    transit_read: bool = False
    transit_sign: bool = False
    delegation_transit_encrypt_decrypt: bool = False
    can_manage_leases: bool = False
    wrap_secret_id: bool = True
    single_use_secret_id: bool = True
    lab_only: bool = False


DB_CONNECTION_SPECS: tuple[DbConnectionSpec, ...] = (
    DbConnectionSpec("tickets-db", "tickets", ("tickets-api-role",)),
    DbConnectionSpec("gateway-db", "gateway", ("gateway-role",)),
    DbConnectionSpec(
        "audit-db",
        "audit",
        (
            "audit-writer-gateway-role",
            "audit-writer-tickets-role",
            "audit-reader-inspector-role",
        ),
    ),
    DbConnectionSpec("scheduler-db", "scheduler", ("scheduler-role",)),
)

DB_ROLE_SPECS: tuple[DbRoleSpec, ...] = (
    DbRoleSpec("tickets-api-role", "tickets-db", "tickets_app"),
    DbRoleSpec("gateway-role", "gateway-db", "gateway_app"),
    DbRoleSpec("audit-writer-gateway-role", "audit-db", "audit_writer"),
    DbRoleSpec("audit-writer-tickets-role", "audit-db", "audit_writer"),
    DbRoleSpec("audit-reader-inspector-role", "audit-db", "audit_reader"),
    DbRoleSpec("scheduler-role", "scheduler-db", "scheduler_app"),
)

SERVICE_ACCESS_SPECS: tuple[ServiceAccessSpec, ...] = (
    ServiceAccessSpec(
        service_name="web-bff",
        approle_name="web-bff-role",
        policy_name="web-bff-policy",
        keycloak_client_id="web-app",
    ),
    ServiceAccessSpec(
        service_name="ai-agent",
        approle_name="ai-agent-role",
        policy_name="ai-agent-policy",
        keycloak_client_id="ai-agent",
    ),
    ServiceAccessSpec(
        service_name="agent-scheduler",
        approle_name="scheduler-role",
        policy_name="scheduler-policy",
        keycloak_client_id="agent-scheduler",
        db_roles=("scheduler-role",),
        delegation_transit_encrypt_decrypt=True,
    ),
    ServiceAccessSpec(
        service_name="mcp-gateway",
        approle_name="mcp-gateway-role",
        policy_name="mcp-gateway-policy",
        keycloak_client_id="mcp-gateway",
        read_audit_hmac=True,
        db_roles=(
            "gateway-role",
            "audit-writer-gateway-role",
            "audit-reader-inspector-role",
        ),
        transit_read=True,
        transit_sign=True,
    ),
    ServiceAccessSpec(
        service_name="tickets-mcp-server",
        approle_name="tickets-mcp-role",
        policy_name="tickets-mcp-policy",
        keycloak_client_id="tickets-mcp-server",
    ),
    ServiceAccessSpec(
        service_name="tickets-api",
        approle_name="tickets-api-role",
        policy_name="tickets-api-policy",
        read_audit_hmac=True,
        db_roles=("tickets-api-role", "audit-writer-tickets-role"),
        transit_read=True,
    ),
    ServiceAccessSpec(
        service_name="tester",
        approle_name="tester-role",
        policy_name="tester-policy",
        kv_read_all_clients=True,
        read_audit_hmac=True,
        db_roles=(
            "tickets-api-role",
            "gateway-role",
            "audit-writer-gateway-role",
            "audit-reader-inspector-role",
        ),
        transit_read=True,
        transit_sign=True,
        can_manage_leases=True,
        wrap_secret_id=False,
        single_use_secret_id=False,
        lab_only=True,
    ),
)


def active_service_specs(cfg: AppConfig) -> tuple[ServiceAccessSpec, ...]:
    """Return service access specs active for the configured lab_mode."""
    return tuple(spec for spec in SERVICE_ACCESS_SPECS if cfg.lab_mode or not spec.lab_only)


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

    @staticmethod
    def _unwrap_data(resp: httpx.Response) -> dict[str, Any]:
        resp.raise_for_status()
        body = resp.json()
        if not isinstance(body, dict) or "data" not in body or not isinstance(body["data"], dict):
            raise ValueError("OpenBao response JSON missing required 'data' object")
        return dict(body["data"])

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
        body = resp.json()
        if not isinstance(body, dict):
            raise ValueError("OpenBao read response JSON must be an object")
        return dict(body)

    def read_role_id(self, approle_mount: str, role_name: str) -> str:
        mount = approle_mount.strip("/")
        data = self._unwrap_data(self._client.get(f"/v1/auth/{mount}/role/{role_name}/role-id"))
        role_id = data.get("role_id")
        if not isinstance(role_id, str) or not role_id:
            raise ValueError(f"OpenBao role_id missing for {role_name!r}")
        return role_id

    def create_secret_id(
        self,
        approle_mount: str,
        role_name: str,
        wrap_ttl_seconds: int | None = None,
    ) -> str:
        mount = approle_mount.strip("/")
        headers: dict[str, str] = {}
        if wrap_ttl_seconds is not None:
            headers["X-Vault-Wrap-TTL"] = f"{wrap_ttl_seconds}s"
        resp = self._client.post(
            f"/v1/auth/{mount}/role/{role_name}/secret-id",
            json={},
            headers=headers,
        )
        resp.raise_for_status()
        body = resp.json()
        if not isinstance(body, dict):
            raise ValueError("OpenBao secret-id response JSON must be an object")
        if wrap_ttl_seconds is not None:
            wrap_info = body.get("wrap_info")
            token = wrap_info.get("token") if isinstance(wrap_info, dict) else None
            if not isinstance(token, str) or not token:
                raise ValueError(f"OpenBao wrap_info.token missing for {role_name!r}")
            return token
        data = body.get("data")
        secret_id = data.get("secret_id") if isinstance(data, dict) else None
        if not isinstance(secret_id, str) or not secret_id:
            raise ValueError(f"OpenBao secret_id missing for {role_name!r}")
        return secret_id


class HttpKeycloakAdminSyncClient:
    """HTTP Keycloak Admin REST client for syncing client secrets and local demo passwords."""

    def __init__(
        self,
        base_url: str,
        realm: str,
        admin_password: str,
        timeout_seconds: float,
        admin_realm: str,
        admin_client_id: str,
        admin_username: str,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._realm = realm
        self._admin_password = admin_password
        self._admin_realm = admin_realm
        self._admin_client_id = admin_client_id
        self._admin_username = admin_username
        self._client = httpx.Client(base_url=self._base_url, timeout=timeout_seconds)
        self._cached_token: str | None = None
        self._token_expires_at: float = 0.0

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> HttpKeycloakAdminSyncClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _admin_token(self) -> str:
        now = time.time()
        if self._cached_token is not None and now < (self._token_expires_at - 10.0):
            return self._cached_token
        resp = self._client.post(
            f"/realms/{self._admin_realm}/protocol/openid-connect/token",
            data={
                "grant_type": "password",
                "client_id": self._admin_client_id,
                "username": self._admin_username,
                "password": self._admin_password,
            },
        )
        resp.raise_for_status()
        token = resp.json().get("access_token")
        if not isinstance(token, str) or not token:
            raise RuntimeError("Keycloak admin login response missing access_token")
        claims = jwt.decode(token, options={"verify_signature": False})
        if "exp" not in claims:
            raise RuntimeError("Keycloak admin token missing required 'exp' claim")
        self._cached_token = token
        self._token_expires_at = float(claims["exp"])
        return token

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._admin_token()}"}

    def set_client_secret(self, client_id: str, secret: str) -> None:
        headers = self._headers()
        list_resp = self._client.get(
            f"/admin/realms/{self._realm}/clients",
            headers=headers,
            params={"clientId": client_id},
        )
        list_resp.raise_for_status()
        matches = [c for c in list_resp.json() if c.get("clientId") == client_id]
        if not matches:
            raise RuntimeError(f"Keycloak client {client_id!r} not found in realm {self._realm!r}")
        client_uuid = matches[0]["id"]

        rep_resp = self._client.get(
            f"/admin/realms/{self._realm}/clients/{client_uuid}",
            headers=headers,
        )
        rep_resp.raise_for_status()
        rep = dict(rep_resp.json())
        rep["secret"] = secret
        put_resp = self._client.put(
            f"/admin/realms/{self._realm}/clients/{client_uuid}",
            headers=headers,
            json=rep,
        )
        put_resp.raise_for_status()

    def set_user_password(self, username: str, password: str) -> None:
        headers = self._headers()
        list_resp = self._client.get(
            f"/admin/realms/{self._realm}/users",
            headers=headers,
            params={"username": username, "exact": "true"},
        )
        list_resp.raise_for_status()
        matches = [u for u in list_resp.json() if u.get("username") == username]
        if not matches:
            raise RuntimeError(f"Keycloak user {username!r} not found in realm {self._realm!r}")
        user_uuid = matches[0]["id"]

        put_resp = self._client.put(
            f"/admin/realms/{self._realm}/users/{user_uuid}/reset-password",
            headers=headers,
            json={"type": "password", "value": password, "temporary": False},
        )
        put_resp.raise_for_status()


def build_database_connections(cfg: AppConfig, postgres_password: str) -> dict[str, dict[str, Any]]:
    """Build isolated PostgreSQL connection configs for tickets, gateway, and audit databases."""
    pg = cfg.services.postgres
    base_url = f"postgresql://{{{{username}}}}:{{{{password}}}}@{pg.host}:{pg.port}"
    return {
        spec.conn_name: {
            "plugin_name": "postgresql-database-plugin",
            "connection_url": f"{base_url}/{spec.db_name}?sslmode={pg.sslmode}",
            "allowed_roles": list(spec.allowed_roles),
            "username": pg.bootstrap_user,
            "password": postgres_password,
            "verify_connection": True,
        }
        for spec in DB_CONNECTION_SPECS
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
    roles: dict[str, dict[str, Any]] = {}
    for spec in DB_ROLE_SPECS:
        creation, revocation = _pg_role_statements(spec.pg_group)
        roles[spec.role_name] = {
            "db_name": spec.conn_name,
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


def build_delegation_transit_key_spec(cfg: AppConfig) -> dict[str, Any]:
    """Build non-exportable Transit symmetric key configuration for delegation grant encryption."""
    return {
        "type": cfg.openbao.delegation_transit_key_type,
        "exportable": False,
        "allow_plaintext_backup": False,
    }


def _hcl_policy(rules: list[tuple[str, list[str]]]) -> str:
    blocks = []
    for path, caps in rules:
        cap_str = ", ".join(f'"{c}"' for c in caps)
        blocks.append(f'path "{path}" {{\n  capabilities = [{cap_str}]\n}}')
    return "\n\n".join(blocks) + "\n"


def _policy_rules_for_service(spec: ServiceAccessSpec, cfg: AppConfig) -> list[tuple[str, list[str]]]:
    kv = cfg.openbao.kv_mount.strip("/")
    db = cfg.openbao.database_mount.strip("/")
    tr = cfg.openbao.transit_mount.strip("/")
    kc_prefix = cfg.openbao.keycloak_clients_kv_prefix.strip("/")
    hmac_path = cfg.openbao.audit_hmac_kv_path.strip("/")
    hitl_key = cfg.hitl.transit_key_name

    rules: list[tuple[str, list[str]]] = []
    if spec.kv_read_all_clients:
        rules.append((f"{kv}/data/{kc_prefix}/*", ["read"]))
    elif spec.keycloak_client_id is not None:
        rules.append((f"{kv}/data/{kc_prefix}/{spec.keycloak_client_id}", ["read"]))
    if spec.read_audit_hmac:
        rules.append((f"{kv}/data/{hmac_path}", ["read"]))
    for db_role in spec.db_roles:
        rules.append((f"{db}/creds/{db_role}", ["read"]))
    if spec.transit_read:
        rules.append((f"{tr}/keys/{hitl_key}", ["read"]))
    if spec.transit_sign:
        rules.append((f"{tr}/sign/{hitl_key}", ["update"]))
    if spec.delegation_transit_encrypt_decrypt:
        deleg_key = cfg.openbao.delegation_transit_key_name
        rules.append((f"{tr}/encrypt/{deleg_key}", ["update"]))
        rules.append((f"{tr}/decrypt/{deleg_key}", ["update"]))
    if spec.can_manage_leases:
        rules.extend(
            [
                ("sys/leases/lookup", ["update"]),
                ("sys/leases/lookup/*", ["list", "update"]),
                ("sys/leases/revoke", ["update"]),
                ("auth/token/revoke-accessor", ["update"]),
            ]
        )
    return rules


def build_policies(cfg: AppConfig) -> dict[str, str]:
    """Build least-privilege HCL ACL policies derived from SERVICE_ACCESS_SPECS."""
    return {
        spec.policy_name: _hcl_policy(_policy_rules_for_service(spec, cfg))
        for spec in active_service_specs(cfg)
    }


def build_approle_specs(cfg: AppConfig) -> dict[str, dict[str, Any]]:
    """Build periodic-token AppRole definitions derived from SERVICE_ACCESS_SPECS."""
    period = f"{cfg.openbao.approle_token_period_seconds}s"
    wrap_ttl = f"{cfg.openbao.secret_id_wrap_ttl_seconds}s"
    specs: dict[str, dict[str, Any]] = {}
    for spec in active_service_specs(cfg):
        specs[spec.approle_name] = {
            "bind_secret_id": True,
            "secret_id_num_uses": 1 if spec.single_use_secret_id else 0,
            "secret_id_ttl": wrap_ttl if spec.single_use_secret_id else "0s",
            "token_period": period,
            "token_policies": [spec.policy_name],
            "token_type": "service",
        }
    return specs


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

    # Transit asymmetric key for HITL assertions (fail fast if existing key has mismatched type or invalid shape)
    transit_path = f"{tr}/keys/{cfg.hitl.transit_key_name}"
    existing_transit = client.read(transit_path)
    if existing_transit is not None:
        existing_type = extract_transit_key_type(existing_transit)
        if existing_type != cfg.hitl.transit_key_type:
            raise ValueError(
                f"Existing Transit key {cfg.hitl.transit_key_name!r} has type {existing_type!r}, "
                f"expected {cfg.hitl.transit_key_type!r}"
            )
    else:
        client.write(transit_path, build_transit_key_spec(cfg))

    # Transit symmetric key for delegation grant refresh tokens (encrypt/decrypt for scheduler-role only)
    deleg_transit_path = f"{tr}/keys/{cfg.openbao.delegation_transit_key_name}"
    existing_deleg = client.read(deleg_transit_path)
    if existing_deleg is not None:
        existing_deleg_type = extract_transit_key_type(existing_deleg)
        if existing_deleg_type != cfg.openbao.delegation_transit_key_type:
            raise ValueError(
                f"Existing Transit key {cfg.openbao.delegation_transit_key_name!r} has type "
                f"{existing_deleg_type!r}, expected {cfg.openbao.delegation_transit_key_type!r}"
            )
    else:
        client.write(deleg_transit_path, build_delegation_transit_key_spec(cfg))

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


def sync_keycloak_secrets(
    openbao: OpenBaoAdminPort,
    keycloak: KeycloakAdminSyncPort,
    cfg: AppConfig,
    demo_user_password: str,
) -> dict[str, list[str]]:
    """Generate/reuse KV v2 client secrets and sync client secrets + demo user passwords into Keycloak."""
    kv = cfg.openbao.kv_mount.strip("/")
    kc_prefix = cfg.openbao.keycloak_clients_kv_prefix.strip("/")

    synced_clients: list[str] = []
    for client_id in sorted(cfg.active_clients()):
        ccfg = cfg.active_clients()[client_id]
        if not isinstance(ccfg, ConfidentialOidcClientConfig):
            continue
        kv_path = f"{kv}/data/{kc_prefix}/{client_id}"
        existing_data = extract_kv_v2_data(openbao.read(kv_path))
        secret = existing_data.get("client_secret") if existing_data else None
        if not isinstance(secret, str) or not secret:
            secret = secrets.token_urlsafe(32)
            openbao.write(kv_path, {"data": {"client_secret": secret}})
        keycloak.set_client_secret(client_id, secret)
        synced_clients.append(client_id)

    synced_users: list[str] = []
    for username in sorted(cfg.active_seed_users()):
        keycloak.set_user_password(username, demo_user_password)
        synced_users.append(username)

    return {"clients": synced_clients, "users": synced_users}


def _write_readonly_json_atomic(target: Path, payload: dict[str, Any]) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        os.chmod(target, 0o600)
    serialized = json.dumps(payload, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=".approle.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(serialized)
        os.chmod(tmp_path, 0o400)
        os.replace(tmp_path, target)
        os.chmod(target, 0o400)
    except Exception:
        if tmp_path.exists():
            os.chmod(tmp_path, 0o600)
            tmp_path.unlink(missing_ok=True)
        raise


def deliver_approle_credentials(
    openbao: OpenBaoAdminPort,
    cfg: AppConfig,
    secrets_dir: Path,
) -> dict[str, Path]:
    """Write per-service approle.json files (0400) to tmpfs targets; wrapped tokens issued last."""
    ar = cfg.openbao.approle_mount.strip("/")
    delivered: dict[str, Path] = {}
    for spec in active_service_specs(cfg):
        role_id = openbao.read_role_id(ar, spec.approle_name)
        if spec.wrap_secret_id:
            wrapped_token = openbao.create_secret_id(
                ar,
                spec.approle_name,
                wrap_ttl_seconds=cfg.openbao.secret_id_wrap_ttl_seconds,
            )
            payload: dict[str, Any] = {
                "role_name": spec.approle_name,
                "role_id": role_id,
                "wrapped_secret_id": wrapped_token,
                "wrapped": True,
            }
        else:
            secret_id = openbao.create_secret_id(ar, spec.approle_name, wrap_ttl_seconds=None)
            payload = {
                "role_name": spec.approle_name,
                "role_id": role_id,
                "secret_id": secret_id,
                "wrapped": False,
            }
        target = secrets_dir / spec.service_name / "approle.json"
        _write_readonly_json_atomic(target, payload)
        delivered[spec.service_name] = target
    return delivered


def provision_all(
    openbao: OpenBaoAdminPort,
    keycloak: KeycloakAdminSyncPort,
    cfg: AppConfig,
    postgres_password: str,
    demo_user_password: str,
    secrets_dir: Path,
) -> dict[str, Any]:
    """Run full bootstrap sequence: OpenBao core -> Keycloak sync -> wrapped tmpfs delivery (last)."""
    provision_openbao_core(openbao, cfg, postgres_password)
    synced = sync_keycloak_secrets(openbao, keycloak, cfg, demo_user_password)
    delivered = deliver_approle_credentials(openbao, cfg, secrets_dir)
    return {"synced": synced, "delivered": {k: str(v) for k, v in delivered.items()}}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", default=None, help="Optional configuration profile override (defaults to APP_PROFILE or config.json profile).")
    parser.add_argument("--openbao-url", default=None, help="Optional OpenBao base URL override (defaults to config.json openbao.url).")
    parser.add_argument("--keycloak-url", default=None, help="Optional Keycloak internal base URL override (defaults to config.json oidc.internal_url).")
    parser.add_argument("--secrets-dir", default=None, help="Optional AppRole tmpfs delivery directory (defaults to config.json openbao.secrets_dir).")
    parser.add_argument("--core-only", action="store_true", help="Only provision OpenBao core mounts, keys, DB roles, policies, and AppRoles (skip Keycloak sync and secret_id delivery).")
    args = parser.parse_args(argv)

    cfg = load_config(profile=args.profile)
    for flag_name, raw_val in (
        ("--openbao-url", args.openbao_url),
        ("--keycloak-url", args.keycloak_url),
        ("--secrets-dir", args.secrets_dir),
    ):
        if raw_val is not None and not raw_val.strip():
            raise ValueError(f"{flag_name} must be non-empty when provided")

    openbao_url = args.openbao_url.strip() if args.openbao_url is not None else cfg.openbao.url
    keycloak_url = (
        args.keycloak_url.strip() if args.keycloak_url is not None else cfg.oidc.internal_url
    )
    secrets_dir = Path(
        args.secrets_dir.strip() if args.secrets_dir is not None else cfg.openbao.secrets_dir
    )

    required_keys = ["OPENBAO_ROOT_TOKEN", "POSTGRES_PASSWORD"]
    if not args.core_only:
        required_keys.extend(["KEYCLOAK_ADMIN_PASSWORD", "LAB_DEMO_USER_PASSWORD"])
    env_vals = validate_required_env(required_keys)

    timeout = float(cfg.timeouts.http_seconds)
    with HttpOpenBaoAdminClient(
        base_url=openbao_url,
        root_token=env_vals["OPENBAO_ROOT_TOKEN"],
        timeout_seconds=timeout,
    ) as openbao_client:
        if args.core_only:
            provision_openbao_core(openbao_client, cfg, env_vals["POSTGRES_PASSWORD"])
            print(
                f"OpenBao core provisioning complete (profile={cfg.profile}, lab_mode={cfg.lab_mode})."
            )
            return 0

        with HttpKeycloakAdminSyncClient(
            base_url=keycloak_url,
            realm=cfg.oidc.realm,
            admin_password=env_vals["KEYCLOAK_ADMIN_PASSWORD"],
            timeout_seconds=timeout,
            admin_realm=cfg.services.keycloak.admin_realm,
            admin_client_id=cfg.services.keycloak.admin_client_id,
            admin_username=cfg.services.keycloak.admin_username,
        ) as keycloak_client:
            summary = provision_all(
                openbao=openbao_client,
                keycloak=keycloak_client,
                cfg=cfg,
                postgres_password=env_vals["POSTGRES_PASSWORD"],
                demo_user_password=env_vals["LAB_DEMO_USER_PASSWORD"],
                secrets_dir=secrets_dir,
            )
    print(
        f"OpenBao + Keycloak bootstrap complete (profile={cfg.profile}, lab_mode={cfg.lab_mode}, "
        f"clients={len(summary['synced']['clients'])}, users={len(summary['synced']['users'])}, "
        f"approles={len(summary['delivered'])})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
