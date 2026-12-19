"""Declarative OpenBao ACL policy, DB role, and AppRole builders."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from src.shared.config import AppConfig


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
    read_scheduler_internal_auth: bool = False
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
        read_scheduler_internal_auth=True,
        delegation_transit_encrypt_decrypt=True,
    ),
    ServiceAccessSpec(
        service_name="mcp-gateway",
        approle_name="mcp-gateway-role",
        policy_name="mcp-gateway-policy",
        keycloak_client_id="mcp-gateway",
        read_audit_hmac=True,
        read_scheduler_internal_auth=True,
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
            "scheduler-role",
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
    if spec.read_scheduler_internal_auth:
        internal_auth_path = cfg.openbao.scheduler_internal_auth_kv_path.strip("/")
        rules.append((f"{kv}/data/{internal_auth_path}", ["read"]))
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
                ("sys/leases/lookup", ["update", "sudo"]),
                ("sys/leases/lookup/*", ["list", "update", "sudo"]),
                ("sys/leases/revoke", ["update", "sudo"]),
                ("auth/token/revoke-accessor", ["update", "sudo"]),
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
