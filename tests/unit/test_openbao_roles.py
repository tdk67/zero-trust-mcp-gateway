"""Unit tests for T-02b-1: Postgres multi-DB init SQL and OpenBao core role provisioning."""

from __future__ import annotations

import re
import secrets
from pathlib import Path
from typing import Any

import httpx
import pytest

from scripts.openbao_init import (
    SERVICE_ACCESS_SPECS,
    HttpOpenBaoAdminClient,
    OpenBaoAdminPort,
    provision_openbao_core,
)
from src.shared.config import ROOT_DIR, ConfidentialOidcClientConfig, load_config


class FakeOpenBaoAdminClient:
    """In-memory OpenBaoAdminPort double for testing provisioning logic."""

    def __init__(self, timeline: list[tuple[str, str]] | None = None) -> None:
        self.mounts: dict[str, dict[str, Any]] = {}
        self.auth_methods: dict[str, dict[str, Any]] = {}
        self.store: dict[str, dict[str, Any]] = {}
        self.mount_calls: list[str] = []
        self.auth_calls: list[str] = []
        self.secret_id_requests: list[tuple[str, int | None]] = []
        self.timeline = timeline if timeline is not None else []
        self._counter = 0

    def list_mounts(self) -> dict[str, Any]:
        return dict(self.mounts)

    def enable_mount(
        self, path: str, engine_type: str, options: dict[str, Any] | None = None
    ) -> None:
        key = f"{path.strip('/')}/"
        self.mount_calls.append(key)
        self.mounts[key] = {"type": engine_type, "options": options or {}}

    def list_auth(self) -> dict[str, Any]:
        return dict(self.auth_methods)

    def enable_auth(self, path: str, auth_type: str) -> None:
        key = f"{path.strip('/')}/"
        self.auth_calls.append(key)
        self.auth_methods[key] = {"type": auth_type}

    def write(self, path: str, payload: dict[str, Any]) -> None:
        clean = path.lstrip("/")
        self.store[clean] = payload
        self.timeline.append(("openbao.write", clean))

    def read(self, path: str) -> dict[str, Any] | None:
        val = self.store.get(path.lstrip("/"))
        if val is None:
            return None
        return {"data": val}

    def read_role_id(self, approle_mount: str, role_name: str) -> str:
        role_path = f"auth/{approle_mount.strip('/')}/role/{role_name}"
        if role_path not in self.store:
            raise KeyError(f"Unknown AppRole {role_name!r}")
        self.timeline.append(("openbao.read_role_id", role_name))
        return f"role-id-{role_name}"

    def create_secret_id(
        self,
        approle_mount: str,
        role_name: str,
        wrap_ttl_seconds: int | None = None,
    ) -> str:
        role_path = f"auth/{approle_mount.strip('/')}/role/{role_name}"
        if role_path not in self.store:
            raise KeyError(f"Unknown AppRole {role_name!r}")
        self._counter += 1
        self.secret_id_requests.append((role_name, wrap_ttl_seconds))
        self.timeline.append(("openbao.create_secret_id", role_name))
        if wrap_ttl_seconds is not None:
            return f"wrapped-{role_name}-{self._counter}"
        return f"secret-id-{role_name}-{self._counter}"


def _parse_table_grants(sql: str) -> dict[str, set[str]]:
    """Parse `GRANT <privs> ON TABLES TO <roles>;` statements into per-role privilege sets."""
    grants: dict[str, set[str]] = {}
    pattern = re.compile(
        r"GRANT\s+([A-Z,\s]+?)\s+ON\s+TABLES\s+TO\s+([a-zA-Z0-9_,\s]+?)\s*;",
        re.IGNORECASE | re.DOTALL,
    )
    for priv_blob, role_blob in pattern.findall(sql):
        privs = {p.strip().upper() for p in priv_blob.split(",") if p.strip()}
        for role in (r.strip() for r in role_blob.split(",") if r.strip()):
            grants.setdefault(role, set()).update(privs)
    return grants


def test_fake_client_satisfies_openbao_admin_port() -> None:
    assert isinstance(FakeOpenBaoAdminClient(), OpenBaoAdminPort)


def test_postgres_init_sql_enforces_isolation_and_append_only_audit() -> None:
    sql_path: Path = ROOT_DIR / "infra" / "postgres" / "init-dbs.sql"
    sql = sql_path.read_text(encoding="utf-8")

    assert "REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;" in sql
    for db in ("keycloak", "tickets", "gateway", "audit", "scheduler"):
        assert f"CREATE DATABASE {db};" in sql
        assert f"REVOKE ALL ON DATABASE {db} FROM PUBLIC;" in sql

    for role in (
        "tickets_owner",
        "gateway_owner",
        "audit_owner",
        "scheduler_owner",
        "tickets_app",
        "gateway_app",
        "audit_writer",
        "audit_reader",
        "scheduler_app",
    ):
        assert f"CREATE ROLE {role} NOLOGIN;" in sql

    for owner in ("tickets_owner", "gateway_owner", "audit_owner", "scheduler_owner"):
        assert f"GRANT {owner} TO postgres;" not in sql

    table_grants = _parse_table_grants(sql)
    assert table_grants["tickets_app"] == {"SELECT", "INSERT", "UPDATE", "DELETE"}
    assert table_grants["gateway_app"] == {"SELECT", "INSERT", "UPDATE", "DELETE"}
    assert table_grants["scheduler_app"] == {"SELECT", "INSERT", "UPDATE", "DELETE"}
    assert table_grants["audit_writer"] == {"INSERT"}
    assert table_grants["audit_reader"] == {"SELECT"}
    assert "CREATE SCHEMA scheduler AUTHORIZATION scheduler_owner;" in sql
    assert "CREATE SCHEMA dbos AUTHORIZATION scheduler_owner;" in sql
    assert "GRANT USAGE ON SCHEMA scheduler, dbos TO scheduler_app;" in sql
    assert "GRANT USAGE ON SEQUENCES TO audit_writer;" in sql
    assert "GRANT USAGE, SELECT ON SEQUENCES TO audit_writer;" not in sql

    # Non-vacuity probe (I-5): verify the parser catches forbidden UPDATE/DELETE grants before TO
    bad_grants = _parse_table_grants("GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO audit_writer;")
    assert {"UPDATE", "DELETE"} <= bad_grants["audit_writer"]

    non_comment_sql = "\n".join(
        line for line in sql.splitlines() if not line.lstrip().startswith("--")
    )
    assert "PASSWORD" not in non_comment_sql.upper()


def test_openbao_core_provisioning_default_and_idempotency() -> None:
    cfg = load_config(profile="default")
    fake = FakeOpenBaoAdminClient()
    pg_pw = secrets.token_urlsafe(16)
    provision_openbao_core(fake, cfg, postgres_password=pg_pw)

    assert {"secret/", "transit/", "database/"} <= set(fake.mounts)
    assert "approle/" in fake.auth_methods

    # Transit key is non-exportable ECDSA P-256
    transit = fake.store["transit/keys/hitl-assertion"]
    assert transit == {
        "type": "ecdsa-p256",
        "exportable": False,
        "allow_plaintext_backup": False,
    }
    # Delegation grant Transit key is non-exportable AES-256-GCM96
    deleg_transit = fake.store["transit/keys/delegation-grant"]
    assert deleg_transit == {
        "type": "aes256-gcm96",
        "exportable": False,
        "allow_plaintext_backup": False,
    }

    # Audit HMAC key created
    hmac_doc = fake.store["secret/data/audit/hmac-key"]
    hmac_hex = hmac_doc["data"]["key_hex"]
    assert len(hmac_hex) == 64

    # Idempotent re-run does not re-enable mounts/auth or overwrite existing HMAC key
    provision_openbao_core(fake, cfg, postgres_password=pg_pw)
    assert len(fake.mount_calls) == 3
    assert len(fake.auth_calls) == 1
    assert fake.store["secret/data/audit/hmac-key"]["data"]["key_hex"] == hmac_hex

    # 4 isolated DB connections (L-2: bootstrap_user and sslmode from config.json)
    tickets_conn = fake.store["database/config/tickets-db"]
    gateway_conn = fake.store["database/config/gateway-db"]
    audit_conn = fake.store["database/config/audit-db"]
    scheduler_conn = fake.store["database/config/scheduler-db"]
    assert tickets_conn["username"] == cfg.services.postgres.bootstrap_user
    assert f"?sslmode={cfg.services.postgres.sslmode}" in tickets_conn["connection_url"]
    assert tickets_conn["allowed_roles"] == ["tickets-api-role"]
    assert gateway_conn["allowed_roles"] == ["gateway-role"]
    assert scheduler_conn["allowed_roles"] == ["scheduler-role"]
    assert audit_conn["allowed_roles"] == [
        "audit-writer-gateway-role",
        "audit-writer-tickets-role",
        "audit-reader-inspector-role",
    ]
    assert tickets_conn["plugin_name"] == "postgresql-database-plugin"

    # 6 dynamic PG roles with <=300s TTLs & pg_terminate_backend revocation
    expected_pg_roles = {
        "tickets-api-role": ("tickets-db", "tickets_app"),
        "gateway-role": ("gateway-db", "gateway_app"),
        "audit-writer-gateway-role": ("audit-db", "audit_writer"),
        "audit-writer-tickets-role": ("audit-db", "audit_writer"),
        "audit-reader-inspector-role": ("audit-db", "audit_reader"),
        "scheduler-role": ("scheduler-db", "scheduler_app"),
    }
    for rname, (db_name, pg_group) in expected_pg_roles.items():
        r = fake.store[f"database/roles/{rname}"]
        assert r["db_name"] == db_name
        assert r["default_ttl"] == "180s"
        assert r["max_ttl"] == "300s"
        assert any(f"GRANT {pg_group}" in s for s in r["creation_statements"])
        rev_sql = "\n".join(r["revocation_statements"])
        assert "pg_terminate_backend" in rev_sql
        assert f"REVOKE {pg_group}" in rev_sql
        assert 'DROP ROLE IF EXISTS "{{name}}"' in rev_sql

    # Exactly 6 periodic-token AppRoles in default profile (no tester-role, no token_max_ttl)
    approles = {k for k in fake.store if k.startswith("auth/approle/role/")}
    assert approles == {
        "auth/approle/role/web-bff-role",
        "auth/approle/role/ai-agent-role",
        "auth/approle/role/scheduler-role",
        "auth/approle/role/mcp-gateway-role",
        "auth/approle/role/tickets-mcp-role",
        "auth/approle/role/tickets-api-role",
    }
    for key in approles:
        role_cfg = fake.store[key]
        assert role_cfg["bind_secret_id"] is True
        assert role_cfg["secret_id_num_uses"] == 1
        assert role_cfg["secret_id_ttl"] == "120s"
        assert role_cfg["token_period"] == "180s"
        assert "token_max_ttl" not in role_cfg
        assert "token_explicit_max_ttl" not in role_cfg

    # Least-privilege policy checks (allowed + forbidden)
    web_pol = fake.store["sys/policies/acl/web-bff-policy"]["policy"]
    assert "secret/data/keycloak/clients/web-app" in web_pol
    assert "database/" not in web_pol
    assert "transit/" not in web_pol

    agent_pol = fake.store["sys/policies/acl/ai-agent-policy"]["policy"]
    assert "secret/data/keycloak/clients/ai-agent" in agent_pol
    assert "database/" not in agent_pol
    assert "transit/" not in agent_pol

    sched_pol = fake.store["sys/policies/acl/scheduler-policy"]["policy"]
    assert "secret/data/keycloak/clients/agent-scheduler" in sched_pol
    assert "database/creds/scheduler-role" in sched_pol
    assert "transit/encrypt/delegation-grant" in sched_pol
    assert "transit/decrypt/delegation-grant" in sched_pol
    assert "hitl-assertion" not in sched_pol
    assert "audit/hmac-key" not in sched_pol
    assert "secret/data/internal/gateway-scheduler-key" in sched_pol
    for other_pol_name in ("web-bff-policy", "ai-agent-policy", "mcp-gateway-policy", "tickets-mcp-policy", "tickets-api-policy"):
        assert "delegation-grant" not in fake.store[f"sys/policies/acl/{other_pol_name}"]["policy"]
    for no_internal_auth_pol in ("web-bff-policy", "ai-agent-policy", "tickets-mcp-policy", "tickets-api-policy"):
        assert "gateway-scheduler-key" not in fake.store[f"sys/policies/acl/{no_internal_auth_pol}"]["policy"]

    tmcp_pol = fake.store["sys/policies/acl/tickets-mcp-policy"]["policy"]
    assert "secret/data/keycloak/clients/tickets-mcp-server" in tmcp_pol
    assert "transit/" not in tmcp_pol
    assert "database/" not in tmcp_pol

    tapi_pol = fake.store["sys/policies/acl/tickets-api-policy"]["policy"]
    assert "transit/keys/hitl-assertion" in tapi_pol
    assert "database/creds/tickets-api-role" in tapi_pol
    assert "database/creds/audit-writer-tickets-role" in tapi_pol
    assert "secret/data/audit/hmac-key" in tapi_pol
    assert "transit/sign" not in tapi_pol

    mgw_pol = fake.store["sys/policies/acl/mcp-gateway-policy"]["policy"]
    assert "transit/sign/hitl-assertion" in mgw_pol
    assert "transit/keys/hitl-assertion" in mgw_pol
    assert "database/creds/gateway-role" in mgw_pol
    assert "database/creds/audit-writer-gateway-role" in mgw_pol
    assert "database/creds/audit-reader-inspector-role" in mgw_pol
    assert "secret/data/keycloak/clients/mcp-gateway" in mgw_pol
    assert "secret/data/audit/hmac-key" in mgw_pol
    assert "secret/data/internal/gateway-scheduler-key" in mgw_pol

    # Every active runtime confidential client has exactly one non-tester policy reading its KV path
    active_conf = [
        cid
        for cid, ccfg in cfg.active_clients().items()
        if isinstance(ccfg, ConfidentialOidcClientConfig)
    ]
    runtime_policies = [
        fake.store[f"sys/policies/acl/{spec.policy_name}"]["policy"]
        for spec in SERVICE_ACCESS_SPECS
        if not spec.lab_only
    ]
    for cid in active_conf:
        kv_path = f"secret/data/keycloak/clients/{cid}"
        readers = [pol for pol in runtime_policies if kv_path in pol]
        assert len(readers) == 1, f"Expected exactly 1 runtime policy reading {kv_path}, got {len(readers)}"


def test_openbao_core_provisioning_test_profile_adds_tester_role() -> None:
    cfg = load_config(profile="test")
    assert cfg.lab_mode is True
    fake = FakeOpenBaoAdminClient()
    provision_openbao_core(fake, cfg, postgres_password=secrets.token_urlsafe(16))

    tester_role = fake.store["auth/approle/role/tester-role"]
    assert tester_role["token_period"] == "180s"
    assert tester_role["secret_id_num_uses"] == 0
    assert tester_role["secret_id_ttl"] == "0s"
    assert "token_max_ttl" not in tester_role

    tester_pol = fake.store["sys/policies/acl/tester-policy"]["policy"]
    assert "secret/data/keycloak/clients/*" in tester_pol
    assert "secret/data/audit/hmac-key" in tester_pol
    assert "database/creds/tickets-api-role" in tester_pol
    assert "database/creds/gateway-role" in tester_pol
    assert "database/creds/audit-writer-gateway-role" in tester_pol
    assert "database/creds/audit-reader-inspector-role" in tester_pol
    assert "database/creds/scheduler-role" in tester_pol
    assert "sys/leases/lookup/*" in tester_pol
    assert "sys/leases/revoke" in tester_pol
    assert "auth/token/revoke-accessor" in tester_pol
    assert "transit/keys/hitl-assertion" in tester_pol
    assert "transit/sign/hitl-assertion" in tester_pol
    assert "delegation-grant" not in tester_pol


def test_transit_key_type_mismatch_and_malformed_shapes_raise_value_error() -> None:
    cfg = load_config(profile="default")
    fake = FakeOpenBaoAdminClient()
    fake.write("transit/keys/hitl-assertion", {"type": "ed25519"})

    with pytest.raises(ValueError, match="mismatched|type"):
        provision_openbao_core(fake, cfg, postgres_password=secrets.token_urlsafe(16))

    # L-1: malformed Transit read missing data.type must fail fast instead of skipping
    bad_shape = FakeOpenBaoAdminClient()
    bad_shape.write("transit/keys/hitl-assertion", {"unexpected": 1})
    with pytest.raises(ValueError, match="Transit key response shape"):
        provision_openbao_core(bad_shape, cfg, postgres_password=secrets.token_urlsafe(16))


def test_http_openbao_unwrap_data_raises_when_data_missing() -> None:
    resp = httpx.Response(200, json={"errors": []}, request=httpx.Request("GET", "http://openbao:8200/v1/sys/mounts"))
    with pytest.raises(ValueError, match="missing required 'data'"):
        HttpOpenBaoAdminClient._unwrap_data(resp)
