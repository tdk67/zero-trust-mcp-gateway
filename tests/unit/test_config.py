"""Unit tests for T-01: fail-fast config loader, schemas, 10 ports, and secret_scan."""

from __future__ import annotations

import json
import secrets
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, get_type_hints

import pytest
from pydantic import ValidationError

from scripts.secret_scan import ROOT_DIR, scan_repository
from src.shared import ports
from src.shared.config import DEFAULT_CONFIG_PATH, load_config, validate_required_env
from src.shared.schemas import (
    AuditDecision,
    DbLease,
    ErrorEnvelope,
    ExchangedToken,
    HitlAssertionClaims,
    HitlStatus,
    RequestedTokenType,
)
from tests.support.clocks import FrozenClock
from tests.support.oidc_harness import HarnessSettings


def _raw_default_config() -> dict[str, Any]:
    return json.loads(DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))


def test_default_config_loads_with_security_invariants() -> None:
    cfg = load_config()
    assert cfg.profile == "default"
    assert cfg.lab_mode is False
    assert cfg.oidc.jwt_algorithms == ["RS256"]
    assert cfg.oidc.jwks_min_refresh_interval_seconds == 30
    assert cfg.oidc.scopes["tickets:refund"].cacheable is False
    assert cfg.mcp_gateway.prm_resource_uri == "http://mcp-gateway:8000/mcp"
    assert cfg.hitl.approval_ttl_seconds == 300
    assert cfg.hitl.transit_key_type == "ecdsa-p256"
    assert cfg.openbao.db_pool_max_lifetime_seconds < cfg.openbao.db_default_ttl_seconds
    assert cfg.openbao.approle_token_period_seconds == 180
    assert cfg.openbao.secret_id_wrap_ttl_seconds >= cfg.timeouts.startup_seconds
    assert cfg.openbao.secrets_dir == "/run/openbao-secrets"
    assert cfg.services.keycloak.admin_realm == "master"
    assert cfg.services.keycloak.admin_client_id == "admin-cli"
    assert cfg.services.keycloak.admin_username == "admin"
    assert cfg.services.postgres.bootstrap_user == "postgres"
    assert cfg.services.postgres.sslmode == "disable"
    assert cfg.services.postgres.databases.tickets == "tickets"
    assert cfg.services.postgres.databases.gateway == "gateway"
    assert cfg.services.postgres.databases.audit == "audit"
    assert cfg.openbao.token_renew_fraction == 0.5
    assert cfg.openbao.db_lease_rotate_fraction == 0.75
    assert cfg.openbao.renew_retry_seconds == 5
    assert cfg.openbao.db_roles.tickets_api == "tickets-api-role"

    assert "lab-admin" not in cfg.active_clients()
    assert "test-short-ttl" not in cfg.active_clients()
    assert "tickets:admin_reset" not in cfg.active_scopes()
    assert "lab_admin" not in cfg.active_roles()
    assert "lab-admin" not in cfg.active_seed_users()
    assert "tickets-mcp-mutable" not in cfg.active_servers()


def test_test_profile_applies_deterministic_overrides() -> None:
    cfg = load_config(profile="test")
    assert cfg.profile == "test"
    assert cfg.lab_mode is True
    assert cfg.oidc.jwt_leeway_seconds == 1
    assert cfg.hitl.approval_ttl_seconds == 3
    assert cfg.rate_limits.mcp_gateway.count == 10
    assert cfg.rate_limits.apisix.count == 100
    assert cfg.rate_limits.apisix.group == "tickets-api"

    assert "lab-admin" in cfg.active_clients()
    assert "test-short-ttl" in cfg.active_clients()
    assert "tickets:admin_reset" in cfg.active_scopes()
    assert "lab_admin" in cfg.active_roles()
    assert "lab-admin" in cfg.active_seed_users()
    assert "tickets-mcp-mutable" in cfg.active_servers()
    assert cfg.mcp_rate_limit_unattended.requests_per_window == 10
    assert cfg.mcp_rate_limit_unattended.window_seconds == 60


def test_scheduler_action_rejects_forbidden_unattended_tools(tmp_path: Path) -> None:
    raw = _raw_default_config()
    raw["scheduler"]["actions"]["triage_new_open_tickets"]["tool_allowlist"].append("delete_ticket")
    bad_path = tmp_path / "bad_sched.json"
    bad_path.write_text(json.dumps(raw), encoding="utf-8")

    with pytest.raises(ValidationError, match="forbidden unattended tools"):
        load_config(config_path=bad_path)


def test_missing_required_config_key_fails_fast(tmp_path: Path) -> None:
    raw = _raw_default_config()
    del raw["hitl"]
    bad_path = tmp_path / "config.json"
    bad_path.write_text(json.dumps(raw), encoding="utf-8")

    with pytest.raises(ValidationError):
        load_config(config_path=bad_path)


def test_extra_unknown_config_key_fails_fast(tmp_path: Path) -> None:
    raw = _raw_default_config()
    raw["unexpected_flag"] = True
    bad_path = tmp_path / "config.json"
    bad_path.write_text(json.dumps(raw), encoding="utf-8")

    with pytest.raises(ValidationError):
        load_config(config_path=bad_path)


def test_all_profiles_validated_at_load_time(tmp_path: Path) -> None:
    raw = _raw_default_config()
    raw["profiles"]["test"]["unexpected_nested_key"] = 123
    bad_path = tmp_path / "config.json"
    bad_path.write_text(json.dumps(raw), encoding="utf-8")

    with pytest.raises(ValidationError):
        load_config(config_path=bad_path, profile="default")


def test_adr1_ceiling_and_cacheability_invariants(tmp_path: Path) -> None:
    raw_refund = _raw_default_config()
    raw_refund["oidc"]["scopes"]["tickets:refund"]["cacheable"] = True
    p1 = tmp_path / "c1.json"
    p1.write_text(json.dumps(raw_refund), encoding="utf-8")
    with pytest.raises(ValidationError, match="cacheable"):
        load_config(config_path=p1)

    raw_agent = _raw_default_config()
    raw_agent["oidc"]["clients"]["ai-agent"]["optional_scopes"].append("tickets:refund")
    p2 = tmp_path / "c2.json"
    p2.write_text(json.dumps(raw_agent), encoding="utf-8")
    with pytest.raises(ValidationError, match="ai-agent"):
        load_config(config_path=p2)

    raw_del = _raw_default_config()
    raw_del["oidc"]["clients"]["mcp-gateway"]["optional_scopes"].append("tickets:delete")
    p3 = tmp_path / "c3.json"
    p3.write_text(json.dumps(raw_del), encoding="utf-8")
    with pytest.raises(ValidationError, match="tickets:delete"):
        load_config(config_path=p3)

    raw_url = _raw_default_config()
    raw_url["oidc"]["issuer"] = "http://wrong-host:8080/realms/support-lab"
    p4 = tmp_path / "c4.json"
    p4.write_text(json.dumps(raw_url), encoding="utf-8")
    with pytest.raises(ValidationError, match="inconsistent"):
        load_config(config_path=p4)

    raw_bearer = _raw_default_config()
    raw_bearer["oidc"]["clients"]["tickets-api"]["optional_scopes"] = ["tickets:read_all"]
    p5 = tmp_path / "c5.json"
    p5.write_text(json.dumps(raw_bearer), encoding="utf-8")
    with pytest.raises(ValidationError):
        load_config(config_path=p5)


def test_lab_only_reference_consistency_and_apisix_uri_invariants(tmp_path: Path) -> None:
    """Verify H-3 lab-only reference probes and H-1 mid-path wildcard rejection."""
    # Probe 1: non-lab client referencing lab-only operation scope
    r1 = _raw_default_config()
    r1["oidc"]["clients"]["web-app"]["optional_scopes"].append("tickets:admin_reset")
    p1 = tmp_path / "lab_scope_leak.json"
    p1.write_text(json.dumps(r1), encoding="utf-8")
    with pytest.raises(ValidationError, match="lab-only scope"):
        load_config(config_path=p1, profile="default")

    # Probe 2: non-lab client referencing lab-only audience client
    r2 = _raw_default_config()
    r2["oidc"]["clients"]["web-app"]["optional_scopes"].append("aud-lab-admin")
    p2 = tmp_path / "lab_aud_leak.json"
    p2.write_text(json.dumps(r2), encoding="utf-8")
    with pytest.raises(ValidationError, match="lab-only audience"):
        load_config(config_path=p2, profile="default")

    # Probe 3: non-lab scope referencing lab-only role
    r3 = _raw_default_config()
    r3["oidc"]["scopes"]["tickets:read_own"]["allowed_roles"].append("lab_admin")
    p3 = tmp_path / "lab_role_leak.json"
    p3.write_text(json.dumps(r3), encoding="utf-8")
    with pytest.raises(ValidationError, match="lab-only roles"):
        load_config(config_path=p3, profile="default")

    # Probe 4: non-lab APISIX route referencing lab-only scope
    r4 = _raw_default_config()
    r4["apisix"]["routes"][0]["required_scopes"] = ["tickets:admin_reset"]
    p4 = tmp_path / "lab_route_leak.json"
    p4.write_text(json.dumps(r4), encoding="utf-8")
    with pytest.raises(ValidationError, match="lab-only scope"):
        load_config(config_path=p4, profile="default")

    # Probe 5 (H-1): mid-path '*' rejected in APISIX route URI
    r5 = _raw_default_config()
    r5["apisix"]["routes"][4]["uri"] = "/api/v1/tickets/*/triage"
    p5 = tmp_path / "bad_wildcard_uri.json"
    p5.write_text(json.dumps(r5), encoding="utf-8")
    with pytest.raises(ValidationError, match="mid-path '\\*'"):
        load_config(config_path=p5)

    # Probe 6 (H-9): missing profile or profiles fails fast
    r6 = _raw_default_config()
    del r6["profile"]
    p6 = tmp_path / "missing_profile.json"
    p6.write_text(json.dumps(r6), encoding="utf-8")
    with pytest.raises(ValidationError):
        load_config(config_path=p6)

    # Probe 7 (I-2): secret_id_wrap_ttl_seconds < startup_seconds fails fast
    r7 = _raw_default_config()
    r7["openbao"]["secret_id_wrap_ttl_seconds"] = 30
    p7 = tmp_path / "short_wrap_ttl.json"
    p7.write_text(json.dumps(r7), encoding="utf-8")
    with pytest.raises(ValidationError, match="secret_id_wrap_ttl_seconds"):
        load_config(config_path=p7)

    # Probe 8 (L-2): missing services.postgres.bootstrap_user or services.keycloak.admin_realm fails fast
    r8 = _raw_default_config()
    del r8["services"]["postgres"]["bootstrap_user"]
    p8 = tmp_path / "missing_pg_user.json"
    p8.write_text(json.dumps(r8), encoding="utf-8")
    with pytest.raises(ValidationError):
        load_config(config_path=p8)

    r9 = _raw_default_config()
    del r9["services"]["keycloak"]["admin_realm"]
    p9 = tmp_path / "missing_kc_admin_realm.json"
    p9.write_text(json.dumps(r9), encoding="utf-8")
    with pytest.raises(ValidationError):
        load_config(config_path=p9)

    r10 = _raw_default_config()
    del r10["oidc"]["jwt_algorithms"]
    p10 = tmp_path / "missing_jwt_algorithms.json"
    p10.write_text(json.dumps(r10), encoding="utf-8")
    with pytest.raises(ValidationError):
        load_config(config_path=p10)

    r11 = _raw_default_config()
    r11["oidc"]["jwt_algorithms"] = ["RS256", "none"]
    p11 = tmp_path / "none_jwt_algorithm.json"
    p11.write_text(json.dumps(r11), encoding="utf-8")
    with pytest.raises(ValidationError, match="none"):
        load_config(config_path=p11)

    r12 = _raw_default_config()
    del r12["oidc"]["jwks_min_refresh_interval_seconds"]
    p12 = tmp_path / "missing_jwks_min_refresh.json"
    p12.write_text(json.dumps(r12), encoding="utf-8")
    with pytest.raises(ValidationError):
        load_config(config_path=p12)

    r13 = _raw_default_config()
    del r13["openbao"]["renew_retry_seconds"]
    p13 = tmp_path / "missing_renew_retry.json"
    p13.write_text(json.dumps(r13), encoding="utf-8")
    with pytest.raises(ValidationError):
        load_config(config_path=p13)

    r14 = _raw_default_config()
    r14["openbao"]["renew_retry_seconds"] = 30
    r14["openbao"]["approle_token_period_seconds"] = 20
    p14 = tmp_path / "bad_renew_retry_bound.json"
    p14.write_text(json.dumps(r14), encoding="utf-8")
    with pytest.raises(ValidationError, match="renew_retry_seconds"):
        load_config(config_path=p14)

    r15 = _raw_default_config()
    r15["mcp_gateway"]["servers"]["tickets-mcp-server"]["audience"] = "unknown-aud"
    p15 = tmp_path / "bad_server_aud.json"
    p15.write_text(json.dumps(r15), encoding="utf-8")
    with pytest.raises(ValidationError, match="audience"):
        load_config(config_path=p15)

    r16 = _raw_default_config()
    r16["oidc"]["clients"]["mcp-gateway"]["lab_optional_scopes"] = []
    p16 = tmp_path / "missing_gw_lab_aud.json"
    p16.write_text(json.dumps(r16), encoding="utf-8")
    with pytest.raises(ValidationError, match="aud-tickets-mcp-mutable"):
        load_config(config_path=p16)


def test_unknown_profile_raises_value_error() -> None:
    with pytest.raises(ValueError, match="Unknown configuration profile"):
        load_config(profile="nonexistent")


def test_validate_required_env_rejects_missing_or_blank_without_leaking_values() -> None:
    secret_val = secrets.token_urlsafe(16)
    other_secret = secrets.token_urlsafe(16)
    valid_pw = secrets.token_urlsafe(16)
    with pytest.raises(ValidationError) as exc_missing:
        validate_required_env(
            ["POSTGRES_PASSWORD", "OPENBAO_ROOT_TOKEN"],
            env={"POSTGRES_PASSWORD": secret_val, "OTHER_SECRET": other_secret},
        )
    assert secret_val not in str(exc_missing.value)
    assert other_secret not in str(exc_missing.value)
    assert "input_value=" not in str(exc_missing.value)

    with pytest.raises(ValidationError) as exc_blank:
        validate_required_env(
            ["POSTGRES_PASSWORD", "OTHER_SECRET"],
            env={"POSTGRES_PASSWORD": "   ", "OTHER_SECRET": secret_val},
        )
    assert secret_val not in str(exc_blank.value)
    assert "input_value=" not in str(exc_blank.value)

    ok = validate_required_env(["POSTGRES_PASSWORD"], env={"POSTGRES_PASSWORD": valid_pw})
    assert ok == {"POSTGRES_PASSWORD": valid_pw}


def test_all_10_hexagonal_ports_dtos_and_clocks() -> None:
    expected_ports = [
        "IdentityProviderPort",
        "SecretsPort",
        "ClockPort",
        "TicketRepositoryPort",
        "AuditRepositoryPort",
        "GatewayPolicyPort",
        "ToolPinRepositoryPort",
        "HitlRepositoryPort",
        "McpUpstreamPort",
        "LLMPort",
    ]
    for name in expected_ports:
        assert hasattr(ports, name), f"Missing port protocol: {name}"

    sys_clock = ports.SystemClock()
    frozen = FrozenClock(datetime(2026, 12, 11, 12, 0, 0, tzinfo=UTC))
    assert isinstance(sys_clock, ports.ClockPort)
    assert isinstance(frozen, ports.ClockPort)
    t0 = frozen.now()
    t1 = frozen.advance(5.0)
    assert (t1 - t0).total_seconds() == 5.0

    with pytest.raises(ValueError, match="timezone-aware"):
        FrozenClock(datetime(2026, 12, 11, 12, 0, 0))

    lease = DbLease(
        username="v-role",
        password=secrets.token_urlsafe(12),
        lease_id="database/creds/1",
        ttl_seconds=180,
    )
    assert lease.ttl_seconds == 180

    tok_val = secrets.token_urlsafe(12)
    ex = ExchangedToken(
        access_token=tok_val,
        expires_at=datetime(2026, 12, 11, 12, 5, 0, tzinfo=UTC),
        scope="tickets:read_all",
    )
    assert ex.scope == "tickets:read_all"

    with pytest.raises(ValidationError):
        ExchangedToken(
            access_token=tok_val,
            expires_at=datetime(2026, 12, 11, 12, 5, 0),
            scope="tickets:read_all",
        )

    err = ErrorEnvelope(error_code="DENIED", message="Blocked", correlation_id="corr-1")
    assert err.details == {}
    assert HitlStatus.EXECUTING == "EXECUTING"
    assert AuditDecision.RUG_PULL_BLOCKED == "RUG_PULL_BLOCKED"
    assert RequestedTokenType.REFRESH_TOKEN == "urn:ietf:params:oauth:token-type:refresh_token"

    sign_hints = get_type_hints(ports.SecretsPort.sign_hitl_jws)
    assert sign_hints["claims"] is HitlAssertionClaims
    ex_hints = get_type_hints(ports.IdentityProviderPort.exchange_token)
    assert ex_hints["requested_token_type"] is RequestedTokenType

    cfg = load_config(profile="test")
    hs = HarnessSettings.from_app_config(cfg)
    assert hs.admin_realm == cfg.services.keycloak.admin_realm
    assert hs.admin_client_id == cfg.services.keycloak.admin_client_id
    assert hs.admin_username == cfg.services.keycloak.admin_username
    assert hs.mailpit_api_url == cfg.testing.mailpit_front_url
    assert hs.mailpit_http_seconds == cfg.testing.mailpit_http_seconds
    assert hs.mailpit_poll_attempts == cfg.testing.mailpit_poll_attempts
    assert hs.tickets_api_client_id == cfg.apisix.audience_client_id


def test_secret_scan_detects_violations_and_passes_on_repo(tmp_path: Path) -> None:
    probe = lambda: secrets.token_hex(8)  # noqa: E731
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    (tmp_path / ".env.example").write_text(f"POSTGRES_PASSWORD={probe()}\n", encoding="utf-8")
    (tmp_path / "bad.py").write_text(
        'KEY = "' + "-----BEGIN RSA " + 'PRIVATE KEY-----"\n'
        'PATH_STR = "' + "C:\\" + "Users\\alice\\proj" + '"\n',
        encoding="utf-8",
    )
    (tmp_path / "leaked_realm.json").write_text(
        json.dumps(
            {
                "users": [
                    {
                        "username": "alice",
                        "credentials": [{"type": "password", "value": probe()}],
                    }
                ]
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (tmp_path / "inline_secret.json").write_text(
        json.dumps({"ok": 1, "secret": probe(), "api_key": probe()}) + "\n",
        encoding="utf-8",
    )
    (tmp_path / "inline_value.json").write_text(
        f'{{"value": "{probe()}", malformed_trailing\n',
        encoding="utf-8",
    )
    (tmp_path / "extra_keys.yaml").write_text(
        f"secret_id: {probe()}\ntoken: {probe()}\nprivate_key: {probe()}\n",
        encoding="utf-8",
    )
    (tmp_path / "safe_apisix.yaml").write_text(
        'client_secret: unused-bearer-only-jwks\nsession:\n  secret: "$ENV://APISIX_SESSION_SECRET"\n',
        encoding="utf-8",
    )

    findings = scan_repository(tmp_path)
    rules = {f.rule for f in findings}
    assert "NON_EMPTY_ENV_EXAMPLE" in rules
    assert "PRIVATE_KEY" in rules
    assert "ABSOLUTE_PATH" in rules
    assert "CONFIG_SECRET_LITERAL" in rules
    flagged_files = {f.relpath for f in findings}
    assert "leaked_realm.json" in flagged_files
    assert "inline_secret.json" in flagged_files
    assert "inline_value.json" in flagged_files
    assert "extra_keys.yaml" in flagged_files
    assert "safe_apisix.yaml" not in flagged_files

    assert scan_repository(ROOT_DIR) == []
