"""Unit tests for T-02a: single-source infra generator, --check drift, secrets, and spike parity."""

from __future__ import annotations

import json
import secrets
from pathlib import Path
from typing import Any

import pytest
import yaml

import scripts.generate_infra as gen_mod
from scripts.generate_infra import (
    APISIX_DIR,
    KC_DIR,
    build_apisix_config,
    build_realm_export,
    generate_all,
)
from scripts.secret_scan import scan_repository
from src.shared.config import load_config
from tests.spikes.render_spike_configs import build_realm_export as build_spike_realm
from tests.spikes.render_spike_configs import load_spike_config


def test_generate_check_passes_on_synced_files_and_detects_drift(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert generate_all(profile="all", check=True) == 0

    tmp_kc = tmp_path / "keycloak"
    tmp_apx = tmp_path / "apisix"
    monkeypatch.setattr(gen_mod, "KC_DIR", tmp_kc)
    monkeypatch.setattr(gen_mod, "APISIX_DIR", tmp_apx)

    assert generate_all(profile="all", check=True) == 1
    assert generate_all(profile="all", check=False) == 0
    assert generate_all(profile="all", check=True) == 0

    (tmp_kc / "realm-export.json").write_text('{"drifted": true}\n', encoding="utf-8")
    assert generate_all(profile="all", check=True) == 1


def test_generated_realms_have_zero_secrets_and_enforce_lab_mode_gating() -> None:
    default_realm = json.loads((KC_DIR / "realm-export.json").read_text(encoding="utf-8"))
    test_realm = json.loads((KC_DIR / "realm-export.test.json").read_text(encoding="utf-8"))

    for realm in (default_realm, test_realm):
        for client in realm["clients"]:
            assert "secret" not in client
            assert client["fullScopeAllowed"] is False
            assert client["directAccessGrantsEnabled"] is False
            if client.get("bearerOnly"):
                assert client["defaultClientScopes"] == []
                assert client["optionalClientScopes"] == []
            else:
                assert client["defaultClientScopes"] == ["lab-claims"]
        for user in realm["users"]:
            assert "credentials" not in user

        assert realm["defaultRole"] == {"name": "default-roles-support-lab"}
        default_composite = next(
            r for r in realm["roles"]["realm"] if r["name"] == "default-roles-support-lab"
        )
        assert default_composite["composites"]["realm"] == ["customer"]

    default_cids = {c["clientId"] for c in default_realm["clients"]}
    test_cids = {c["clientId"] for c in test_realm["clients"]}
    assert "lab-admin" not in default_cids
    assert "test-short-ttl" not in default_cids
    assert {"lab-admin", "test-short-ttl"}.issubset(test_cids)

    default_scopes = {s["name"] for s in default_realm["clientScopes"]}
    test_scopes = {s["name"] for s in test_realm["clientScopes"]}
    assert "tickets:admin_reset" not in default_scopes
    assert "tickets:admin_reset" in test_scopes

    default_roles = {r["name"] for r in default_realm["roles"]["realm"]}
    test_roles = {r["name"] for r in test_realm["roles"]["realm"]}
    assert "lab_admin" not in default_roles
    assert "lab_admin" in test_roles

    by_cid = {c["clientId"]: c for c in default_realm["clients"]}
    assert by_cid["web-app"]["attributes"]["access.token.lifespan"] == "300"
    assert by_cid["ai-agent"]["attributes"]["access.token.lifespan"] == "300"
    assert by_cid["mcp-gateway"]["attributes"]["access.token.lifespan"] == "60"
    assert by_cid["tickets-mcp-server"]["attributes"]["access.token.lifespan"] == "60"


def test_generated_apisix_configs_enforce_hardening_and_profile_limits() -> None:
    node_cfg = yaml.safe_load((APISIX_DIR / "config.yaml").read_text(encoding="utf-8"))
    assert node_cfg["apisix"]["enable_admin"] is False
    assert node_cfg["apisix"]["router"]["http"] == "radixtree_uri_with_parameter"
    assert "APISIX_SESSION_SECRET" in node_cfg["nginx_config"]["envs"]
    assert build_apisix_config(load_config()) == (APISIX_DIR / "config.yaml").read_text(encoding="utf-8")

    default_apx = yaml.safe_load((APISIX_DIR / "apisix.yaml").read_text(encoding="utf-8"))
    test_apx = yaml.safe_load((APISIX_DIR / "apisix.test.yaml").read_text(encoding="utf-8"))

    def_routes = {r["id"]: r for r in default_apx["routes"]}
    test_routes = {r["id"]: r for r in test_apx["routes"]}
    assert "tickets-admin-reset" not in def_routes
    assert "tickets-admin-reset" in test_routes
    assert len(def_routes) == 7
    assert len(test_routes) == 8

    assert def_routes["tickets-mine"]["priority"] == 10
    assert def_routes["tickets-get-one"]["uri"] == "/api/v1/tickets/:ticket_id"
    assert def_routes["tickets-triage"]["uri"] == "/api/v1/tickets/:ticket_id/triage"
    assert def_routes["tickets-refund"]["uri"] == "/api/v1/tickets/:ticket_id/refund"
    assert def_routes["tickets-delete"]["uri"] == "/api/v1/tickets/:ticket_id"

    for profile_routes, exp_count, exp_slack in (
        (def_routes, 20, 30),
        (test_routes, 100, 1),
    ):
        for r in profile_routes.values():
            assert "*" not in r["uri"][:-1], f"Unexpected mid-path wildcard in {r['uri']}"
            oidc = r["plugins"]["openid-connect"]
            assert oidc["client_secret"] == "unused-bearer-only-jwks"
            assert oidc["session"]["secret"] == "$ENV://APISIX_SESSION_SECRET"
            assert oidc["set_access_token_header"] is False
            assert oidc["accept_unsupported_alg"] is False
            assert oidc["iat_slack"] == exp_slack

            lua_src = r["plugins"]["serverless-pre-function"]["functions"][0]
            assert 'ngx.header["Content-Type"] = "application/json"' in lua_src
            assert "correlation_id" in lua_src
            assert "^[A-Za-z0-9%-]+$" in lua_src
            assert "#raw_corr <= 128" in lua_src
            assert 'return json_err(401, "INVALID_TOKEN", "Missing sub or azp claim")' in lua_src

            lim = r["plugins"]["limit-count"]
            assert lim["count"] == exp_count
            assert lim["group"] == "tickets-api"

    get_one_lua = def_routes["tickets-get-one"]["plugins"]["serverless-pre-function"]["functions"][0]
    assert "tickets:read_all" in get_one_lua
    assert "tickets:read_own" in get_one_lua


def test_generator_fails_closed_on_dangling_client_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = load_config(profile="default")
    bad_clients = dict(cfg.active_clients())
    bad_web = bad_clients["web-app"].model_copy(
        update={"optional_scopes": [*bad_clients["web-app"].optional_scopes, "tickets:admin_reset"]}
    )
    bad_clients["web-app"] = bad_web
    monkeypatch.setattr(type(cfg), "active_clients", lambda _self: bad_clients)

    with pytest.raises(ValueError, match="undeclared realm clientScope"):
        build_realm_export(cfg)


def test_shipping_realm_structural_parity_with_verified_spike_realm(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify G-2: shared clients, scopes, mappers, and mappings match Spike 0A."""
    for env_name in (
        "SPIKE_USER_PASSWORD",
        "SPIKE_WEB_APP_SECRET",
        "SPIKE_AI_AGENT_SECRET",
        "SPIKE_MCP_GW_SECRET",
        "SPIKE_TMCP_SECRET",
    ):
        monkeypatch.setenv(env_name, secrets.token_urlsafe(16))

    spike_cfg = load_spike_config()
    spike_realm: dict[str, Any] = build_spike_realm(spike_cfg)
    ship_realm: dict[str, Any] = build_realm_export(load_config(profile="test"))

    assert ship_realm["defaultRole"] == spike_realm["defaultRole"]
    assert ship_realm["registrationAllowed"] == spike_realm["registrationAllowed"]
    assert ship_realm["verifyEmail"] == spike_realm["verifyEmail"]

    spike_cs = {cs["name"]: cs for cs in spike_realm["clientScopes"]}
    ship_cs = {cs["name"]: cs for cs in ship_realm["clientScopes"]}
    assert ship_cs["lab-claims"] == spike_cs["lab-claims"]

    shared_cids = set(spike_cfg["clients"].values())
    for cid in shared_cids:
        assert ship_cs[f"aud-{cid}"] == spike_cs[f"aud-{cid}"]

    for scope_name in spike_cfg["scopes"]:
        assert ship_cs[scope_name] == spike_cs[scope_name]

    spike_clients = {c["clientId"]: c for c in spike_realm["clients"]}
    ship_clients = {c["clientId"]: c for c in ship_realm["clients"]}
    for cid in shared_cids:
        sc = spike_clients[cid]
        sh = ship_clients[cid]
        for field in (
            "bearerOnly",
            "publicClient",
            "standardFlowEnabled",
            "directAccessGrantsEnabled",
            "serviceAccountsEnabled",
            "fullScopeAllowed",
            "redirectUris",
            "defaultClientScopes",
            "optionalClientScopes",
            "attributes",
        ):
            if cid == "mcp-gateway" and field == "optionalClientScopes":
                assert "aud-tickets-mcp-mutable" in (sh.get(field) or [])
                assert [s for s in (sh.get(field) or []) if s != "aud-tickets-mcp-mutable"] == sc.get(field)
            else:
                assert sh.get(field) == sc.get(field), f"Client {cid} mismatch on {field}"

    spike_scope_maps = {
        m["clientScope"]: set(m["roles"])
        for m in spike_realm["scopeMappings"]
        if "clientScope" in m
    }
    ship_scope_maps = {
        m["clientScope"]: set(m["roles"])
        for m in ship_realm["scopeMappings"]
        if "clientScope" in m
    }
    for scope_name, roles in spike_scope_maps.items():
        assert ship_scope_maps[scope_name] == roles

    spike_client_maps = {
        m["client"]: set(m["roles"])
        for m in spike_realm["scopeMappings"]
        if "client" in m
    }
    ship_client_maps = {
        m["client"]: set(m["roles"])
        for m in ship_realm["scopeMappings"]
        if "client" in m
    }
    for cid, roles in spike_client_maps.items():
        assert ship_client_maps[cid] == roles
        assert "lab_admin" not in ship_client_maps[cid]
    assert ship_client_maps["lab-admin"] == {"lab_admin"}


def test_default_realm_matches_test_realm_minus_lab_only_entities() -> None:
    """Verify H-4: default realm equals test realm with lab-only items removed."""
    default_realm = build_realm_export(load_config(profile="default"))
    test_realm = build_realm_export(load_config(profile="test"))

    lab_cids = {"lab-admin", "test-short-ttl", "tickets-mcp-mutable"}
    lab_scopes = {
        "tickets:admin_reset",
        "aud-lab-admin",
        "aud-test-short-ttl",
        "aud-tickets-mcp-mutable",
    }
    lab_roles = {"lab_admin"}
    lab_users = {"lab-admin"}

    filtered_test = dict(test_realm)
    filtered_test["roles"] = {
        "realm": [r for r in test_realm["roles"]["realm"] if r["name"] not in lab_roles]
    }
    filtered_test["users"] = [u for u in test_realm["users"] if u["username"] not in lab_users]
    filtered_test["clientScopes"] = [
        cs for cs in test_realm["clientScopes"] if cs["name"] not in lab_scopes
    ]
    filtered_clients = []
    for c in test_realm["clients"]:
        if c["clientId"] in lab_cids:
            continue
        c_copy = dict(c)
        c_copy["optionalClientScopes"] = [
            s for s in c["optionalClientScopes"] if s not in lab_scopes
        ]
        filtered_clients.append(c_copy)
    filtered_test["clients"] = filtered_clients
    filtered_test["scopeMappings"] = [
        m
        for m in test_realm["scopeMappings"]
        if m.get("client") not in lab_cids and m.get("clientScope") not in lab_scopes
    ]
    assert default_realm == filtered_test


def test_generated_files_in_tmp_dir_pass_secret_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    monkeypatch.setattr(gen_mod, "KC_DIR", tmp_path / "keycloak")
    monkeypatch.setattr(gen_mod, "APISIX_DIR", tmp_path / "apisix")
    assert generate_all(profile="all", check=False) == 0
    assert scan_repository(tmp_path) == []
