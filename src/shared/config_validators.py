"""Cross-field security invariant validators extracted from `src.shared.config`."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from src.shared.config_scheduler import validate_milestone_d_invariants

if TYPE_CHECKING:
    from src.shared.config import AppConfig


def validate_core_invariants(cfg: AppConfig) -> None:
    """Validate OIDC, OpenBao, gateway, APISIX, and ADR-1 invariants on AppConfig."""
    if any(alg.lower() == "none" for alg in cfg.oidc.jwt_algorithms):
        raise ValueError("oidc.jwt_algorithms must not include 'none'")

    non_cacheable_scopes = (
        "tickets:refund",
        "tickets:delete",
        "hitl:decide",
        "audit:read",
        "grants:manage",
        "tickets:admin_reset",
    )
    for sc in non_cacheable_scopes:
        if sc not in cfg.oidc.scopes:
            raise ValueError(f"oidc.scopes must declare {sc!r}")
        if cfg.oidc.scopes[sc].cacheable:
            raise ValueError(f"oidc.scopes[{sc!r}].cacheable must be false")

    front = cfg.oidc.front_url.rstrip("/")
    internal = cfg.oidc.internal_url.rstrip("/")
    realm = cfg.oidc.realm
    expected_urls = {
        "issuer": f"{front}/realms/{realm}",
        "jwks_uri": f"{internal}/realms/{realm}/protocol/openid-connect/certs",
        "token_endpoint": f"{internal}/realms/{realm}/protocol/openid-connect/token",
        "discovery_url": f"{internal}/realms/{realm}/.well-known/openid-configuration",
    }
    for attr, expected in expected_urls.items():
        actual = getattr(cfg.oidc, attr)
        if actual != expected:
            raise ValueError(f"oidc.{attr}={actual!r} inconsistent with expected {expected!r}")

    if not (
        cfg.openbao.db_pool_max_lifetime_seconds
        < cfg.openbao.db_default_ttl_seconds
        <= cfg.openbao.db_max_ttl_seconds
        <= 300
    ):
        raise ValueError(
            "openbao DB TTL invariant violated: pool_max_lifetime < db_default_ttl <= db_max_ttl <= 300"
        )

    if not (10 <= cfg.openbao.approle_token_period_seconds <= 300):
        raise ValueError(
            "openbao AppRole periodic token invariant violated: 10 <= approle_token_period_seconds <= 300"
        )
    if cfg.openbao.renew_retry_seconds >= cfg.openbao.approle_token_period_seconds:
        raise ValueError(
            "openbao.renew_retry_seconds must be < openbao.approle_token_period_seconds"
        )
    if cfg.openbao.secret_id_wrap_ttl_seconds < cfg.timeouts.startup_seconds:
        raise ValueError(
            "openbao.secret_id_wrap_ttl_seconds must be >= timeouts.startup_seconds"
        )

    lab_roles_set = set(cfg.oidc.lab_roles)
    valid_roles = set(cfg.oidc.roles) | lab_roles_set
    for scope_name, scope_cfg in cfg.oidc.scopes.items():
        unknown = set(scope_cfg.allowed_roles) - valid_roles
        if unknown:
            raise ValueError(f"Scope {scope_name!r} references unknown roles: {sorted(unknown)}")
        if not scope_cfg.lab_only:
            leaked_roles = set(scope_cfg.allowed_roles) & lab_roles_set
            if leaked_roles:
                raise ValueError(
                    f"Non-lab scope {scope_name!r} references lab-only roles: {sorted(leaked_roles)}"
                )

    if cfg.oidc.offline_session_idle_timeout_seconds > cfg.oidc.offline_session_max_lifespan_seconds:
        raise ValueError(
            "oidc.offline_session_idle_timeout_seconds must be <= oidc.offline_session_max_lifespan_seconds"
        )
    unknown_offline_roles = set(cfg.oidc.offline_eligible_roles) - set(cfg.oidc.roles)
    if unknown_offline_roles:
        raise ValueError(
            f"oidc.offline_eligible_roles references unknown roles: {sorted(unknown_offline_roles)}"
        )
    if "customer" in cfg.oidc.offline_eligible_roles:
        raise ValueError("oidc.offline_eligible_roles must not include 'customer'")

    seen_subs: set[str] = set()
    for uname, ucfg in cfg.oidc.seed_users.items():
        if ucfg.sub in seen_subs:
            raise ValueError(f"Duplicate seed user sub: {ucfg.sub!r}")
        seen_subs.add(ucfg.sub)
        if ucfg.role not in valid_roles:
            raise ValueError(f"Seed user {uname!r} references unknown role: {ucfg.role!r}")
        if not ucfg.lab_only and ucfg.role in lab_roles_set:
            raise ValueError(f"Non-lab seed user {uname!r} references lab-only role: {ucfg.role!r}")

    if cfg.tickets.default_page_size > cfg.tickets.max_page_size:
        raise ValueError("tickets.default_page_size must be <= tickets.max_page_size")
    unknown_see_all = set(cfg.mcp_gateway.telemetry_see_all_roles) - set(cfg.oidc.roles)
    if unknown_see_all:
        raise ValueError(
            f"mcp_gateway.telemetry_see_all_roles references unknown roles: {sorted(unknown_see_all)}"
        )

    valid_clients = set(cfg.oidc.clients.keys())
    valid_scopes = set(cfg.oidc.scopes.keys())

    for role_key, cid in cfg.oidc.client_ids.model_dump().items():
        if cid not in valid_clients:
            raise ValueError(
                f"oidc.client_ids.{role_key}={cid!r} is not declared in oidc.clients"
            )

    if cfg.hitl.assertion_issuer not in valid_clients:
        raise ValueError(
            f"hitl.assertion_issuer={cfg.hitl.assertion_issuer!r} is not declared in oidc.clients"
        )
    if not (
        cfg.openbao.db_pool_min_size
        <= cfg.openbao.db_pool_audit_max_size
        <= cfg.openbao.db_pool_max_size
    ):
        raise ValueError(
            "openbao DB pool invariant violated: db_pool_min_size <= db_pool_audit_max_size <= db_pool_max_size"
        )

    client_all_scopes: dict[str, set[str]] = {}
    client_lab_scopes: dict[str, set[str]] = {}
    for cid, ccfg in cfg.oidc.clients.items():
        if ccfg.client_type == "bearer_only":
            client_all_scopes[cid] = set()
            client_lab_scopes[cid] = set()
            continue
        base_scopes = set(ccfg.default_scopes) | set(ccfg.optional_scopes)
        lab_scopes = set(ccfg.lab_optional_scopes)
        client_all_scopes[cid] = base_scopes
        client_lab_scopes[cid] = lab_scopes

        for is_lab_bucket, scope_bucket in ((False, base_scopes), (True, lab_scopes)):
            for scope_name in scope_bucket:
                if scope_name in (cfg.oidc.claims_scope_name, cfg.oidc.offline_scope):
                    continue
                if scope_name.startswith("aud-"):
                    target = scope_name.removeprefix("aud-")
                    if target not in valid_clients:
                        raise ValueError(
                            f"Client {cid!r} references unknown audience client {target!r} in {scope_name!r}"
                        )
                    if (not is_lab_bucket and not ccfg.lab_only) and cfg.oidc.clients[target].lab_only:
                        raise ValueError(
                            f"Non-lab client {cid!r} references lab-only audience target {target!r}"
                        )
                elif scope_name not in valid_scopes:
                    raise ValueError(
                        f"Client {cid!r} references undeclared scope {scope_name!r}"
                    )
                elif (not is_lab_bucket and not ccfg.lab_only) and cfg.oidc.scopes[scope_name].lab_only:
                    raise ValueError(
                        f"Non-lab client {cid!r} references lab-only scope {scope_name!r}"
                    )

    gw_cid = cfg.oidc.client_ids.mcp_gateway
    for sid, scfg in cfg.mcp_gateway.servers.items():
        if scfg.audience not in valid_clients:
            raise ValueError(
                f"mcp_gateway.servers[{sid!r}].audience={scfg.audience!r} not in oidc.clients"
            )
        if not scfg.lab_only and cfg.oidc.clients[scfg.audience].lab_only:
            raise ValueError(
                f"Non-lab MCP server {sid!r} references lab-only audience {scfg.audience!r}"
            )
        needed_aud_scope = f"aud-{scfg.audience}"
        if scfg.lab_only:
            if needed_aud_scope not in (client_all_scopes[gw_cid] | client_lab_scopes[gw_cid]):
                raise ValueError(
                    f"mcp-gateway missing {needed_aud_scope!r} for server {sid!r}"
                )
        elif needed_aud_scope not in client_all_scopes[gw_cid]:
            raise ValueError(
                f"mcp-gateway non-lab scopes missing {needed_aud_scope!r} for server {sid!r}"
            )

    for sid in cfg.mcp_gateway.servers:
        if "." in sid:
            raise ValueError(f"mcp_gateway.servers key {sid!r} must not contain '.'")
    for tname, sname in cfg.mcp_gateway.tool_scopes.items():
        if "." in tname:
            raise ValueError(f"mcp_gateway.tool_scopes key {tname!r} must not contain '.'")
        if sname not in valid_scopes:
            raise ValueError(
                f"mcp_gateway.tool_scopes[{tname!r}] references unknown scope {sname!r}"
            )
    for pin_key, digest in cfg.mcp_gateway.tool_pins.items():
        if "." not in pin_key:
            raise ValueError(
                f"mcp_gateway.tool_pins key {pin_key!r} must use '<server_id>.<tool_name>'"
            )
        pin_server, pin_tool = pin_key.split(".", 1)
        if not pin_server or not pin_tool or "." in pin_tool:
            raise ValueError(
                f"mcp_gateway.tool_pins key {pin_key!r} must have non-empty dot-free server_id and tool_name"
            )
        if re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            raise ValueError(
                f"mcp_gateway.tool_pins[{pin_key!r}] must be a 64-char lowercase hex SHA-256 digest"
            )
    for tname in cfg.mcp_gateway.hitl_tools:
        if tname not in cfg.mcp_gateway.tool_scopes:
            raise ValueError(
                f"mcp_gateway.hitl_tools references undeclared tool {tname!r}"
            )
    for sname in (*cfg.mcp_gateway.discovery_scopes, *cfg.mcp_gateway.prm_excluded_scopes):
        if sname not in valid_scopes:
            raise ValueError(f"mcp_gateway references undeclared scope {sname!r}")
    for pname, pattern in (
        ("ssn_regex", cfg.mcp_gateway.pii_patterns.ssn_regex),
        ("email_regex", cfg.mcp_gateway.pii_patterns.email_regex),
        ("card_candidate_regex", cfg.mcp_gateway.pii_patterns.card_candidate_regex),
    ):
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ValueError(f"mcp_gateway.pii_patterns.{pname} invalid regex: {exc}") from exc
    for idx, pattern in enumerate(cfg.mcp_gateway.injection_marker_patterns):
        try:
            re.compile(pattern, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(
                f"mcp_gateway.injection_marker_patterns[{idx}] invalid regex: {exc}"
            ) from exc

    if cfg.apisix.audience_client_id not in valid_clients:
        raise ValueError(
            f"apisix.audience_client_id {cfg.apisix.audience_client_id!r} not in oidc.clients"
        )
    seen_route_ids: set[str] = set()
    for route in cfg.apisix.routes:
        if route.id in seen_route_ids:
            raise ValueError(f"Duplicate APISIX route id: {route.id!r}")
        seen_route_ids.add(route.id)
        if not route.methods:
            raise ValueError(f"APISIX route {route.id!r} must declare at least one HTTP method")
        if not route.required_scopes and not route.any_of_scopes:
            raise ValueError(
                f"APISIX route {route.id!r} must declare required_scopes or any_of_scopes"
            )
        if "*" in route.uri[:-1]:
            raise ValueError(
                f"APISIX route {route.id!r} has mid-path '*' in uri {route.uri!r}; use parameter segments instead"
            )
        if "/:" in route.uri and cfg.apisix.router_http != "radixtree_uri_with_parameter":
            raise ValueError(
                f"APISIX route {route.id!r} uses parameter URI {route.uri!r} requiring router_http='radixtree_uri_with_parameter'"
            )
        for sname in (*route.required_scopes, *route.any_of_scopes):
            if sname not in valid_scopes:
                raise ValueError(
                    f"APISIX route {route.id!r} references undeclared scope {sname!r}"
                )
            if not route.lab_only and cfg.oidc.scopes[sname].lab_only:
                raise ValueError(
                    f"Non-lab APISIX route {route.id!r} references lab-only scope {sname!r}"
                )

    if cfg.hitl.decide_scope not in valid_scopes:
        raise ValueError(
            f"hitl.decide_scope references undeclared scope {cfg.hitl.decide_scope!r}"
        )

    cids = cfg.oidc.client_ids
    for req_client in (
        cids.web_app,
        cids.ai_agent,
        cids.agent_scheduler,
        cids.mcp_gateway,
        cids.tickets_mcp_server,
    ):
        if req_client not in client_all_scopes:
            raise ValueError(f"Missing required OIDC client {req_client!r}")

    forbidden_agent = client_all_scopes[cids.ai_agent] & {
        "tickets:refund",
        "tickets:delete",
        cfg.hitl.decide_scope,
    }
    if forbidden_agent:
        raise ValueError(
            f"{cids.ai_agent} must never hold privileged scopes: {sorted(forbidden_agent)}"
        )

    validate_milestone_d_invariants(cfg, valid_scopes, client_all_scopes)

    delete_holders = {
        cid for cid, scs in client_all_scopes.items() if "tickets:delete" in scs
    }
    if delete_holders != {cids.web_app}:
        raise ValueError(
            f"tickets:delete must be held only by {cids.web_app}, got {sorted(delete_holders)}"
        )

    refund_holders = {
        cid for cid, scs in client_all_scopes.items() if "tickets:refund" in scs
    }
    expected_refund_holders = {
        cids.web_app,
        cids.mcp_gateway,
        cids.tickets_mcp_server,
    }
    if refund_holders != expected_refund_holders:
        raise ValueError(
            f"tickets:refund holders must be {sorted(expected_refund_holders)}, got {sorted(refund_holders)}"
        )

    required_aud_edges = {
        cids.web_app: {
            f"aud-{cids.web_app}",
            f"aud-{cids.tickets_api}",
            f"aud-{cids.mcp_gateway_hitl}",
            f"aud-{cids.mcp_gateway_telemetry}",
            f"aud-{cids.ai_agent}",
            f"aud-{cids.agent_scheduler_api}",
        },
        cids.ai_agent: {f"aud-{cids.mcp_gateway}"},
        cids.agent_scheduler: {f"aud-{cids.mcp_gateway}"},
        cids.mcp_gateway: {f"aud-{cids.tickets_mcp_server}"},
        cids.tickets_mcp_server: {f"aud-{cids.tickets_api}"},
    }
    for cid, needed in required_aud_edges.items():
        missing = needed - client_all_scopes[cid]
        if missing:
            raise ValueError(f"Client {cid!r} missing required audience scopes: {sorted(missing)}")
