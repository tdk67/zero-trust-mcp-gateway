"""Single-source declarative infra generator for Keycloak realm and Apache APISIX configs."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import yaml

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.shared.config import (  # noqa: E402
    AppConfig,
    BearerOnlyOidcClientConfig,
    ConfidentialOidcClientConfig,
    load_config,
)

KC_DIR = ROOT_DIR / "infra" / "keycloak"
APISIX_DIR = ROOT_DIR / "infra" / "apisix"


def _aud_scope(target_client_id: str) -> dict[str, Any]:
    return {
        "name": f"aud-{target_client_id}",
        "protocol": "openid-connect",
        "attributes": {"include.in.token.scope": "false"},
        "protocolMappers": [
            {
                "name": f"aud-mapper-{target_client_id}",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-audience-mapper",
                "config": {
                    "included.client.audience": target_client_id,
                    "id.token.claim": "false",
                    "access.token.claim": "true",
                },
            }
        ],
    }


def _op_scope(scope_name: str) -> dict[str, Any]:
    return {
        "name": scope_name,
        "protocol": "openid-connect",
        "attributes": {"include.in.token.scope": "true"},
        "protocolMappers": [],
    }


def _offline_scope(scope_name: str) -> dict[str, Any]:
    return {
        "name": scope_name,
        "protocol": "openid-connect",
        "attributes": {
            "include.in.token.scope": "true",
            "display.on.consent.screen": "true",
        },
        "protocolMappers": [],
    }


def _claims_scope(claims_scope_name: str) -> dict[str, Any]:
    return {
        "name": claims_scope_name,
        "protocol": "openid-connect",
        "attributes": {"include.in.token.scope": "false"},
        "protocolMappers": [
            {
                "name": "sub-mapper",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-sub-mapper",
                "config": {
                    "id.token.claim": "true",
                    "access.token.claim": "true",
                },
            },
            {
                "name": "realm-roles-mapper",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-usermodel-realm-role-mapper",
                "config": {
                    "claim.name": "realm_access.roles",
                    "jsonType.label": "String",
                    "multivalued": "true",
                    "id.token.claim": "true",
                    "access.token.claim": "true",
                    "userinfo.token.claim": "true",
                },
            },
            {
                "name": "email-verified-mapper",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-usermodel-property-mapper",
                "config": {
                    "user.attribute": "emailVerified",
                    "claim.name": "email_verified",
                    "jsonType.label": "boolean",
                    "id.token.claim": "true",
                    "access.token.claim": "true",
                    "userinfo.token.claim": "true",
                },
            },
            {
                "name": "email-mapper",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-usermodel-property-mapper",
                "config": {
                    "user.attribute": "email",
                    "claim.name": "email",
                    "jsonType.label": "String",
                    "id.token.claim": "true",
                    "access.token.claim": "true",
                    "userinfo.token.claim": "true",
                },
            },
            {
                "name": "sid-mapper",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-usersessionmodel-note-mapper",
                "config": {
                    "user.session.note": "AUTH_SESSION_ID",
                    "claim.name": "sid",
                    "jsonType.label": "String",
                    "id.token.claim": "true",
                    "access.token.claim": "true",
                },
            },
        ],
    }


def _confidential_client(
    cid: str, ccfg: ConfidentialOidcClientConfig, *, lab_mode: bool
) -> dict[str, Any]:
    attrs: dict[str, str] = {
        "access.token.lifespan": str(ccfg.access_token_lifespan_seconds),
    }
    if ccfg.exchange_enabled:
        attrs["standard.token.exchange.enabled"] = "true"
        attrs["standard.token.exchange.enableRefreshRequestedTokenType"] = "SAME_SESSION"
    if ccfg.standard_flow:
        attrs["pkce.code.challenge.method"] = "S256"
    if ccfg.offline_session_max_lifespan_seconds is not None:
        attrs["client.offline.session.max.lifespan"] = str(ccfg.offline_session_max_lifespan_seconds)
    if ccfg.offline_session_idle_timeout_seconds is not None:
        attrs["client.offline.session.idle.timeout"] = str(ccfg.offline_session_idle_timeout_seconds)
    optional_scopes = list(ccfg.optional_scopes)
    if lab_mode:
        for sc in ccfg.lab_optional_scopes:
            if sc not in optional_scopes:
                optional_scopes.append(sc)
    client_doc: dict[str, Any] = {
        "clientId": cid,
        "enabled": True,
        "publicClient": False,
        "clientAuthenticatorType": "client-secret",
        "standardFlowEnabled": ccfg.standard_flow,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": False,
        "fullScopeAllowed": False,
        "redirectUris": list(ccfg.redirect_uris),
        "defaultClientScopes": list(ccfg.default_scopes),
        "optionalClientScopes": optional_scopes,
        "attributes": attrs,
    }
    if ccfg.consent_required:
        client_doc["consentRequired"] = True
    return client_doc


def _resource_only_client(cid: str) -> dict[str, Any]:
    return {
        "clientId": cid,
        "enabled": True,
        "bearerOnly": True,
        "publicClient": False,
        "standardFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": False,
        "fullScopeAllowed": False,
        "redirectUris": [],
        "defaultClientScopes": [],
        "optionalClientScopes": [],
        "attributes": {},
    }


def build_realm_export(cfg: AppConfig) -> dict[str, Any]:
    """Render Keycloak realm export JSON dict with zero plaintext secrets or passwords."""
    active_clients = cfg.active_clients()
    active_scopes = cfg.active_scopes()
    active_roles = cfg.active_roles()
    active_users = cfg.active_seed_users()

    client_scopes = [
        _claims_scope(cfg.oidc.claims_scope_name),
        _offline_scope(cfg.oidc.offline_scope),
        *[_aud_scope(cid) for cid in active_clients],
        *[_op_scope(sname) for sname in active_scopes],
    ]

    offline_eligible = set(cfg.oidc.offline_eligible_roles)
    # Assign `offline_access` via a dedicated group instead of making staff roles composites
    # of `offline_access`: on Keycloak 26.7.5, a composite realm role whose child is mapped by
    # the `offline_access` clientScope bypasses clientScope->role filtering for all scopes.
    users = []
    for uname, ucfg in active_users.items():
        user_doc: dict[str, Any] = {
            "id": ucfg.sub,
            "username": uname,
            "email": ucfg.email,
            "firstName": uname.replace("-", " ").title(),
            "lastName": "Lab",
            "enabled": True,
            "emailVerified": True,
            "realmRoles": [ucfg.role],
        }
        if ucfg.role in offline_eligible:
            user_doc["groups"] = ["/staff-offline"]
        users.append(user_doc)

    clients: list[dict[str, Any]] = []
    confidential_cids: list[str] = []
    for cid, ccfg in active_clients.items():
        if isinstance(ccfg, ConfidentialOidcClientConfig):
            clients.append(_confidential_client(cid, ccfg, lab_mode=cfg.lab_mode))
            confidential_cids.append(cid)
        elif isinstance(ccfg, BearerOnlyOidcClientConfig):
            clients.append(_resource_only_client(cid))

    declared_scope_names = {cs["name"] for cs in client_scopes}
    for client in clients:
        for sname in (*client["defaultClientScopes"], *client["optionalClientScopes"]):
            if sname not in declared_scope_names:
                raise ValueError(
                    f"Client {client['clientId']!r} references undeclared realm clientScope {sname!r}"
                )

    default_role_name = f"default-roles-{cfg.oidc.realm}"
    realm_roles = [
        *[{"name": r} for r in active_roles],
        {"name": cfg.oidc.offline_role},
        {
            "name": default_role_name,
            "composite": True,
            "composites": {"realm": ["customer"]},
        },
    ]

    groups = [
        {
            "name": "staff-offline",
            "realmRoles": [cfg.oidc.offline_role],
        }
    ]

    client_scope_mappings: list[dict[str, Any]] = []
    for cid in confidential_cids:
        ccfg = active_clients[cid]
        if not isinstance(ccfg, ConfidentialOidcClientConfig):
            raise ValueError(f"Expected confidential OIDC client config for {cid!r}")
        configured_scopes = set(ccfg.default_scopes) | set(ccfg.optional_scopes)
        if cfg.lab_mode:
            configured_scopes |= set(ccfg.lab_optional_scopes)
        needed_roles = {
            role
            for sname in configured_scopes
            if sname in active_scopes
            for role in active_scopes[sname].allowed_roles
        }
        narrowed_roles = [role for role in active_roles if role in needed_roles]
        if cfg.oidc.offline_scope in configured_scopes:
            narrowed_roles.append(cfg.oidc.offline_role)
        client_scope_mappings.append({"client": cid, "roles": narrowed_roles})

    scope_mappings = [
        *client_scope_mappings,
        {"clientScope": cfg.oidc.offline_scope, "roles": [cfg.oidc.offline_role]},
        *[{"clientScope": sname, "roles": list(scfg.allowed_roles)} for sname, scfg in active_scopes.items()],
    ]

    return {
        "realm": cfg.oidc.realm,
        "enabled": True,
        "sslRequired": "none",
        "registrationAllowed": True,
        "verifyEmail": True,
        "loginWithEmailAllowed": True,
        "duplicateEmailsAllowed": False,
        "accessTokenLifespan": cfg.oidc.realm_access_token_lifespan_seconds,
        "offlineSessionMaxLifespanEnabled": True,
        "offlineSessionMaxLifespan": cfg.oidc.offline_session_max_lifespan_seconds,
        "offlineSessionIdleTimeout": cfg.oidc.offline_session_idle_timeout_seconds,
        "defaultRole": {"name": default_role_name},
        "smtpServer": {
            "host": cfg.services.mailpit_smtp.host,
            "port": str(cfg.services.mailpit_smtp.port),
            "from": cfg.oidc.smtp_from_email,
            "auth": "false",
            "starttls": "false",
            "ssl": "false",
        },
        "roles": {"realm": realm_roles},
        "groups": groups,
        "users": users,
        "clientScopes": client_scopes,
        "clients": clients,
        "scopeMappings": scope_mappings,
    }


def build_apisix_config(cfg: AppConfig) -> str:
    """Render Apache APISIX standalone config.yaml with parameter router and APISIX_SESSION_SECRET env."""
    doc = {
        "deployment": {
            "role": "data_plane",
            "role_data_plane": {"config_provider": "yaml"},
        },
        "apisix": {
            "enable_admin": False,
            "router": {"http": cfg.apisix.router_http},
        },
        "nginx_config": {"envs": ["APISIX_SESSION_SECRET"]},
    }
    return yaml.safe_dump(doc, sort_keys=False)


def _build_pre_lua(tickets_aud: str, any_of_scopes: list[str] | None = None) -> str:
    scope_guard = ""
    if any_of_scopes:
        quoted = ", ".join(f'["{s}"] = true' for s in any_of_scopes)
        scope_guard = f"""
  local allowed_any = {{{quoted}}}
  local has_any_scope = false
  if type(data.scope) == "string" then
    for s in data.scope:gmatch("%S+") do
      if allowed_any[s] then has_any_scope = true break end
    end
  end
  if not has_any_scope then
    return json_err(403, "INSUFFICIENT_SCOPE", "Missing required scope")
  end"""

    return f"""
return function(conf, ctx)
  local core = require("apisix.core")
  local ngx = ngx
  core.request.set_header(ctx, "X-Verified-Sub", nil)
  core.request.set_header(ctx, "X-Verified-Azp", nil)
  core.request.set_header(ctx, "X-RateLimit-Key", nil)
  local raw_corr = core.request.header(ctx, "X-Correlation-Id")
  local corr_id = "apisix-edge"
  if type(raw_corr) == "string" and #raw_corr > 0 and #raw_corr <= 128 and raw_corr:match("^[A-Za-z0-9%-]+$") then
    corr_id = raw_corr
  end
  local function json_err(status, code, msg)
    ngx.header["Content-Type"] = "application/json"
    return status, core.json.encode({{error_code = code, message = msg, correlation_id = corr_id}})
  end
  local auth = core.request.header(ctx, "Authorization")
  if not auth or not auth:match("^Bearer%s+") then
    return json_err(401, "UNAUTHORIZED", "Missing bearer token")
  end
  local token = auth:gsub("^Bearer%s+", "")
  local _, p_start = token:find("%.")
  if not p_start then return json_err(401, "INVALID_TOKEN", "Malformed JWT") end
  local p_end = token:find("%.", p_start + 1)
  if not p_end then return json_err(401, "INVALID_TOKEN", "Malformed JWT") end
  local payload_b64 = token:sub(p_start + 1, p_end - 1)
  payload_b64 = payload_b64:gsub("-", "+"):gsub("_", "/")
  local pad = #payload_b64 % 4
  if pad > 0 then payload_b64 = payload_b64 .. string.rep("=", 4 - pad) end
  local decoded = ngx.decode_base64(payload_b64)
  if not decoded then return json_err(401, "INVALID_TOKEN", "Invalid base64 payload") end
  local data = core.json.decode(decoded)
  if type(data) ~= "table" then return json_err(401, "INVALID_TOKEN", "Invalid JSON payload") end

  local aud_ok = false
  if type(data.aud) == "string" and data.aud == "{tickets_aud}" then
    aud_ok = true
  elseif type(data.aud) == "table" then
    for _, v in ipairs(data.aud) do
      if v == "{tickets_aud}" then aud_ok = true break end
    end
  end
  if not aud_ok then
    return json_err(403, "AUDIENCE_MISMATCH", "Token audience not issued for {tickets_aud}")
  end
  if data.email_verified ~= true then
    return json_err(403, "EMAIL_NOT_VERIFIED", "Email verification required")
  end
  if not data.sub or data.sub == "" or not data.azp or data.azp == "" then
    return json_err(401, "INVALID_TOKEN", "Missing sub or azp claim")
  end{scope_guard}
  core.request.set_header(ctx, "X-Verified-Sub", tostring(data.sub))
  core.request.set_header(ctx, "X-Verified-Azp", tostring(data.azp))
  core.request.set_header(ctx, "X-RateLimit-Key", tostring(data.sub) .. ":" .. tostring(data.azp))
end
""".strip()


def build_apisix_yaml(cfg: AppConfig) -> str:
    """Render Apache APISIX standalone routes YAML from config.json with zero plaintext secrets."""
    tickets_aud = cfg.apisix.audience_client_id
    upstream_node = f"{cfg.services.tickets_api.host}:{cfg.services.tickets_api.port}"
    rl = cfg.rate_limits.apisix

    routes: list[dict[str, Any]] = []
    for route in cfg.active_apisix_routes():
        oidc_plugin: dict[str, Any] = {
            "client_id": tickets_aud,
            "client_secret": "unused-bearer-only-jwks",
            "discovery": cfg.oidc.discovery_url,
            "bearer_only": True,
            "use_jwks": True,
            "ssl_verify": False,
            "set_access_token_header": False,
            "accept_unsupported_alg": False,
            "iat_slack": cfg.oidc.jwt_leeway_seconds,
            "session": {"secret": "$ENV://APISIX_SESSION_SECRET"},
        }
        if route.required_scopes:
            oidc_plugin["required_scopes"] = list(route.required_scopes)

        route_doc: dict[str, Any] = {
            "id": route.id,
            "uri": route.uri,
            "methods": list(route.methods),
        }
        if route.priority != 0:
            route_doc["priority"] = route.priority
        route_doc["plugins"] = {
            "openid-connect": oidc_plugin,
            "serverless-pre-function": {
                "phase": "access",
                "functions": [
                    _build_pre_lua(
                        tickets_aud,
                        any_of_scopes=list(route.any_of_scopes) or None,
                    )
                ],
            },
            "limit-count": {
                "count": rl.count,
                "time_window": rl.time_window_seconds,
                "rejected_code": 429,
                "key_type": "var",
                "key": "http_x_ratelimit_key",
                "group": rl.group,
            },
        }
        route_doc["upstream"] = {
            "type": "roundrobin",
            "nodes": {upstream_node: 1},
        }
        routes.append(route_doc)

    return yaml.safe_dump({"routes": routes}, sort_keys=False) + "\n#END\n"


def expected_outputs(profile: str = "all") -> dict[Path, str]:
    """Compute expected generated file paths -> contents for the requested profile(s)."""
    profiles = ("default", "test") if profile == "all" else (profile,)
    base_cfg = load_config()
    outputs: dict[Path, str] = {APISIX_DIR / "config.yaml": build_apisix_config(base_cfg)}
    for pname in profiles:
        cfg = load_config(profile=pname)
        suffix = "" if pname == "default" else f".{pname}"
        outputs[KC_DIR / f"realm-export{suffix}.json"] = (
            json.dumps(build_realm_export(cfg), indent=2) + "\n"
        )
        outputs[APISIX_DIR / f"apisix{suffix}.yaml"] = build_apisix_yaml(cfg)
    return outputs


def _display_path(path: Path) -> str:
    if path.is_relative_to(ROOT_DIR):
        return path.relative_to(ROOT_DIR).as_posix()
    return path.as_posix()


def generate_all(profile: str = "all", check: bool = False) -> int:
    outputs = expected_outputs(profile=profile)
    drifted: list[str] = []
    for path, content in outputs.items():
        if check:
            if not path.exists() or path.read_text(encoding="utf-8") != content:
                drifted.append(_display_path(path))
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
            print(f"Wrote {_display_path(path)}")

    if check:
        if drifted:
            print(
                f"Infra drift detected in {len(drifted)} file(s): {', '.join(drifted)}. "
                "Run `uv run python scripts/generate_infra.py`.",
                file=sys.stderr,
            )
            return 1
        print(f"Infra check passed: {len(outputs)} file(s) up to date.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--profile",
        choices=("default", "test", "all"),
        default="all",
        help="Target configuration profile to render or check.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify generated files match disk without modifying them.",
    )
    args = parser.parse_args(argv)
    return generate_all(profile=args.profile, check=args.check)


if __name__ == "__main__":
    raise SystemExit(main())
