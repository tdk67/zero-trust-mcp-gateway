"""Render gitignored Phase 0 spike configs from spike_config.json and .env (fail-fast)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
SPIKE_DIR = Path(__file__).resolve().parent
GEN_DIR = SPIKE_DIR / ".generated"

if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from tests.support.oidc_harness import require_env  # noqa: E402


def load_spike_config() -> dict[str, Any]:
    cfg_path = SPIKE_DIR / "spike_config.json"
    if not cfg_path.exists():
        raise RuntimeError(f"Missing spike config: {cfg_path}")
    return json.loads(cfg_path.read_text(encoding="utf-8"))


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


def _claims_scope() -> dict[str, Any]:
    return {
        "name": "lab-claims",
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


def build_realm_export(cfg: dict[str, Any]) -> dict[str, Any]:
    c = cfg["clients"]
    lifespans = cfg["client_access_token_lifespans_seconds"]
    user_pw = require_env("SPIKE_USER_PASSWORD")
    secrets = {
        c["web_app"]: require_env("SPIKE_WEB_APP_SECRET"),
        c["ai_agent"]: require_env("SPIKE_AI_AGENT_SECRET"),
        c["mcp_gateway"]: require_env("SPIKE_MCP_GW_SECRET"),
        c["tickets_mcp_server"]: require_env("SPIKE_TMCP_SECRET"),
    }

    client_scopes = [
        _claims_scope(),
        *[_aud_scope(cid) for cid in c.values()],
        *[_op_scope(s) for s in cfg["scopes"]],
    ]

    users = [
        {
            "username": uname,
            "email": uinfo["email"],
            "firstName": uname.title(),
            "lastName": "Lab",
            "enabled": True,
            "emailVerified": True,
            "credentials": [{"type": "password", "value": user_pw, "temporary": False}],
            "realmRoles": [uinfo["role"]],
        }
        for uname, uinfo in cfg["users"].items()
    ]

    def confidential_client(
        cid: str,
        default_scopes: list[str],
        optional_scopes: list[str],
        lifespan_seconds: int,
        standard_flow: bool = False,
        redirect_uris: list[str] | None = None,
        exchange_enabled: bool = True,
    ) -> dict[str, Any]:
        if cid not in secrets:
            raise RuntimeError(f"Missing explicit secret mapping for confidential client: {cid}")
        attrs: dict[str, str] = {"access.token.lifespan": str(lifespan_seconds)}
        if exchange_enabled:
            attrs["standard.token.exchange.enabled"] = "true"
            attrs["standard.token.exchange.enableRefreshRequestedTokenType"] = "SAME_SESSION"
        if standard_flow:
            attrs["pkce.code.challenge.method"] = "S256"
        return {
            "clientId": cid,
            "enabled": True,
            "publicClient": False,
            "clientAuthenticatorType": "client-secret",
            "secret": secrets[cid],
            "standardFlowEnabled": standard_flow,
            "directAccessGrantsEnabled": False,
            "serviceAccountsEnabled": False,
            "fullScopeAllowed": False,
            "redirectUris": redirect_uris or [],
            "defaultClientScopes": default_scopes,
            "optionalClientScopes": optional_scopes,
            "attributes": attrs,
        }

    def resource_only_client(cid: str) -> dict[str, Any]:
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

    clients = [
        confidential_client(
            c["web_app"],
            default_scopes=["lab-claims"],
            optional_scopes=[
                f"aud-{c['web_app']}",
                f"aud-{c['tickets_api']}",
                f"aud-{c['mcp_gateway_hitl']}",
                f"aud-{c['mcp_gateway_telemetry']}",
                f"aud-{c['ai_agent']}",
                *cfg["scopes"],
            ],
            lifespan_seconds=lifespans["web_app"],
            standard_flow=True,
            redirect_uris=[cfg["web_app_redirect_uri"]],
        ),
        confidential_client(
            c["ai_agent"],
            default_scopes=["lab-claims"],
            optional_scopes=[
                "tickets:read_own",
                "tickets:create",
                "tickets:read_all",
                "tickets:triage",
                f"aud-{c['mcp_gateway']}",
            ],
            lifespan_seconds=lifespans["ai_agent"],
        ),
        confidential_client(
            c["mcp_gateway"],
            default_scopes=["lab-claims"],
            optional_scopes=[
                "tickets:read_own",
                "tickets:create",
                "tickets:read_all",
                "tickets:triage",
                "tickets:refund",
                f"aud-{c['tickets_mcp_server']}",
            ],
            lifespan_seconds=lifespans["mcp_gateway"],
        ),
        confidential_client(
            c["tickets_mcp_server"],
            default_scopes=["lab-claims"],
            optional_scopes=[
                "tickets:read_own",
                "tickets:create",
                "tickets:read_all",
                "tickets:triage",
                "tickets:refund",
                f"aud-{c['tickets_api']}",
            ],
            lifespan_seconds=lifespans["tickets_mcp_server"],
        ),
        resource_only_client(c["mcp_gateway_hitl"]),
        resource_only_client(c["mcp_gateway_telemetry"]),
        resource_only_client(c["tickets_api"]),
    ]

    all_roles = cfg["roles"]
    default_role_name = f"default-roles-{cfg['realm']}"
    realm_roles = [
        *[{"name": r} for r in all_roles],
        {
            "name": default_role_name,
            "composite": True,
            "composites": {"realm": ["customer"]},
        },
    ]

    scope_mappings = [
        *[
            {"client": cid, "roles": all_roles}
            for cid in [c["web_app"], c["ai_agent"], c["mcp_gateway"], c["tickets_mcp_server"]]
        ],
        *[
            {"clientScope": scope_name, "roles": allowed_roles}
            for scope_name, allowed_roles in cfg["scope_roles"].items()
        ],
    ]

    return {
        "realm": cfg["realm"],
        "enabled": True,
        "sslRequired": "none",
        "registrationAllowed": True,
        "verifyEmail": True,
        "loginWithEmailAllowed": True,
        "duplicateEmailsAllowed": False,
        "accessTokenLifespan": lifespans["web_app"],
        "defaultRole": {"name": default_role_name},
        "smtpServer": {
            "host": "mailpit",
            "port": "1025",
            "from": "noreply@support.local",
            "auth": "false",
            "starttls": "false",
            "ssl": "false",
        },
        "roles": {"realm": realm_roles},
        "users": users,
        "clientScopes": client_scopes,
        "clients": clients,
        "scopeMappings": scope_mappings,
    }


def apply_delegation_overlay(realm: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    """Spike 0D (Milestone D) additions on top of the verified Spike 0A realm.

    Adds the dedicated `agent-scheduler` client (consent required, offline grants), the
    `offline_access` scope/role granted only through staff roles, and offline session bounds.
    Kept separate so the Spike 0A realm stays the parity baseline for the shipping realm.
    """
    deleg = cfg["delegation"]
    c = cfg["clients"]
    sched, offline = deleg["client_id"], deleg["offline_role"]
    realm["clientScopes"] += [
        {
            "name": deleg["offline_scope"],
            "protocol": "openid-connect",
            "attributes": {"include.in.token.scope": "true", "display.on.consent.screen": "true"},
            "protocolMappers": [],
        },
        {
            "name": f"aud-{sched}",
            "protocol": "openid-connect",
            "attributes": {"include.in.token.scope": "false"},
            "protocolMappers": [
                {
                    "name": f"aud-mapper-{sched}",
                    "protocol": "openid-connect",
                    "protocolMapper": "oidc-audience-mapper",
                    "config": {"included.client.audience": sched, "id.token.claim": "false", "access.token.claim": "true"},
                }
            ],
        },
    ]
    web_app = next(cl for cl in realm["clients"] if cl["clientId"] == c["web_app"])
    web_app["optionalClientScopes"] += [f"aud-{sched}", deleg["offline_scope"]]  # D1 probe only
    realm["clients"].append(
        {
            "clientId": sched,
            "enabled": True,
            "publicClient": False,
            "clientAuthenticatorType": "client-secret",
            "secret": require_env("SPIKE_SCHEDULER_SECRET"),
            "standardFlowEnabled": True,
            "consentRequired": True,
            "directAccessGrantsEnabled": False,
            "serviceAccountsEnabled": False,
            "fullScopeAllowed": False,
            "redirectUris": [cfg["web_app_redirect_uri"]],
            "defaultClientScopes": ["lab-claims", f"aud-{sched}"],
            "optionalClientScopes": [deleg["offline_scope"], *deleg["unattended_scopes"], f"aud-{c['mcp_gateway']}"],
            "attributes": {
                "access.token.lifespan": str(deleg["access_token_lifespan_seconds"]),
                "standard.token.exchange.enabled": "true",
                "pkce.code.challenge.method": "S256",
                "client.offline.session.max.lifespan": str(deleg["offline_session_max_lifespan_seconds"]),
                "client.offline.session.idle.timeout": str(deleg["offline_session_idle_timeout_seconds"]),
            },
        }
    )
    roles = realm["roles"]["realm"]
    roles.append({"name": offline})
    for role in roles:
        if role["name"] in deleg["offline_eligible_roles"]:
            role["composite"] = True
            role["composites"] = {"realm": [offline]}
    realm["scopeMappings"] += [
        {"client": sched, "roles": [*cfg["roles"], offline]},
        {"clientScope": deleg["offline_scope"], "roles": [offline]},
    ]
    realm["offlineSessionMaxLifespanEnabled"] = True
    realm["offlineSessionMaxLifespan"] = deleg["offline_session_max_lifespan_seconds"]
    realm["offlineSessionIdleTimeout"] = deleg["offline_session_idle_timeout_seconds"]
    return realm


def build_apisix_yaml(cfg: dict[str, Any]) -> str:
    session_secret = require_env("APISIX_SESSION_SECRET")
    kc_discovery = f"{cfg['keycloak_internal_url']}/realms/{cfg['realm']}/.well-known/openid-configuration"
    tickets_aud = cfg["clients"]["tickets_api"]
    rl = cfg["apisix_rate_limit"]

    pre_lua = f"""
return function(conf, ctx)
  local core = require("apisix.core")
  local ngx = ngx
  core.request.set_header(ctx, "X-Verified-Sub", nil)
  core.request.set_header(ctx, "X-Verified-Azp", nil)
  core.request.set_header(ctx, "X-RateLimit-Key", nil)
  local corr_id = core.request.header(ctx, "X-Correlation-Id") or "apisix-edge"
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
  end
  core.request.set_header(ctx, "X-Verified-Sub", tostring(data.sub))
  core.request.set_header(ctx, "X-Verified-Azp", tostring(data.azp))
  core.request.set_header(ctx, "X-RateLimit-Key", tostring(data.sub) .. ":" .. tostring(data.azp))
end
""".strip()

    def make_route(
        route_id: str,
        uri: str,
        methods: list[str],
        required_scopes: list[str],
        limit_count: int,
        limit_group: str,
    ) -> dict[str, Any]:
        return {
            "id": route_id,
            "uri": uri,
            "methods": methods,
            "plugins": {
                "openid-connect": {
                    "client_id": tickets_aud,
                    "client_secret": "unused-bearer-only-jwks",
                    "discovery": kc_discovery,
                    "bearer_only": True,
                    "use_jwks": True,
                    "ssl_verify": False,
                    "set_access_token_header": False,
                    "iat_slack": 1,
                    "accept_unsupported_alg": False,
                    "session": {"secret": session_secret},
                    "required_scopes": required_scopes,
                },
                "serverless-pre-function": {
                    "phase": "access",
                    "functions": [pre_lua],
                },
                "limit-count": {
                    "count": limit_count,
                    "time_window": rl["time_window"],
                    "rejected_code": 429,
                    "key_type": "var",
                    "key": "http_x_ratelimit_key",
                    "group": limit_group,
                },
            },
            "upstream": {
                "type": "roundrobin",
                "nodes": {"whoami:80": 1},
            },
        }

    doc = {
        "routes": [
            make_route("tickets-read", "/api/v1/tickets", ["GET"], ["tickets:read_all"], rl["count"], "tickets-api"),
            make_route("tickets-mine", "/api/v1/tickets/mine", ["GET"], ["tickets:read_own"], rl["count"], "tickets-api"),
            make_route("tickets-delete", "/api/v1/tickets/delete-test", ["DELETE"], ["tickets:delete"], rl["count"], "tickets-api"),
            make_route("tickets-latency-probe", "/api/v1/latency-probe", ["GET"], ["tickets:read_all"], 10000, "latency-probe"),
        ]
    }
    return yaml.safe_dump(doc, sort_keys=False) + "\n#END\n"


def main() -> None:
    load_dotenv(ROOT_DIR / ".env")
    cfg = load_spike_config()
    GEN_DIR.mkdir(parents=True, exist_ok=True)
    (GEN_DIR / "realm-spike.json").write_text(
        json.dumps(apply_delegation_overlay(build_realm_export(cfg), cfg), indent=2), encoding="utf-8"
    )
    (GEN_DIR / "apisix.yaml").write_text(build_apisix_yaml(cfg), encoding="utf-8")
    print(f"Rendered spike configs into {GEN_DIR.relative_to(ROOT_DIR)}")


if __name__ == "__main__":
    main()
