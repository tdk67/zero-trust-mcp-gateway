"""Shared OIDC PKCE, token-exchange, and Keycloak Admin helpers for spikes & integration tests."""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlparse

import httpx
import jwt
from bs4 import BeautifulSoup

if TYPE_CHECKING:
    from src.shared.config import AppConfig

REFRESH_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:refresh_token"


def require_env(name: str) -> str:
    val = os.getenv(name)
    if not val:
        raise RuntimeError(f"Missing required environment variable: {name}")
    return val


@dataclass(frozen=True, slots=True)
class HarnessSettings:
    """Typed OIDC/Mailpit settings decoupled from spike_config.json vs AppConfig."""

    realm: str
    admin_realm: str
    admin_client_id: str
    admin_username: str
    keycloak_front_url: str
    mailpit_api_url: str
    web_app_redirect_uri: str
    web_app_client_id: str
    ai_agent_client_id: str
    mcp_gateway_client_id: str
    mcp_gateway_hitl_client_id: str
    mcp_gateway_telemetry_client_id: str
    tickets_mcp_server_client_id: str
    tickets_api_client_id: str
    roles: tuple[str, ...]
    http_seconds: float
    mailpit_http_seconds: float
    mailpit_poll_attempts: int
    mailpit_poll_interval_seconds: float

    @classmethod
    def from_app_config(
        cls,
        cfg: AppConfig,
        mailpit_api_url: str | None = None,
    ) -> HarnessSettings:
        """Build HarnessSettings from shipping AppConfig without hardcoded client IDs or timings."""
        required_cids = (
            "web-app",
            "ai-agent",
            "mcp-gateway",
            "mcp-gateway-hitl",
            "mcp-gateway-telemetry",
            "tickets-mcp-server",
            cfg.apisix.audience_client_id,
        )
        for cid in required_cids:
            if cid not in cfg.oidc.clients:
                raise ValueError(f"Expected OIDC client {cid!r} missing from cfg.oidc.clients")
        client_id_by_name = {cid: cid for cid in cfg.oidc.clients}
        return cls(
            realm=cfg.oidc.realm,
            admin_realm=cfg.services.keycloak.admin_realm,
            admin_client_id=cfg.services.keycloak.admin_client_id,
            admin_username=cfg.services.keycloak.admin_username,
            keycloak_front_url=cfg.oidc.front_url,
            mailpit_api_url=mailpit_api_url or cfg.testing.mailpit_front_url,
            web_app_redirect_uri=cfg.oidc.web_app_redirect_uri,
            web_app_client_id=client_id_by_name["web-app"],
            ai_agent_client_id=client_id_by_name["ai-agent"],
            mcp_gateway_client_id=client_id_by_name["mcp-gateway"],
            mcp_gateway_hitl_client_id=client_id_by_name["mcp-gateway-hitl"],
            mcp_gateway_telemetry_client_id=client_id_by_name["mcp-gateway-telemetry"],
            tickets_mcp_server_client_id=client_id_by_name["tickets-mcp-server"],
            tickets_api_client_id=client_id_by_name[cfg.apisix.audience_client_id],
            roles=tuple(cfg.active_roles()),
            http_seconds=float(cfg.timeouts.http_seconds),
            mailpit_http_seconds=cfg.testing.mailpit_http_seconds,
            mailpit_poll_attempts=cfg.testing.mailpit_poll_attempts,
            mailpit_poll_interval_seconds=cfg.testing.mailpit_poll_interval_seconds,
        )

    @classmethod
    def from_spike_dict(cls, cfg: dict[str, Any]) -> HarnessSettings:
        """Build HarnessSettings from legacy spike_config.json dict."""
        c = cfg["clients"]
        t = cfg["timeouts"]
        return cls(
            realm=cfg["realm"],
            admin_realm="master",
            admin_client_id="admin-cli",
            admin_username="admin",
            keycloak_front_url=cfg["keycloak_front_url"],
            mailpit_api_url=cfg["mailpit_api_url"],
            web_app_redirect_uri=cfg["web_app_redirect_uri"],
            web_app_client_id=c["web_app"],
            ai_agent_client_id=c["ai_agent"],
            mcp_gateway_client_id=c["mcp_gateway"],
            mcp_gateway_hitl_client_id=c["mcp_gateway_hitl"],
            mcp_gateway_telemetry_client_id=c["mcp_gateway_telemetry"],
            tickets_mcp_server_client_id=c["tickets_mcp_server"],
            tickets_api_client_id=c["tickets_api"],
            roles=tuple(cfg["roles"]),
            http_seconds=float(t["http_seconds"]),
            mailpit_http_seconds=float(t["mailpit_http_seconds"]),
            mailpit_poll_attempts=int(t["mailpit_poll_attempts"]),
            mailpit_poll_interval_seconds=float(t["mailpit_poll_interval_seconds"]),
        )


def _to_settings(cfg: HarnessSettings | AppConfig | dict[str, Any]) -> HarnessSettings:
    if isinstance(cfg, HarnessSettings):
        return cfg
    if isinstance(cfg, dict):
        return HarnessSettings.from_spike_dict(cfg)
    return HarnessSettings.from_app_config(cfg)


def decode_unverified(token: str) -> dict[str, Any]:
    return jwt.decode(token, options={"verify_signature": False})


def merge_kc_cookies(jar: dict[str, str], resp: httpx.Response) -> None:
    for sc in resp.headers.get_list("set-cookie"):
        name_val = sc.split(";", 1)[0]
        if "=" in name_val:
            k, v = name_val.split("=", 1)
            jar[k.strip()] = v.strip()


def cookie_header(jar: dict[str, str]) -> dict[str, str]:
    if not jar:
        return {}
    return {"Cookie": "; ".join(f"{k}={v}" for k, v in jar.items())}


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def start_authorize(
    client: httpx.Client,
    cfg: HarnessSettings | AppConfig | dict[str, Any],
    scope: str = "openid aud-web-app",
    client_id: str | None = None,
) -> tuple[httpx.Response, dict[str, str], str, str]:
    """Start Authorization Code + PKCE S256 flow and return (auth_resp, cookie_jar, verifier, state)."""
    settings = _to_settings(cfg)
    cid = client_id or settings.web_app_client_id
    verifier, challenge = pkce_pair()
    state = secrets.token_urlsafe(16)
    jar: dict[str, str] = {}

    auth_resp = client.get(
        f"{settings.keycloak_front_url}/realms/{settings.realm}/protocol/openid-connect/auth",
        params={
            "response_type": "code",
            "client_id": cid,
            "redirect_uri": settings.web_app_redirect_uri,
            "scope": scope,
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
    )
    merge_kc_cookies(jar, auth_resp)
    return auth_resp, jar, verifier, state


def headless_pkce_attempt_login(
    cfg: HarnessSettings | AppConfig | dict[str, Any],
    username: str,
    password: str,
    scope: str = "openid aud-web-app",
    client_id: str | None = None,
    client: httpx.Client | None = None,
) -> tuple[httpx.Response, str, str]:
    """Submit the Keycloak login form via PKCE S256 and return (login_resp, verifier, state)."""
    settings = _to_settings(cfg)

    def _run(c: httpx.Client) -> tuple[httpx.Response, str, str]:
        auth_resp, jar, verifier, state = start_authorize(c, settings, scope=scope, client_id=client_id)
        assert auth_resp.status_code == 200, (
            f"Unexpected auth page status {auth_resp.status_code}: {auth_resp.text[:300]}"
        )
        soup = BeautifulSoup(auth_resp.text, "html.parser")
        form = soup.find("form", id="kc-form-login")
        assert form is not None, f"Login form not found: {auth_resp.text[:300]}"
        action_url = form["action"]

        login_resp = c.post(
            action_url,
            data={"username": username, "password": password},
            headers=cookie_header(jar),
        )
        return login_resp, verifier, state

    if client is not None:
        return _run(client)
    with httpx.Client(timeout=settings.http_seconds, follow_redirects=False) as c:
        return _run(c)


def headless_pkce_login(
    cfg: HarnessSettings | AppConfig | dict[str, Any],
    client_secret: str,
    username: str,
    password: str,
    scope: str = "openid aud-web-app",
    client_id: str | None = None,
) -> dict[str, Any]:
    """Authenticate headlessly via Authorization Code + PKCE S256 (no ROPC)."""
    settings = _to_settings(cfg)
    cid = client_id or settings.web_app_client_id

    with httpx.Client(timeout=settings.http_seconds, follow_redirects=False) as client:
        login_resp, verifier, state = headless_pkce_attempt_login(
            settings, username, password, scope=scope, client_id=cid, client=client
        )
        assert login_resp.status_code in (302, 303), (
            f"Expected redirect after login, got {login_resp.status_code}: {login_resp.text[:300]}"
        )
        location = login_resp.headers["location"]
        parsed = urlparse(location)
        qs = parse_qs(parsed.query)
        assert qs.get("state", [None])[0] == state, f"State mismatch in redirect: {location}"
        assert "code" in qs, f"Expected authorization code in redirect: {location}"
        code = qs["code"][0]

        tok_resp = client.post(
            f"{settings.keycloak_front_url}/realms/{settings.realm}/protocol/openid-connect/token",
            data={
                "grant_type": "authorization_code",
                "client_id": cid,
                "client_secret": client_secret,
                "code": code,
                "redirect_uri": settings.web_app_redirect_uri,
                "code_verifier": verifier,
            },
        )
        assert tok_resp.status_code == 200, f"Token exchange failed: {tok_resp.text}"
        return tok_resp.json()


def token_exchange(
    cfg: HarnessSettings | AppConfig | dict[str, Any],
    requester_client_id: str,
    requester_secret: str,
    subject_token: str,
    audience: str,
    scope: str | None = None,
    requested_token_type: str | None = None,
    client: httpx.Client | None = None,
) -> httpx.Response:
    settings = _to_settings(cfg)
    data = {
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "client_id": requester_client_id,
        "client_secret": requester_secret,
        "subject_token": subject_token,
        "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
        "audience": audience,
    }
    if scope:
        data["scope"] = scope
    if requested_token_type:
        data["requested_token_type"] = requested_token_type
    url = f"{settings.keycloak_front_url}/realms/{settings.realm}/protocol/openid-connect/token"
    if client is not None:
        return client.post(url, data=data)
    with httpx.Client(timeout=settings.http_seconds) as c:
        return c.post(url, data=data)


def mint_chain(
    cfg: HarnessSettings | AppConfig | dict[str, Any],
    sec: dict[str, str],
    username: str,
    op_scope: str = "tickets:read_all",
    agent_scopes: str = "tickets:read_own tickets:create tickets:read_all tickets:triage",
) -> dict[str, str]:
    """Mint all 8 token classes across the 4-hop exchange chain for a user."""
    settings = _to_settings(cfg)
    pw = sec["user_password"]
    user_tok = headless_pkce_login(settings, sec[settings.web_app_client_id], username, pw)["access_token"]

    with httpx.Client(timeout=settings.http_seconds) as pooled:
        def _ex(
            req_cid: str,
            subj: str,
            aud: str,
            scope: str,
            req_type: str | None = None,
        ) -> str:
            r = token_exchange(settings, req_cid, sec[req_cid], subj, aud, scope, req_type, client=pooled)
            assert r.status_code == 200, f"Token exchange {req_cid}->{aud} failed: {r.status_code} {r.text}"
            return r.json()["access_token"]

        manual_api = _ex(
            settings.web_app_client_id,
            user_tok,
            settings.tickets_api_client_id,
            f"aud-{settings.tickets_api_client_id} {op_scope}",
        )
        hitl_tok = _ex(
            settings.web_app_client_id,
            user_tok,
            settings.mcp_gateway_hitl_client_id,
            f"aud-{settings.mcp_gateway_hitl_client_id} hitl:decide",
        )
        telemetry_tok = _ex(
            settings.web_app_client_id,
            user_tok,
            settings.mcp_gateway_telemetry_client_id,
            f"aud-{settings.mcp_gateway_telemetry_client_id} audit:read",
        )
        agent_handoff = _ex(
            settings.web_app_client_id,
            user_tok,
            settings.ai_agent_client_id,
            f"aud-{settings.ai_agent_client_id} {agent_scopes}",
            REFRESH_TOKEN_TYPE,
        )
        tok_a = _ex(
            settings.ai_agent_client_id,
            agent_handoff,
            settings.mcp_gateway_client_id,
            f"aud-{settings.mcp_gateway_client_id} {agent_scopes}",
            REFRESH_TOKEN_TYPE,
        )
        tok_g = _ex(
            settings.mcp_gateway_client_id,
            tok_a,
            settings.tickets_mcp_server_client_id,
            f"aud-{settings.tickets_mcp_server_client_id} {op_scope}",
            REFRESH_TOKEN_TYPE,
        )
        tok_b = _ex(
            settings.tickets_mcp_server_client_id,
            tok_g,
            settings.tickets_api_client_id,
            f"aud-{settings.tickets_api_client_id} {op_scope}",
        )
    return {
        "user_tok": user_tok,
        "manual_api": manual_api,
        "hitl_tok": hitl_tok,
        "telemetry_tok": telemetry_tok,
        "agent_handoff": agent_handoff,
        "tok_a": tok_a,
        "tok_g": tok_g,
        "tok_b": tok_b,
    }


class KeycloakAdminClient:
    """Thin Keycloak Admin REST + Mailpit cleanup helper for automated tests."""

    def __init__(self, cfg: HarnessSettings | AppConfig | dict[str, Any]) -> None:
        self.settings = _to_settings(cfg)
        self.base = self.settings.keycloak_front_url
        self.realm = self.settings.realm
        self.timeout = self.settings.http_seconds
        self.admin_password = require_env("KEYCLOAK_ADMIN_PASSWORD")
        self._cached_token: str | None = None
        self._token_expires_at: float = 0.0

    def _token(self) -> str:
        now = time.time()
        if self._cached_token is not None and now < (self._token_expires_at - 10.0):
            return self._cached_token
        r = httpx.post(
            f"{self.base}/realms/{self.settings.admin_realm}/protocol/openid-connect/token",
            data={
                "grant_type": "password",
                "client_id": self.settings.admin_client_id,
                "username": self.settings.admin_username,
                "password": self.admin_password,
            },
            timeout=self.timeout,
        )
        assert r.status_code == 200, f"Keycloak admin login failed: {r.status_code} {r.text}"
        tok = r.json()["access_token"]
        claims = decode_unverified(tok)
        if "exp" not in claims:
            raise RuntimeError("Keycloak admin token missing required 'exp' claim")
        self._cached_token = tok
        self._token_expires_at = float(claims["exp"])
        return tok

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._token()}"}

    def find_user_id(self, username: str) -> str | None:
        r = httpx.get(
            f"{self.base}/admin/realms/{self.realm}/users",
            headers=self._headers(),
            params={"username": username, "exact": "true"},
            timeout=self.timeout,
        )
        r.raise_for_status()
        users = r.json()
        return users[0]["id"] if users else None

    def create_ephemeral_user(
        self,
        prefix: str,
        password: str,
        role: str | None = None,
        *,
        email_verified: bool = True,
    ) -> tuple[str, str]:
        username = f"{prefix}_{secrets.token_hex(4)}"
        headers = self._headers()
        user_payload: dict[str, Any] = {
            "username": username,
            "email": f"{username}@support.local",
            "firstName": "Ephemeral",
            "lastName": "Tester",
            "enabled": True,
            "emailVerified": email_verified,
            "credentials": [{"type": "password", "value": password, "temporary": False}],
        }
        if not email_verified:
            user_payload["requiredActions"] = []
        cr = httpx.post(
            f"{self.base}/admin/realms/{self.realm}/users",
            headers=headers,
            json=user_payload,
            timeout=self.timeout,
        )
        assert cr.status_code == 201, f"Failed to create ephemeral user: {cr.status_code} {cr.text}"
        uid = self.find_user_id(username)
        assert uid is not None, f"Created user {username} not found"

        if role:
            role_resp = httpx.get(
                f"{self.base}/admin/realms/{self.realm}/roles/{role}",
                headers=headers,
                timeout=self.timeout,
            )
            role_resp.raise_for_status()
            ar = httpx.post(
                f"{self.base}/admin/realms/{self.realm}/users/{uid}/role-mappings/realm",
                headers=headers,
                json=[role_resp.json()],
                timeout=self.timeout,
            )
            assert ar.status_code == 204, f"Role assignment failed: {ar.status_code} {ar.text}"

            if role != "customer":
                default_role_name = f"default-roles-{self.realm}"
                cur_roles_r = httpx.get(
                    f"{self.base}/admin/realms/{self.realm}/users/{uid}/role-mappings/realm",
                    headers=headers,
                    timeout=self.timeout,
                )
                cur_roles_r.raise_for_status()
                default_objs = [
                    r_obj for r_obj in cur_roles_r.json() if r_obj.get("name") == default_role_name
                ]
                if default_objs:
                    dr = httpx.request(
                        "DELETE",
                        f"{self.base}/admin/realms/{self.realm}/users/{uid}/role-mappings/realm",
                        headers=headers,
                        json=default_objs,
                        timeout=self.timeout,
                    )
                    dr.raise_for_status()
        return username, uid

    def set_email_verified(self, user_id: str, verified: bool) -> None:
        headers = self._headers()
        get_r = httpx.get(
            f"{self.base}/admin/realms/{self.realm}/users/{user_id}",
            headers=headers,
            timeout=self.timeout,
        )
        get_r.raise_for_status()
        rep = dict(get_r.json())
        rep["emailVerified"] = verified
        if not verified:
            rep["requiredActions"] = []
        put_r = httpx.put(
            f"{self.base}/admin/realms/{self.realm}/users/{user_id}",
            headers=headers,
            json=rep,
            timeout=self.timeout,
        )
        put_r.raise_for_status()

    def delete_user(self, user_id: str) -> None:
        r = httpx.delete(
            f"{self.base}/admin/realms/{self.realm}/users/{user_id}",
            headers=self._headers(),
            timeout=self.timeout,
        )
        if r.status_code != 404:
            r.raise_for_status()

    def get_user_sessions(self, user_id: str) -> list[dict[str, Any]]:
        r = httpx.get(
            f"{self.base}/admin/realms/{self.realm}/users/{user_id}/sessions",
            headers=self._headers(),
            timeout=self.timeout,
        )
        r.raise_for_status()
        return r.json()

    def clear_mailpit_for_recipient(self, email: str) -> None:
        mailpit = self.settings.mailpit_api_url
        http_to = self.settings.mailpit_http_seconds
        resp = httpx.get(f"{mailpit}/messages", timeout=http_to)
        resp.raise_for_status()
        msgs = resp.json().get("messages", [])
        ids = [
            m["ID"]
            for m in msgs
            if any(email in (t.get("Address") or "") for t in m.get("To", []))
        ]
        if ids:
            del_r = httpx.request("DELETE", f"{mailpit}/messages", json={"IDs": ids}, timeout=http_to)
            del_r.raise_for_status()
