"""Dependency-light OIDC Authorization Code + PKCE S256 helpers shared by CLIs and tests."""

from __future__ import annotations

import base64
import hashlib
import html
import secrets
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx

from src.shared.config import AppConfig


class _KcLoginFormParser(HTMLParser):
    """Extracts the `action` URL from `<form id="kc-form-login" ...>` without external deps."""

    def __init__(self) -> None:
        super().__init__()
        self.action: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "form" or self.action is not None:
            return
        attr_map = {k.lower(): v for k, v in attrs}
        if attr_map.get("id") == "kc-form-login" and attr_map.get("action"):
            self.action = html.unescape(attr_map["action"] or "")


def extract_kc_login_action(html_body: str) -> str:
    """Return the Keycloak login form action URL or raise AssertionError."""
    parser = _KcLoginFormParser()
    parser.feed(html_body)
    if not parser.action:
        raise AssertionError(f"Login form not found: {html_body[:300]}")
    return parser.action


def pkce_pair() -> tuple[str, str]:
    """Generate a high-entropy PKCE S256 (verifier, challenge) pair."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def merge_kc_cookies(jar: dict[str, str], resp: httpx.Response) -> None:
    """Merge Set-Cookie headers into a plain dict cookie jar."""
    for sc in resp.headers.get_list("set-cookie"):
        name_val = sc.split(";", 1)[0]
        if "=" in name_val:
            k, v = name_val.split("=", 1)
            jar[k.strip()] = v.strip()


def cookie_header(jar: dict[str, str]) -> dict[str, str]:
    """Render a cookie dict into a Cookie HTTP header."""
    if not jar:
        return {}
    return {"Cookie": "; ".join(f"{k}={v}" for k, v in jar.items())}


def headless_pkce_login_params(
    *,
    keycloak_front_url: str,
    realm: str,
    redirect_uri: str,
    client_id: str,
    client_secret: str,
    username: str,
    password: str,
    scope: str,
    http_seconds: float,
) -> dict[str, Any]:
    """Execute headless Authorization Code + PKCE S256 login against Keycloak."""
    verifier, challenge = pkce_pair()
    state = secrets.token_urlsafe(16)
    jar: dict[str, str] = {}
    front = keycloak_front_url.rstrip("/")

    with httpx.Client(timeout=http_seconds, follow_redirects=False) as client:
        auth_resp = client.get(
            f"{front}/realms/{realm}/protocol/openid-connect/auth",
            params={
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "scope": scope,
                "state": state,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            },
        )
        if auth_resp.status_code != 200:
            raise AssertionError(
                f"Unexpected auth page status {auth_resp.status_code}: {auth_resp.text[:300]}"
            )
        merge_kc_cookies(jar, auth_resp)
        action_url = extract_kc_login_action(auth_resp.text)

        login_resp = client.post(
            action_url,
            data={"username": username, "password": password},
            headers=cookie_header(jar),
        )
        if login_resp.status_code not in (302, 303):
            raise AssertionError(
                f"Expected redirect after login, got {login_resp.status_code}: {login_resp.text[:300]}"
            )
        location = login_resp.headers["location"]
        qs = parse_qs(urlparse(location).query)
        if qs.get("state", [None])[0] != state:
            raise AssertionError(f"State mismatch in redirect: {location}")
        if "code" not in qs:
            raise AssertionError(f"Expected authorization code in redirect: {location}")

        tok_resp = client.post(
            f"{front}/realms/{realm}/protocol/openid-connect/token",
            data={
                "grant_type": "authorization_code",
                "client_id": client_id,
                "client_secret": client_secret,
                "code": qs["code"][0],
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
            },
        )
        if tok_resp.status_code != 200:
            raise AssertionError(f"Token exchange failed: {tok_resp.text}")
        return tok_resp.json()


def headless_pkce_login_from_config(
    cfg: AppConfig,
    *,
    client_secret: str,
    username: str,
    password: str,
    scope: str,
    client_id: str,
) -> dict[str, Any]:
    """Convenience wrapper driving headless PKCE S256 login strictly from AppConfig."""
    return headless_pkce_login_params(
        keycloak_front_url=cfg.oidc.front_url,
        realm=cfg.oidc.realm,
        redirect_uri=cfg.oidc.web_app_redirect_uri,
        client_id=client_id,
        client_secret=client_secret,
        username=username,
        password=password,
        scope=scope,
        http_seconds=float(cfg.timeouts.http_seconds),
    )
