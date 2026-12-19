"""Keycloak offline OIDC client port and HTTP adapter for delegation grants."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

import httpx

from src.shared.config import AppConfig
from src.shared.errors import AuthError, IdpUnavailable

log = logging.getLogger(__name__)


class GrantRefreshFailedError(AuthError):
    """Raised when Keycloak rejects an offline refresh token (`invalid_grant`, `not_allowed`, 400/401)."""

    default_code = "GRANT_REFRESH_FAILED"
    default_http_status = 401
    default_public_message = "Delegation grant could not be refreshed."


@dataclass(frozen=True, slots=True)
class TokenExchangeResult:
    """Parsed OAuth 2.0 token response for authorization-code or refresh exchanges."""

    access_token: str
    refresh_token: str | None
    expires_in: int
    scope: str
    token_type: str = "Bearer"


@runtime_checkable
class OfflineOidcClientPort(Protocol):
    """Boundary for Keycloak authorization code exchange, offline refresh, and RFC 7009 revoke."""

    async def exchange_authorization_code(
        self, code: str, code_verifier: str, redirect_uri: str
    ) -> TokenExchangeResult: ...

    async def refresh_offline_token(self, refresh_token: str) -> TokenExchangeResult: ...

    async def exchange_token_for_audience(
        self,
        subject_token: str,
        *,
        audience: str,
        scopes: tuple[str, ...],
    ) -> TokenExchangeResult: ...

    async def revoke_token(self, token: str) -> None: ...


class KeycloakOfflineOidcClient:
    """Production async httpx adapter implementing OfflineOidcClientPort."""

    def __init__(
        self,
        *,
        token_endpoint: str,
        revocation_endpoint: str,
        client_id: str,
        client_secret: str | None = None,
        client_secret_provider: Callable[[], Awaitable[str]] | None = None,
        timeout_seconds: float,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        if not client_id.strip():
            raise ValueError("client_id must be non-empty")
        if client_secret is not None and client_secret_provider is not None:
            raise ValueError("Provide either client_secret or client_secret_provider, not both")
        if client_secret is None and client_secret_provider is None:
            raise ValueError("client_secret or client_secret_provider is required")
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be > 0")

        self._token_endpoint = token_endpoint.strip()
        self._revocation_endpoint = revocation_endpoint.strip()
        self._client_id = client_id.strip()
        self._client_secret = client_secret
        self._client_secret_provider = client_secret_provider
        self._cached_secret: str | None = None
        self._secret_lock = asyncio.Lock()
        self._owns_client = client is None
        self._client = client if client is not None else httpx.AsyncClient(timeout=timeout_seconds)

    @classmethod
    def from_config(
        cls,
        cfg: AppConfig,
        *,
        client_secret: str | None = None,
        client_secret_provider: Callable[[], Awaitable[str]] | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> KeycloakOfflineOidcClient:
        internal = cfg.oidc.internal_url.rstrip("/")
        realm = cfg.oidc.realm
        return cls(
            token_endpoint=cfg.oidc.token_endpoint,
            revocation_endpoint=f"{internal}/realms/{realm}/protocol/openid-connect/revoke",
            client_id=cfg.oidc.client_ids.agent_scheduler,
            client_secret=client_secret,
            client_secret_provider=client_secret_provider,
            timeout_seconds=float(cfg.timeouts.http_seconds),
            client=client,
        )

    async def _resolve_secret(self) -> str:
        if self._client_secret is not None:
            return self._client_secret
        if self._client_secret_provider is None:
            raise IdpUnavailable("OIDC client secret provider is not configured")
        async with self._secret_lock:
            if self._cached_secret is None:
                secret = await self._client_secret_provider()
                if not isinstance(secret, str) or not secret.strip():
                    raise IdpUnavailable("OIDC client secret provider returned empty secret")
                self._cached_secret = secret
            return self._cached_secret

    def _parse_token_response(self, body: Any) -> TokenExchangeResult:
        if not isinstance(body, dict):
            raise IdpUnavailable("Token endpoint response root must be a JSON object")
        access_token = body.get("access_token")
        if not isinstance(access_token, str) or not access_token:
            raise IdpUnavailable("Token response missing 'access_token'")
        expires_in = body.get("expires_in")
        if isinstance(expires_in, bool) or not isinstance(expires_in, (int, float)) or expires_in <= 0:
            raise IdpUnavailable("Token response has invalid 'expires_in'")
        scope = body.get("scope", "")
        if not isinstance(scope, str):
            raise IdpUnavailable("Token response has invalid 'scope'")
        refresh_token = body.get("refresh_token")
        if refresh_token is not None and (not isinstance(refresh_token, str) or not refresh_token):
            raise IdpUnavailable("Token response has invalid 'refresh_token'")
        token_type = body.get("token_type", "Bearer")
        if not isinstance(token_type, str) or not token_type:
            token_type = "Bearer"
        return TokenExchangeResult(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_in=int(expires_in),
            scope=scope,
            token_type=token_type,
        )

    async def _post_form(self, endpoint: str, data: dict[str, str]) -> tuple[int, dict[str, Any]]:
        try:
            resp = await self._client.post(endpoint, data=data)
        except httpx.HTTPError as exc:
            raise IdpUnavailable(
                "Keycloak OIDC request failed",
                log_context={"endpoint": endpoint, "error": str(exc)},
            ) from exc
        if resp.status_code == 204 or not resp.content:
            return resp.status_code, {}
        try:
            body = resp.json()
        except ValueError as exc:
            if resp.status_code >= 500:
                raise IdpUnavailable(
                    f"Keycloak returned HTTP {resp.status_code} with non-JSON body",
                    log_context={"endpoint": endpoint, "status_code": resp.status_code},
                ) from exc
            return resp.status_code, {"error": "invalid_response", "error_description": resp.text}
        if not isinstance(body, dict):
            raise IdpUnavailable(
                "Keycloak response root must be a JSON object",
                log_context={"endpoint": endpoint},
            )
        return resp.status_code, body

    async def exchange_authorization_code(
        self, code: str, code_verifier: str, redirect_uri: str
    ) -> TokenExchangeResult:
        secret = await self._resolve_secret()
        status, body = await self._post_form(
            self._token_endpoint,
            {
                "grant_type": "authorization_code",
                "client_id": self._client_id,
                "client_secret": secret,
                "code": code,
                "code_verifier": code_verifier,
                "redirect_uri": redirect_uri,
            },
        )
        if status >= 500:
            raise IdpUnavailable(
                f"Authorization code exchange returned HTTP {status}",
                log_context={"status_code": status},
            )
        if status != 200:
            err_code = str(body.get("error", "authorization_code_exchange_failed"))
            if err_code in {"invalid_client", "unauthorized_client"}:
                self._cached_secret = None
                raise IdpUnavailable(
                    f"OIDC client auth failed ({err_code})",
                    log_context={"status_code": status, "error": err_code},
                )
            raise AuthError(
                f"Authorization code exchange rejected ({err_code})",
                http_status=400 if status == 400 else 401,
                details={"error": err_code},
            )
        return self._parse_token_response(body)

    async def refresh_offline_token(self, refresh_token: str) -> TokenExchangeResult:
        secret = await self._resolve_secret()
        status, body = await self._post_form(
            self._token_endpoint,
            {
                "grant_type": "refresh_token",
                "client_id": self._client_id,
                "client_secret": secret,
                "refresh_token": refresh_token,
            },
        )
        if status >= 500:
            raise IdpUnavailable(
                f"Offline token refresh returned HTTP {status}",
                log_context={"status_code": status},
            )
        err_code = str(body.get("error", "")) if isinstance(body, dict) else ""
        if status in (400, 401) or err_code in {"invalid_grant", "not_allowed"}:
            if err_code in {"invalid_client", "unauthorized_client"}:
                self._cached_secret = None
                raise IdpUnavailable(
                    f"OIDC client auth failed ({err_code})",
                    log_context={"status_code": status, "error": err_code},
                )
            raise GrantRefreshFailedError(
                f"Offline token refresh rejected ({err_code or status})",
                details={"error": err_code or f"http_{status}"},
            )
        if status != 200:
            raise IdpUnavailable(
                f"Offline token refresh returned unexpected HTTP {status}",
                log_context={"status_code": status},
            )
        return self._parse_token_response(body)

    async def exchange_token_for_audience(
        self,
        subject_token: str,
        *,
        audience: str,
        scopes: tuple[str, ...],
    ) -> TokenExchangeResult:
        """Plain RFC 8693 Hop 1 token exchange narrowing aud to a single downstream target."""
        secret = await self._resolve_secret()
        scope_parts = [f"aud-{audience}", *(s for s in scopes if s and not s.startswith("aud-"))]
        status, body = await self._post_form(
            self._token_endpoint,
            {
                "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                "client_id": self._client_id,
                "client_secret": secret,
                "subject_token": subject_token,
                "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
                "audience": audience,
                "scope": " ".join(scope_parts),
            },
        )
        if status >= 500:
            raise IdpUnavailable(
                f"Token exchange returned HTTP {status}",
                log_context={"status_code": status, "audience": audience},
            )
        err_code = str(body.get("error", "")) if isinstance(body, dict) else ""
        if status in (400, 401) or err_code in {"invalid_grant", "not_allowed"}:
            if err_code in {"invalid_client", "unauthorized_client"}:
                self._cached_secret = None
                raise IdpUnavailable(
                    f"OIDC client auth failed during token exchange ({err_code})",
                    log_context={"status_code": status, "error": err_code},
                )
            raise GrantRefreshFailedError(
                f"Token exchange rejected ({err_code or status})",
                details={"error": err_code or f"http_{status}", "audience": audience},
            )
        if status != 200:
            raise IdpUnavailable(
                f"Token exchange returned unexpected HTTP {status}",
                log_context={"status_code": status, "audience": audience},
            )
        return self._parse_token_response(body)

    async def revoke_token(self, token: str) -> None:
        """RFC 7009 POST to `{issuer}/protocol/openid-connect/revoke`."""
        secret = await self._resolve_secret()
        status, body = await self._post_form(
            self._revocation_endpoint,
            {
                "client_id": self._client_id,
                "client_secret": secret,
                "token": token,
                "token_type_hint": "refresh_token",
            },
        )
        if status >= 500:
            raise IdpUnavailable(
                f"Token revocation returned HTTP {status}",
                log_context={"status_code": status},
            )
        if status not in (200, 204):
            err_code = str(body.get("error", ""))
            if err_code in {"invalid_client", "unauthorized_client"}:
                self._cached_secret = None
                raise IdpUnavailable(
                    f"OIDC client auth failed during revocation ({err_code})",
                    log_context={"status_code": status, "error": err_code},
                )
            log.warning(
                "RFC 7009 token revocation returned HTTP %s (%s)", status, err_code
            )

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()
