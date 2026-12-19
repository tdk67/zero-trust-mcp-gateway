"""Shared async JWT verification and RFC 8693 token-exchange adapter (IdentityProviderPort).

Cached JWKS with TTL + rate-limited unknown-kid refresh and failure backoff,
ClockPort-driven leeway-aware expiry, singleton audience enforcement,
email_verified check, typ == "Bearer" enforcement, and fail-closed roles∩scopes.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable, Mapping, Sequence
from datetime import timedelta
from typing import Any, Protocol, runtime_checkable

import httpx
import jwt as pyjwt

from src.shared.config import AppConfig, OidcScopeConfig
from src.shared.errors import (
    AudienceMismatch,
    EmailNotVerified,
    IdpUnavailable,
    TokenExchangeError,
    TokenInvalid,
)
from src.shared.ports import ClockPort, SystemClock
from src.shared.schemas import ExchangedToken, RequestedTokenType, VerifiedPrincipal

log = logging.getLogger(__name__)


@runtime_checkable
class OidcTransportPort(Protocol):
    """Async HTTP transport boundary for Keycloak JWKS and token endpoints."""

    async def get_jwks(self, jwks_uri: str) -> dict[str, Any]: ...

    async def post_token_exchange(
        self, token_endpoint: str, form_data: dict[str, str]
    ) -> tuple[int, dict[str, Any]]: ...

    async def aclose(self) -> None: ...


class HttpOidcTransport:
    """Production async httpx transport implementing OidcTransportPort."""

    def __init__(
        self,
        *,
        timeout_seconds: float,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be > 0")
        self._owns_client = client is None
        self._client = client if client is not None else httpx.AsyncClient(timeout=timeout_seconds)

    async def get_jwks(self, jwks_uri: str) -> dict[str, Any]:
        try:
            resp = await self._client.get(jwks_uri)
        except httpx.HTTPError as exc:
            raise IdpUnavailable(
                "JWKS request failed",
                log_context={"jwks_uri": jwks_uri, "error": str(exc)},
            ) from exc
        if resp.status_code != 200:
            raise IdpUnavailable(
                f"JWKS endpoint returned HTTP {resp.status_code}",
                log_context={"jwks_uri": jwks_uri, "status_code": resp.status_code},
            )
        try:
            body = resp.json()
        except ValueError as exc:
            raise IdpUnavailable(
                "JWKS endpoint returned invalid JSON",
                log_context={"jwks_uri": jwks_uri},
            ) from exc
        if not isinstance(body, dict):
            raise IdpUnavailable(
                "JWKS response root must be a JSON object",
                log_context={"jwks_uri": jwks_uri},
            )
        return body

    async def post_token_exchange(
        self, token_endpoint: str, form_data: dict[str, str]
    ) -> tuple[int, dict[str, Any]]:
        try:
            resp = await self._client.post(token_endpoint, data=form_data)
        except httpx.HTTPError as exc:
            raise IdpUnavailable(
                "Token exchange request failed",
                log_context={"token_endpoint": token_endpoint, "error": str(exc)},
            ) from exc
        try:
            body = resp.json()
        except ValueError as exc:
            if resp.status_code >= 500:
                raise IdpUnavailable(
                    f"Token endpoint returned HTTP {resp.status_code} with non-JSON body",
                    log_context={"token_endpoint": token_endpoint, "status_code": resp.status_code},
                ) from exc
            return resp.status_code, {"error": "invalid_response", "error_description": resp.text}
        if not isinstance(body, dict):
            raise IdpUnavailable(
                "Token endpoint response root must be a JSON object",
                log_context={"token_endpoint": token_endpoint},
            )
        return resp.status_code, body

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def __aenter__(self) -> HttpOidcTransport:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()


def _validate_numeric_claim(payload: dict[str, Any], name: str) -> float:
    raw = payload.get(name)
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise TokenInvalid(f"Invalid {name!r} claim type")
    return float(raw)


class JwtAuthAdapter:
    """Production async adapter implementing IdentityProviderPort."""

    def __init__(
        self,
        *,
        issuer: str,
        jwks_uri: str,
        token_endpoint: str,
        algorithms: Sequence[str],
        leeway_seconds: int,
        jwks_cache_ttl_seconds: int,
        jwks_min_refresh_interval_seconds: int,
        scopes_config: Mapping[str, OidcScopeConfig],
        clock: ClockPort,
        transport: OidcTransportPort,
        client_id: str | None = None,
        client_secret: str | None = None,
        client_secret_provider: Callable[[], Awaitable[str]] | None = None,
    ) -> None:
        alg_list = [a.strip() for a in algorithms if isinstance(a, str) and a.strip()]
        if not alg_list:
            raise ValueError("algorithms must be a non-empty sequence")
        if any(a.lower() == "none" for a in alg_list):
            raise ValueError("algorithms must not include 'none'")
        if leeway_seconds < 0:
            raise ValueError("leeway_seconds must be >= 0")
        if jwks_cache_ttl_seconds < 1:
            raise ValueError("jwks_cache_ttl_seconds must be >= 1")
        if jwks_min_refresh_interval_seconds < 1:
            raise ValueError("jwks_min_refresh_interval_seconds must be >= 1")
        if not isinstance(scopes_config, Mapping):
            raise TypeError("scopes_config must be a Mapping[str, OidcScopeConfig]")
        for scope_name, scope_cfg in scopes_config.items():
            if not isinstance(scope_name, str) or not isinstance(scope_cfg, OidcScopeConfig):
                raise TypeError(
                    f"scopes_config[{scope_name!r}] must be an OidcScopeConfig instance"
                )

        # Fail-fast validation of exchange credentials (N-2)
        if client_id is None and client_secret is None and client_secret_provider is None:
            normalized_client_id: str | None = None
            normalized_secret: str | None = None
        else:
            if not isinstance(client_id, str) or not client_id.strip():
                raise ValueError("client_id must be a non-empty string when exchange credentials are set")
            if client_secret is not None and client_secret_provider is not None:
                raise ValueError("Provide either client_secret or client_secret_provider, not both")
            if client_secret is None and client_secret_provider is None:
                raise ValueError("client_secret or client_secret_provider is required when client_id is set")
            if client_secret is not None and (not isinstance(client_secret, str) or not client_secret.strip()):
                raise ValueError("client_secret must be a non-empty string")
            normalized_client_id = client_id.strip()
            normalized_secret = client_secret

        self._issuer = issuer
        self._jwks_uri = jwks_uri
        self._token_endpoint = token_endpoint
        self._algorithms = tuple(alg_list)
        self._leeway = float(leeway_seconds)
        self._jwks_cache_ttl_seconds = float(jwks_cache_ttl_seconds)
        self._jwks_min_refresh_interval_seconds = float(jwks_min_refresh_interval_seconds)
        self._scopes_config: dict[str, OidcScopeConfig] = dict(scopes_config)
        self._clock = clock
        self._transport = transport
        self._client_id = normalized_client_id
        self._client_secret = normalized_secret
        self._client_secret_provider = client_secret_provider
        self._cached_client_secret: str | None = None
        self._secret_lock = asyncio.Lock()

        self._jwk_cache: dict[str, pyjwt.PyJWK] = {}
        self._jwks_fetched_at: float | None = None
        self._last_kid_miss_refresh_at: float | None = None
        self._last_refresh_failure_at: float | None = None
        self._last_refresh_failure_msg: str | None = None
        self._jwks_lock = asyncio.Lock()

    @classmethod
    def from_config(
        cls,
        cfg: AppConfig,
        *,
        clock: ClockPort | None = None,
        transport: OidcTransportPort | None = None,
        client_id: str | None = None,
        client_secret: str | None = None,
        client_secret_provider: Callable[[], Awaitable[str]] | None = None,
    ) -> JwtAuthAdapter:
        """Construct JwtAuthAdapter strictly from validated AppConfig."""
        return cls(
            issuer=cfg.oidc.issuer,
            jwks_uri=cfg.oidc.jwks_uri,
            token_endpoint=cfg.oidc.token_endpoint,
            algorithms=cfg.oidc.jwt_algorithms,
            leeway_seconds=cfg.oidc.jwt_leeway_seconds,
            jwks_cache_ttl_seconds=cfg.oidc.jwks_cache_ttl_seconds,
            jwks_min_refresh_interval_seconds=cfg.oidc.jwks_min_refresh_interval_seconds,
            scopes_config=cfg.active_scopes(),
            clock=clock if clock is not None else SystemClock(),
            transport=(
                transport
                if transport is not None
                else HttpOidcTransport(timeout_seconds=float(cfg.timeouts.http_seconds))
            ),
            client_id=client_id,
            client_secret=client_secret,
            client_secret_provider=client_secret_provider,
        )

    def clear_jwks_cache(self) -> None:
        """Reset cached JWKS state (for test isolation)."""
        self._jwk_cache.clear()
        self._jwks_fetched_at = None
        self._last_kid_miss_refresh_at = None
        self._last_refresh_failure_at = None
        self._last_refresh_failure_msg = None

    async def aclose(self) -> None:
        await self._transport.aclose()

    async def __aenter__(self) -> JwtAuthAdapter:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()

    async def _refresh_jwks(self, now_ts: float) -> None:
        try:
            data = await self._transport.get_jwks(self._jwks_uri)
            keys = data.get("keys")
            if not isinstance(keys, list):
                raise IdpUnavailable(
                    "Malformed JWKS response: missing 'keys' list",
                    log_context={"jwks_uri": self._jwks_uri},
                )
            new_cache: dict[str, pyjwt.PyJWK] = {}
            for jwk_dict in keys:
                if not isinstance(jwk_dict, dict):
                    continue
                use = jwk_dict.get("use")
                if use is not None and use != "sig":
                    continue
                jwk_alg = jwk_dict.get("alg")
                if isinstance(jwk_alg, str) and jwk_alg not in self._algorithms:
                    continue
                kid = jwk_dict.get("kid")
                if isinstance(kid, str) and kid:
                    try:
                        new_cache[kid] = pyjwt.PyJWK.from_dict(jwk_dict)
                    except pyjwt.PyJWKError as exc:
                        raise IdpUnavailable(
                            "Malformed JWK entry",
                            log_context={"kid": kid, "error": str(exc)},
                        ) from exc
            if not new_cache:
                raise IdpUnavailable(
                    "JWKS response contained no usable signing keys",
                    log_context={"jwks_uri": self._jwks_uri},
                )
        except IdpUnavailable as exc:
            self._last_refresh_failure_at = now_ts
            self._last_refresh_failure_msg = exc.message
            log.warning("JWKS refresh failed: %s (context=%s)", exc.message, exc.log_context)
            raise

        self._jwk_cache = new_cache
        self._jwks_fetched_at = now_ts
        self._last_refresh_failure_at = None
        self._last_refresh_failure_msg = None

    async def _get_signing_key(self, kid: str) -> pyjwt.PyJWK:
        now_ts = self._clock.now().timestamp()
        if (
            self._jwks_fetched_at is not None
            and (now_ts - self._jwks_fetched_at) < self._jwks_cache_ttl_seconds
            and kid in self._jwk_cache
        ):
            return self._jwk_cache[kid]

        async with self._jwks_lock:
            now_ts = self._clock.now().timestamp()
            is_fresh = (
                self._jwks_fetched_at is not None
                and (now_ts - self._jwks_fetched_at) < self._jwks_cache_ttl_seconds
            )
            if is_fresh and kid in self._jwk_cache:
                return self._jwk_cache[kid]

            in_failure_backoff = (
                self._last_refresh_failure_at is not None
                and (now_ts - self._last_refresh_failure_at) < self._jwks_min_refresh_interval_seconds
            )

            if not is_fresh:
                if in_failure_backoff:
                    raise IdpUnavailable(
                        "JWKS refresh temporarily backed off after recent failure",
                        log_context={"cached_failure": self._last_refresh_failure_msg},
                    )
                await self._refresh_jwks(now_ts)
                if kid not in self._jwk_cache:
                    self._last_kid_miss_refresh_at = now_ts
                    raise TokenInvalid("Unknown signing key", details={"kid": kid})
                return self._jwk_cache[kid]

            if in_failure_backoff:
                raise IdpUnavailable(
                    "JWKS refresh temporarily backed off after recent failure",
                    log_context={"cached_failure": self._last_refresh_failure_msg},
                )

            if (
                self._last_kid_miss_refresh_at is not None
                and (now_ts - self._last_kid_miss_refresh_at) < self._jwks_min_refresh_interval_seconds
            ):
                raise TokenInvalid(
                    "Unknown signing key (JWKS refresh rate-limited)",
                    details={"kid": kid},
                )

            self._last_kid_miss_refresh_at = now_ts
            await self._refresh_jwks(now_ts)
            if kid not in self._jwk_cache:
                raise TokenInvalid("Unknown signing key", details={"kid": kid})
            return self._jwk_cache[kid]

    async def verify_access_token(
        self, token: str, expected_audience: str
    ) -> VerifiedPrincipal:
        """Verify JWT asynchronously via cached JWKS and ClockPort, computing fail-closed roles∩scopes."""
        try:
            header = pyjwt.get_unverified_header(token)
        except pyjwt.DecodeError as exc:
            log.debug("JWT header decode failed: %s", exc)
            raise TokenInvalid("JWT decode error", log_context={"error": str(exc)}) from exc

        if not isinstance(header, dict):
            raise TokenInvalid("JWT header must be a JSON object")
        alg = header.get("alg")
        if not isinstance(alg, str) or alg not in self._algorithms:
            raise TokenInvalid("Unsupported or missing JWT algorithm", details={"alg": alg})
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise TokenInvalid("Missing JWT kid header")

        signing_key = await self._get_signing_key(kid)

        try:
            payload: dict[str, Any] = pyjwt.decode(
                token,
                signing_key.key,
                algorithms=list(self._algorithms),
                issuer=self._issuer,
                options={
                    "verify_signature": True,
                    "verify_iss": True,
                    "verify_aud": False,
                    "verify_exp": False,
                    "verify_iat": False,
                    "verify_nbf": False,
                    "require": ["exp", "iat", "sub", "azp", "aud", "iss"],
                },
            )
        except pyjwt.PyJWTError as exc:
            log.debug("JWT decode failed: %s", exc)
            raise TokenInvalid("JWT verification failed", log_context={"error": str(exc)}) from exc

        exp_ts = _validate_numeric_claim(payload, "exp")
        iat_ts = _validate_numeric_claim(payload, "iat")
        now_ts = self._clock.now().timestamp()

        if exp_ts + self._leeway <= now_ts:
            raise TokenInvalid("Token expired")
        if iat_ts - self._leeway > now_ts:
            raise TokenInvalid("Token issued in the future")
        if "nbf" in payload:
            nbf_ts = _validate_numeric_claim(payload, "nbf")
            if nbf_ts - self._leeway > now_ts:
                raise TokenInvalid("Token not yet valid")

        if payload.get("typ") != "Bearer":
            raise TokenInvalid(
                "Invalid token typ: expected 'Bearer'",
                details={"typ": payload.get("typ")},
            )

        aud_raw = payload.get("aud")
        if isinstance(aud_raw, str) and aud_raw:
            aud_list = [aud_raw]
        elif isinstance(aud_raw, list) and aud_raw and all(isinstance(a, str) and a for a in aud_raw):
            aud_list = list(aud_raw)
        else:
            raise TokenInvalid("Invalid aud claim")

        if aud_list != [expected_audience]:
            raise AudienceMismatch(
                "Token audience mismatch",
                details={"expected_audience": expected_audience},
                log_context={"aud": aud_list, "expected_audience": expected_audience},
            )

        if payload.get("email_verified") is not True:
            raise EmailNotVerified("Email verification required")

        sub = payload.get("sub")
        azp = payload.get("azp")
        if not isinstance(sub, str) or not sub or not isinstance(azp, str) or not azp:
            raise TokenInvalid("Missing sub or azp claim")

        realm_access = payload.get("realm_access")
        if isinstance(realm_access, dict) and isinstance(realm_access.get("roles"), list):
            roles: frozenset[str] = frozenset(
                r for r in realm_access["roles"] if isinstance(r, str) and r
            )
        else:
            roles = frozenset()

        scope_raw = payload.get("scope", "")
        token_scopes: frozenset[str] = (
            frozenset(scope_raw.split()) if isinstance(scope_raw, str) else frozenset()
        )

        # Fail-closed: unknown scopes and non-operation scopes (openid, lab-claims, aud-*)
        # remain in principal.scopes but are NEVER placed in effective_permissions.
        effective: set[str] = set()
        for scope_name in token_scopes:
            scope_cfg = self._scopes_config.get(scope_name)
            if scope_cfg is None:
                continue
            if roles & set(scope_cfg.allowed_roles):
                effective.add(scope_name)

        return VerifiedPrincipal(
            sub=sub,
            azp=azp,
            aud=aud_list,
            sid=payload.get("sid") if isinstance(payload.get("sid"), str) else None,
            email=payload.get("email") if isinstance(payload.get("email"), str) else None,
            email_verified=True,
            roles=roles,
            scopes=token_scopes,
            effective_permissions=frozenset(effective),
            exp=int(exp_ts),
        )

    async def _resolve_client_secret(self) -> str:
        if self._client_secret is not None:
            return self._client_secret
        if self._client_secret_provider is None:
            raise IdpUnavailable(
                "OIDC client secret provider is not configured",
                log_context={"client_id": self._client_id},
            )
        async with self._secret_lock:
            if self._cached_client_secret is None:
                secret = await self._client_secret_provider()
                if not isinstance(secret, str) or not secret.strip():
                    raise IdpUnavailable(
                        "Client secret provider returned empty secret",
                        log_context={"client_id": self._client_id},
                    )
                self._cached_client_secret = secret
            return self._cached_client_secret

    async def exchange_token(
        self,
        subject_token: str,
        audience: str,
        scope: str,
        requested_token_type: RequestedTokenType,
    ) -> ExchangedToken:
        """Execute RFC 8693 OAuth 2.0 Token Exchange against the configured token endpoint."""
        if self._client_id is None:
            raise RuntimeError("JwtAuthAdapter was constructed in verify-only mode without client_id")
        secret = await self._resolve_client_secret()

        form_data = {
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "client_id": self._client_id,
            "client_secret": secret,
            "subject_token": subject_token,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "audience": audience,
            "scope": scope,
            "requested_token_type": requested_token_type.value,
        }
        status, body = await self._transport.post_token_exchange(self._token_endpoint, form_data)
        if status >= 500:
            log.warning("Token endpoint returned HTTP %s", status)
            raise IdpUnavailable(
                f"Token endpoint returned HTTP {status}",
                log_context={"token_endpoint": self._token_endpoint, "status_code": status},
            )
        if status != 200:
            err_code = body.get("error") if isinstance(body.get("error"), str) else "token_exchange_failed"
            err_desc = (
                body.get("error_description")
                if isinstance(body.get("error_description"), str)
                else err_code
            )
            if err_code in {"invalid_client", "unauthorized_client"}:
                self._cached_client_secret = None
                log.error("Token exchange client authentication failed (%s): %s", err_code, err_desc)
                raise IdpUnavailable(
                    f"Token exchange client auth failed ({status}): {err_code}",
                    log_context={"status_code": status, "error": err_code, "client_id": self._client_id},
                )
            log.debug("Token exchange rejected (%s): %s", status, err_desc)
            raise TokenExchangeError(
                f"Token exchange rejected ({status}): {err_desc}",
                details={"error": err_code},
                log_context={"status_code": status, "error": err_code},
            )

        access_token = body.get("access_token")
        if not isinstance(access_token, str) or not access_token:
            raise IdpUnavailable(
                "Token exchange response missing 'access_token'",
                log_context={"token_endpoint": self._token_endpoint},
            )
        expires_in = body.get("expires_in")
        if isinstance(expires_in, bool) or not isinstance(expires_in, (int, float)) or expires_in <= 0:
            raise IdpUnavailable(
                "Token exchange response has invalid 'expires_in'",
                log_context={"token_endpoint": self._token_endpoint},
            )

        granted_scope = body.get("scope")
        if not isinstance(granted_scope, str):
            raise IdpUnavailable(
                "Token exchange response missing valid 'scope' string",
                log_context={"token_endpoint": self._token_endpoint},
            )

        expires_at = self._clock.now() + timedelta(seconds=float(expires_in))
        return ExchangedToken(
            access_token=access_token,
            expires_at=expires_at,
            scope=granted_scope,
        )


class HttpTokenIntrospector:
    """RFC 7662 HTTP token introspection client implementing TokenIntrospectionPort."""

    def __init__(
        self,
        *,
        introspection_endpoint: str,
        client_id: str,
        client_secret: str | None = None,
        client_secret_provider: Callable[[], Awaitable[str]] | None = None,
        timeout_seconds: float,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        if not isinstance(introspection_endpoint, str) or not introspection_endpoint.strip():
            raise ValueError("introspection_endpoint must be a non-empty string")
        if not isinstance(client_id, str) or not client_id.strip():
            raise ValueError("client_id must be a non-empty string")
        if client_secret is not None and client_secret_provider is not None:
            raise ValueError("Provide either client_secret or client_secret_provider, not both")
        if client_secret is None and client_secret_provider is None:
            raise ValueError("client_secret or client_secret_provider is required")
        if client_secret is not None and (not isinstance(client_secret, str) or not client_secret.strip()):
            raise ValueError("client_secret must be a non-empty string")
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be > 0")

        self._endpoint = introspection_endpoint.strip()
        self._client_id = client_id.strip()
        self._client_secret = client_secret
        self._client_secret_provider = client_secret_provider
        self._cached_client_secret: str | None = None
        self._secret_lock = asyncio.Lock()
        self._owns_client = client is None
        self._client = client if client is not None else httpx.AsyncClient(timeout=timeout_seconds)

    @classmethod
    def from_config(
        cls,
        cfg: AppConfig,
        *,
        client_id: str,
        client_secret: str | None = None,
        client_secret_provider: Callable[[], Awaitable[str]] | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> HttpTokenIntrospector:
        """Construct HttpTokenIntrospector strictly from validated AppConfig."""
        endpoint = f"{cfg.oidc.token_endpoint.rstrip('/')}/introspect"
        return cls(
            introspection_endpoint=endpoint,
            client_id=client_id,
            client_secret=client_secret,
            client_secret_provider=client_secret_provider,
            timeout_seconds=float(cfg.timeouts.http_seconds),
            client=client,
        )

    async def _resolve_client_secret(self) -> str:
        if self._client_secret is not None:
            return self._client_secret
        if self._client_secret_provider is None:
            raise IdpUnavailable(
                "OIDC client secret provider is not configured",
                log_context={"client_id": self._client_id},
            )
        async with self._secret_lock:
            if self._cached_client_secret is None:
                secret = await self._client_secret_provider()
                if not isinstance(secret, str) or not secret.strip():
                    raise IdpUnavailable(
                        "Client secret provider returned empty secret",
                        log_context={"client_id": self._client_id},
                    )
                self._cached_client_secret = secret
            return self._cached_client_secret

    async def introspect_token(self, token: str) -> dict[str, Any]:
        """POST an RFC 7662 introspection request and return the parsed JSON object."""
        secret = await self._resolve_client_secret()
        form_data = {
            "client_id": self._client_id,
            "client_secret": secret,
            "token": token,
        }
        try:
            resp = await self._client.post(self._endpoint, data=form_data)
        except httpx.HTTPError as exc:
            raise IdpUnavailable(
                "Token introspection request failed",
                log_context={"introspection_endpoint": self._endpoint, "error": str(exc)},
            ) from exc
        if resp.status_code != 200:
            if resp.status_code in (401, 403):
                self._cached_client_secret = None
            raise IdpUnavailable(
                f"Token introspection endpoint returned HTTP {resp.status_code}",
                log_context={
                    "introspection_endpoint": self._endpoint,
                    "status_code": resp.status_code,
                },
            )
        try:
            body = resp.json()
        except ValueError as exc:
            raise IdpUnavailable(
                "Token introspection endpoint returned invalid JSON",
                log_context={"introspection_endpoint": self._endpoint},
            ) from exc
        if not isinstance(body, dict):
            raise IdpUnavailable(
                "Token introspection response root must be a JSON object",
                log_context={"introspection_endpoint": self._endpoint},
            )
        return body

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()
