"""Shared JWT verification adapter (IdentityProviderPort).

Cached JWKS + leeway-aware expiry + audience enforcement +
email_verified check + roles∩scopes effective permissions.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from typing import Any

from src.shared.ports import ClockPort, IdentityProviderPort, SystemClock
from src.shared.schemas import ExchangedToken, RequestedTokenType, VerifiedPrincipal

log = logging.getLogger(__name__)


def _allowed_role_names(scope_cfg: Any) -> set[str]:
    """Extract allowed_roles from a scope config (Pydantic model or dict)."""
    if hasattr(scope_cfg, "allowed_roles"):
        return set(scope_cfg.allowed_roles)
    if isinstance(scope_cfg, dict):
        raw = scope_cfg.get("allowed_roles", [])
        return set(raw) if isinstance(raw, list) else {raw}
    return set()


def _fetch_jwks(fetch_fn: Callable[[str], dict[str, Any]] | None,
                uri: str) -> dict[str, Any]:
    """Fetch JWKS — either via injected test function or real HTTP."""
    if fetch_fn is not None:
        return fetch_fn(uri)
    import httpx
    resp = httpx.get(uri, timeout=10.0)
    resp.raise_for_status()
    return resp.json()


class JwtAuthAdapter:
    """Production adapter implementing IdentityProviderPort.

    Verifies JWT signatures via cached JWKS (fetched on first access or
    when an unknown ``kid`` is encountered), enforces audience,
    ``email_verified``, and computes ``effective_permissions = roles ∩ allowed_roles(scope)``.
    """

    def __init__(
        self,
        issuer: str,
        *,
        jwks_uri: str,
        clock: ClockPort | None = None,
        leeway_seconds: int = 30,
        scopes_config: dict[str, Any] | None = None,
        token_endpoint: str | None = None,
        client_id: str | None = None,
        client_secret: str | None = None,
        _fetch_jwks: Callable[[str], dict[str, Any]] | None = None,
    ) -> None:
        self._issuer = issuer
        self._jwks_uri = jwks_uri
        self._clock = clock or SystemClock()
        self._leeway = leeway_seconds
        self._scopes_config: dict[str, Any] = scopes_config or {}
        self._token_endpoint = token_endpoint
        self._client_id = client_id
        self._client_secret = client_secret
        self._fetch_jwks = _fetch_jwks

        # Per-instance JWKS cache: kid -> PyJWK
        self._jwk_cache: dict[str, Any] = {}

    # ------------------------------------------------------------------
    #  JWKS cache management (exposed for test isolation)
    # ------------------------------------------------------------------

    def clear_jwks_cache(self) -> None:
        self._jwk_cache.clear()

    # ------------------------------------------------------------------
    #  IdentityProviderPort
    # ------------------------------------------------------------------

    def verify_access_token(
        self, token: str, expected_audience: str
    ) -> VerifiedPrincipal:
        """Verify JWT, extract claims, compute effective permissions."""
        import jwt as pyjwt

        # Peek at the kid from the JWT header
        try:
            header = pyjwt.get_unverified_header(token)
        except pyjwt.DecodeError as exc:
            raise ValueError("JWT decode error") from exc

        kid: str | None = header.get("kid") if isinstance(header, dict) else None

        # Fetch JWKS if we don't have this kid yet
        if kid and kid not in self._jwk_cache:
            data = _fetch_jwks(self._fetch_jwks, self._jwks_uri)
            keys = data.get("keys", [])
            for jwk_dict in keys:
                k = jwk_dict.get("kid")
                if k:
                    self._jwk_cache[k] = pyjwt.PyJWK.from_dict(jwk_dict)

        signing_key = self._jwk_cache.get(kid) if kid else None
        if signing_key is None:
            raise ValueError("JWT verification failed: unknown signing key")

        try:
            payload: dict[str, Any] = pyjwt.decode(
                token,
                signing_key.key,
                algorithms=["RS256"],
                issuer=self._issuer,
                leeway=self._leeway,
                options={
                    "verify_signature": True,
                    "verify_iss": True,
                    "verify_aud": False,
                    "verify_exp": True,
                    "verify_iat": True,
                },
            )
        except pyjwt.ExpiredSignatureError:
            raise ValueError("expired")
        except pyjwt.PyJWTError as exc:
            log.warning("JWT decode failed: %s", exc)
            raise ValueError(f"JWT decode failed: {exc}") from exc

        # -- audience -----------------------------------------------------------
        aud_list: list[str] = (
            [payload["aud"]]
            if isinstance(payload.get("aud"), str)
            else list(payload.get("aud", []))
        )
        if expected_audience not in aud_list:
            raise ValueError(
                f"AUDIENCE_MISMATCH: token aud={aud_list} "
                f"does not contain {expected_audience}"
            )

        # -- email_verified -----------------------------------------------------
        if payload.get("email_verified") is not True:
            raise ValueError("EMAIL_NOT_VERIFIED")

        # -- sub / azp ----------------------------------------------------------
        sub = payload.get("sub")
        azp = payload.get("azp")
        if not sub or not azp:
            raise ValueError("INVALID_TOKEN: missing sub or azp claim")

        # -- roles & scopes -----------------------------------------------------
        roles: frozenset[str] = frozenset(
            payload.get("realm_access", {}).get("roles", [])
        )
        token_scopes: frozenset[str] = frozenset(
            payload.get("scope", "").split()
        )

        # effective_permissions = {s in token_scopes | role in allowed_roles(s)}
        effective: set[str] = set()
        for scope_name in token_scopes:
            scope_cfg = self._scopes_config.get(scope_name)
            if scope_cfg is None:
                effective.add(scope_name)
            else:
                allowed = _allowed_role_names(scope_cfg)
                if roles & allowed:
                    effective.add(scope_name)

        return VerifiedPrincipal(
            sub=sub,
            azp=azp,
            aud=aud_list,
            sid=payload.get("sid"),
            email=payload.get("email"),
            email_verified=True,
            roles=roles,
            scopes=token_scopes,
            effective_permissions=frozenset(effective),
            exp=payload["exp"],
        )

    async def exchange_token(
        self,
        subject_token: str,
        audience: str,
        scope: str,
        requested_token_type: RequestedTokenType,
    ) -> ExchangedToken:
        """RFC 8693 token exchange via the configured token endpoint."""
        raise NotImplementedError("exchange_token not yet implemented in adapter")
