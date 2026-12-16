"""web-bff OIDC service: PKCE login, refresh-token rotation and token exchanges (DESIGN §3.2, §3.6).

Routes stay thin; every Keycloak interaction of web-bff goes through this service.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urlencode

import httpx

from src.shared.config import AppConfig
from src.shared.errors import AuthError, DependencyUnavailable
from src.shared.ports import ClockPort, IdentityProviderPort
from src.shared.schemas import ExchangedToken, RequestedTokenType
from src.shared.token_cache import TokenExchangeCache
from src.web_bff.session_store import InMemorySessionStore, SessionRecord


def role_allowed_scopes(
    cfg: AppConfig, candidate_scopes: list[str], roles: frozenset[str]
) -> list[str]:
    """``candidate_scopes ∩ role_allowed_scopes(roles)`` from config (DESIGN §3.6)."""
    active_scopes = cfg.active_scopes()
    return [
        name
        for name in candidate_scopes
        if (scfg := active_scopes.get(name)) is not None and roles & set(scfg.allowed_roles)
    ]


class BffAuthService:
    """Owns the User_Token lifecycle and every User_Token exchange of web-bff."""

    def __init__(
        self,
        *,
        cfg: AppConfig,
        sessions: InMemorySessionStore,
        clock: ClockPort,
        get_idp: Callable[[], IdentityProviderPort],
        get_client_secret: Callable[[], Awaitable[str]],
        get_http: Callable[[], httpx.AsyncClient],
        token_cache: TokenExchangeCache,
    ) -> None:
        self._cfg = cfg
        self._sessions = sessions
        self._clock = clock
        self._get_idp = get_idp
        self._get_client_secret = get_client_secret
        self._get_http = get_http
        self._token_cache = token_cache
        self._web_app_cid = cfg.oidc.client_ids.web_app

    # ---- login -----------------------------------------------------------

    def authorization_url(self, *, register: bool) -> str:
        """Keycloak authorize (or self-registration) URL with PKCE S256 and single-use state."""
        state, challenge = self._sessions.issue_pkce_state()
        params = urlencode(
            {
                "response_type": "code",
                "client_id": self._web_app_cid,
                "redirect_uri": self._cfg.oidc.web_app_redirect_uri,
                "scope": f"openid aud-{self._web_app_cid}",
                "state": state,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        endpoint = "registrations" if register else "auth"
        realm_url = f"{self._cfg.oidc.front_url}/realms/{self._cfg.oidc.realm}"
        return f"{realm_url}/protocol/openid-connect/{endpoint}?{params}"

    async def complete_login(self, *, code: str, state: str) -> SessionRecord:
        verifier = self._sessions.consume_pkce_state(state)
        body = await self._token_request(
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": self._cfg.oidc.web_app_redirect_uri,
                "code_verifier": verifier,
            },
            failure_code="OIDC_CALLBACK_FAILED",
            failure_message="Login failed during code exchange.",
        )
        access_token, refresh_token = _tokens_from(body)
        principal = await self._get_idp().verify_access_token(
            access_token, expected_audience=self._web_app_cid
        )
        return self._sessions.create_session(
            user_token=access_token, refresh_token=refresh_token, principal=principal
        )

    # ---- refresh rotation -------------------------------------------------

    async def user_token(self, session: SessionRecord) -> str:
        """Return a valid User_Token, rotating it with the refresh token when near expiry."""
        async with session.refresh_lock:
            margin = self._cfg.oidc.cache_safety_margin_seconds
            if session.principal.exp - self._clock.now().timestamp() > margin:
                return session.user_token
            if session.refresh_token is None:
                self._sessions.delete_session(session.session_id)
                raise _session_expired("User token expired and no refresh token is held")
            try:
                body = await self._token_request(
                    {"grant_type": "refresh_token", "refresh_token": session.refresh_token},
                    failure_code="SESSION_EXPIRED",
                    failure_message="Session expired; please log in again.",
                )
            except AuthError:
                self._sessions.delete_session(session.session_id)
                raise
            access_token, refresh_token = _tokens_from(body)
            session.principal = await self._get_idp().verify_access_token(
                access_token, expected_audience=self._web_app_cid
            )
            session.user_token = access_token
            # Rotation: the new refresh token replaces the old one (never reused).
            session.refresh_token = refresh_token
            return access_token

    # ---- exchanges ----------------------------------------------------------

    async def exchange(
        self,
        session: SessionRecord,
        *,
        audience: str,
        candidate_scopes: list[str],
        requested_token_type: RequestedTokenType,
        cacheable: bool,
    ) -> ExchangedToken:
        """RFC 8693 exchange of the session's User_Token for ``audience`` (role-gated scopes)."""
        user_token = await self.user_token(session)
        granted = role_allowed_scopes(self._cfg, candidate_scopes, session.principal.roles)
        scope = " ".join([f"aud-{audience}", *granted])

        def _fetch() -> Awaitable[ExchangedToken]:
            return self._get_idp().exchange_token(
                subject_token=user_token,
                audience=audience,
                scope=scope,
                requested_token_type=requested_token_type,
            )

        if not cacheable:
            return await _fetch()
        p = session.principal
        return await self._token_cache.get_or_exchange(
            sub=p.sub, sid=p.sid, azp=self._web_app_cid, audience=audience, scope=scope, fetcher=_fetch
        )

    # ---- helpers ------------------------------------------------------------

    async def _token_request(
        self, form: dict[str, str], *, failure_code: str, failure_message: str
    ) -> dict[str, Any]:
        data = {
            **form,
            "client_id": self._web_app_cid,
            "client_secret": await self._get_client_secret(),
        }
        try:
            resp = await self._get_http().post(self._cfg.oidc.token_endpoint, data=data)
        except httpx.HTTPError as exc:
            raise DependencyUnavailable(
                f"OIDC token endpoint request failed: {type(exc).__name__}",
                code="IDP_UNAVAILABLE",
                public_message="Identity provider unavailable.",
            ) from exc
        if resp.status_code != 200:
            raise AuthError(
                f"OIDC token endpoint returned HTTP {resp.status_code} ({form['grant_type']})",
                code=failure_code,
                http_status=401,
                public_message=failure_message,
            )
        try:
            body = resp.json()
        except ValueError as exc:
            raise DependencyUnavailable(
                "OIDC token endpoint returned non-JSON",
                code="IDP_UNAVAILABLE",
                public_message="Identity provider returned an invalid token payload.",
            ) from exc
        if not isinstance(body, dict):
            raise DependencyUnavailable("OIDC token endpoint returned a non-object payload")
        return body


def _tokens_from(body: dict[str, Any]) -> tuple[str, str | None]:
    access_token = body.get("access_token")
    if not isinstance(access_token, str) or not access_token:
        raise DependencyUnavailable("OIDC token response missing access_token")
    refresh_token = body.get("refresh_token")
    return access_token, refresh_token if isinstance(refresh_token, str) and refresh_token else None


def _session_expired(message: str) -> AuthError:
    return AuthError(
        message,
        code="SESSION_EXPIRED",
        http_status=401,
        public_message="Session expired; please log in again.",
    )
