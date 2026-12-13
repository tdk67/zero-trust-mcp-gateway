"""Server-side session store, OIDC PKCE routes, and BFF proxy routes (T-05b-2 skeleton)."""

from __future__ import annotations

import base64
import hashlib
import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, Cookie, Header, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, ConfigDict, Field

from src.shared.audit_client import sanitize_correlation_id
from src.shared.config import AppConfig, ConfidentialOidcClientConfig
from src.shared.errors import AuthError, BadRequestError, DependencyUnavailable
from src.shared.ports import ClockPort, IdentityProviderPort
from src.shared.schemas import AgentMode, RequestedTokenType, VerifiedPrincipal

SESSION_COOKIE_NAME = "zt_session"


@dataclass
class SessionRecord:
    """Server-side authenticated BFF session (tokens never leave web-bff)."""

    session_id: str
    user_token: str
    refresh_token: str | None
    principal: VerifiedPrincipal
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class PendingPkceState:
    state: str
    code_verifier: str
    created_at: datetime


class InMemorySessionStore:
    """Server-side session & single-use PKCE state store."""

    def __init__(self, *, idle_ttl_seconds: int, max_ttl_seconds: int, clock: ClockPort) -> None:
        self._idle_ttl = timedelta(seconds=idle_ttl_seconds)
        self._max_ttl = timedelta(seconds=max_ttl_seconds)
        self._clock = clock
        self._sessions: dict[str, SessionRecord] = {}
        self._pkce_states: dict[str, PendingPkceState] = {}

    def issue_pkce_state(self) -> tuple[str, str]:
        verifier = secrets.token_urlsafe(48)
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
        challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        state = secrets.token_urlsafe(24)
        self._pkce_states[state] = PendingPkceState(
            state=state, code_verifier=verifier, created_at=self._clock.now()
        )
        return state, challenge

    def consume_pkce_state(self, state: str) -> str:
        entry = self._pkce_states.pop(state, None)
        if entry is None:
            raise BadRequestError(
                "Invalid or replayed OIDC state",
                code="INVALID_OIDC_STATE",
                public_message="Invalid or expired login state.",
            )
        if (self._clock.now() - entry.created_at) > timedelta(minutes=10):
            raise BadRequestError(
                "Expired OIDC state",
                code="EXPIRED_OIDC_STATE",
                public_message="Login state expired; please retry.",
            )
        return entry.code_verifier

    def create_session(
        self,
        *,
        user_token: str,
        refresh_token: str | None,
        principal: VerifiedPrincipal,
    ) -> SessionRecord:
        now = self._clock.now()
        sid = secrets.token_urlsafe(32)
        rec = SessionRecord(
            session_id=sid,
            user_token=user_token,
            refresh_token=refresh_token,
            principal=principal,
            created_at=now,
            last_seen_at=now,
            expires_at=now + self._max_ttl,
        )
        self._sessions[sid] = rec
        return rec

    def get_valid_session(self, session_id: str | None) -> SessionRecord:
        if not session_id or session_id not in self._sessions:
            raise AuthError(
                "Missing or unknown session",
                code="UNAUTHENTICATED",
                http_status=401,
                public_message="Authentication required.",
            )
        rec = self._sessions[session_id]
        now = self._clock.now()
        if now >= rec.expires_at or (now - rec.last_seen_at) >= self._idle_ttl:
            self._sessions.pop(session_id, None)
            raise AuthError(
                "Session expired",
                code="SESSION_EXPIRED",
                http_status=401,
                public_message="Session expired; please log in again.",
            )
        rec.last_seen_at = now
        return rec

    def delete_session(self, session_id: str | None) -> None:
        if session_id:
            self._sessions.pop(session_id, None)


class BffChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    prompt: str = Field(min_length=1, max_length=4000)
    mode: AgentMode | None = None


def _role_allowed_scopes(
    cfg: AppConfig, candidate_scopes: list[str], roles: frozenset[str]
) -> list[str]:
    active_scopes = cfg.active_scopes()
    allowed: list[str] = []
    for sname in candidate_scopes:
        scfg = active_scopes.get(sname)
        if scfg is not None and (roles & set(scfg.allowed_roles)):
            allowed.append(sname)
    return allowed


def build_bff_router(
    *,
    cfg: AppConfig,
    session_store: InMemorySessionStore,
    get_idp: Callable[[], IdentityProviderPort],
    get_client_secret: Callable[[], Awaitable[str]],
    get_http: Callable[[], httpx.AsyncClient],
    is_healthy: Callable[[], bool],
) -> APIRouter:
    """Build web-bff OIDC + manual API proxy + chat BFF routes."""
    router = APIRouter()
    apisix_url = f"http://{cfg.services.apisix.host}:{cfg.services.apisix.port}"
    agent_url = f"http://{cfg.services.ai_agent.host}:{cfg.services.ai_agent.port}"

    @router.get("/healthz")
    async def healthz() -> JSONResponse:
        if not is_healthy():
            return JSONResponse(status_code=503, content={"status": "unhealthy"})
        return JSONResponse(status_code=200, content={"status": "ok"})

    @router.get("/auth/login")
    async def auth_login() -> RedirectResponse:
        state, challenge = session_store.issue_pkce_state()
        params = urlencode(
            {
                "response_type": "code",
                "client_id": "web-app",
                "redirect_uri": cfg.oidc.web_app_redirect_uri,
                "scope": "openid aud-web-app",
                "state": state,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        auth_url = f"{cfg.oidc.front_url}/realms/{cfg.oidc.realm}/protocol/openid-connect/auth?{params}"
        return RedirectResponse(url=auth_url, status_code=302)

    @router.get("/auth/callback")
    async def auth_callback(
        code: str | None = None,
        state: str | None = None,
    ) -> JSONResponse:
        if not code or not state:
            raise BadRequestError(
                "Missing code or state in OIDC callback",
                code="INVALID_OIDC_CALLBACK",
                public_message="Missing code or state parameter.",
            )
        verifier = session_store.consume_pkce_state(state)
        client_secret = await get_client_secret()

        try:
            tok_resp = await get_http().post(
                cfg.oidc.token_endpoint,
                data={
                    "grant_type": "authorization_code",
                    "client_id": "web-app",
                    "client_secret": client_secret,
                    "code": code,
                    "redirect_uri": cfg.oidc.web_app_redirect_uri,
                    "code_verifier": verifier,
                },
            )
        except httpx.HTTPError as exc:
            raise DependencyUnavailable(
                f"OIDC token endpoint request failed: {exc}",
                code="IDP_UNAVAILABLE",
                public_message="Identity provider unavailable.",
            ) from exc

        if tok_resp.status_code != 200:
            raise AuthError(
                f"Authorization code exchange failed ({tok_resp.status_code})",
                code="OIDC_CALLBACK_FAILED",
                http_status=401,
                public_message="Login failed during code exchange.",
            )

        tok_body = tok_resp.json()
        access_token = tok_body.get("access_token")
        refresh_token = tok_body.get("refresh_token")
        if not isinstance(access_token, str) or not access_token:
            raise DependencyUnavailable("OIDC token response missing access_token")

        principal = await get_idp().verify_access_token(
            access_token, expected_audience="web-app"
        )
        session = session_store.create_session(
            user_token=access_token,
            refresh_token=refresh_token if isinstance(refresh_token, str) else None,
            principal=principal,
        )
        resp = JSONResponse(
            status_code=200,
            content={
                "authenticated": True,
                "user": {
                    "sub": principal.sub,
                    "email": principal.email,
                    "roles": sorted(principal.roles),
                    "sid": principal.sid,
                },
            },
        )
        resp.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=session.session_id,
            httponly=True,
            samesite="lax",
            path="/",
        )
        return resp

    @router.post("/auth/logout")
    async def auth_logout(
        zt_session: str | None = Cookie(default=None),
    ) -> JSONResponse:
        session_store.delete_session(zt_session)
        resp = JSONResponse(status_code=200, content={"authenticated": False})
        resp.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
        return resp

    @router.get("/api/me")
    async def api_me(
        zt_session: str | None = Cookie(default=None),
    ) -> JSONResponse:
        session = session_store.get_valid_session(zt_session)
        p = session.principal
        return JSONResponse(
            status_code=200,
            content={
                "sub": p.sub,
                "email": p.email,
                "email_verified": p.email_verified,
                "roles": sorted(p.roles),
                "azp": p.azp,
                "aud": list(p.aud),
                "sid": p.sid,
                "exp": p.exp,
            },
        )

    async def _proxy_manual_api(
        *,
        session: SessionRecord,
        method: str,
        path: str,
        correlation_id: str,
        required_op_scope: str | None = None,
        json_body: dict[str, Any] | None = None,
        query_params: dict[str, str] | None = None,
    ) -> JSONResponse:
        web_cfg = cfg.oidc.clients["web-app"]
        assert isinstance(web_cfg, ConfidentialOidcClientConfig)
        api_aud = cfg.apisix.audience_client_id
        if required_op_scope is not None:
            candidate_scopes = [required_op_scope]
        else:
            candidate_scopes = [
                s
                for s in web_cfg.optional_scopes
                if s.startswith("tickets:") and s != "tickets:admin_reset"
            ]
        granted = _role_allowed_scopes(cfg, candidate_scopes, session.principal.roles)
        scope_str = " ".join([f"aud-{api_aud}", *granted])
        manual_tok = await get_idp().exchange_token(
            subject_token=session.user_token,
            audience=api_aud,
            scope=scope_str,
            requested_token_type=RequestedTokenType.ACCESS_TOKEN,
        )
        try:
            resp = await get_http().request(
                method,
                f"{apisix_url}{path}",
                headers={
                    "Authorization": f"Bearer {manual_tok.access_token}",
                    "X-Correlation-Id": correlation_id,
                },
                json=json_body,
                params=query_params,
            )
        except httpx.HTTPError as exc:
            raise DependencyUnavailable(
                f"APISIX request failed: {exc}",
                code="API_UNAVAILABLE",
                public_message="Tickets API gateway unavailable.",
            ) from exc

        if resp.status_code == 204 or not resp.content:
            return JSONResponse(
                status_code=resp.status_code,
                content=None,
                headers={"X-Correlation-Id": correlation_id},
            )
        return JSONResponse(
            status_code=resp.status_code,
            content=resp.json(),
            headers={"X-Correlation-Id": correlation_id},
        )

    @router.get("/api/tickets/mine")
    async def list_my_tickets(
        request: Request,
        zt_session: str | None = Cookie(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> JSONResponse:
        session = session_store.get_valid_session(zt_session)
        corr_id = sanitize_correlation_id(x_correlation_id)
        return await _proxy_manual_api(
            session=session,
            method="GET",
            path="/api/v1/tickets/mine",
            correlation_id=corr_id,
            required_op_scope="tickets:read_own",
            query_params=dict(request.query_params),
        )

    @router.post("/api/tickets")
    async def create_ticket(
        request: Request,
        zt_session: str | None = Cookie(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> JSONResponse:
        session = session_store.get_valid_session(zt_session)
        corr_id = sanitize_correlation_id(x_correlation_id)
        body = await request.json()
        return await _proxy_manual_api(
            session=session,
            method="POST",
            path="/api/v1/tickets",
            correlation_id=corr_id,
            required_op_scope="tickets:create",
            json_body=body,
        )

    @router.get("/api/tickets")
    async def list_all_tickets(
        request: Request,
        zt_session: str | None = Cookie(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> JSONResponse:
        session = session_store.get_valid_session(zt_session)
        corr_id = sanitize_correlation_id(x_correlation_id)
        return await _proxy_manual_api(
            session=session,
            method="GET",
            path="/api/v1/tickets",
            correlation_id=corr_id,
            required_op_scope="tickets:read_all",
            query_params=dict(request.query_params),
        )

    @router.get("/api/tickets/{ticket_id}")
    async def get_ticket(
        ticket_id: str,
        zt_session: str | None = Cookie(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> JSONResponse:
        session = session_store.get_valid_session(zt_session)
        corr_id = sanitize_correlation_id(x_correlation_id)
        op_scope = (
            "tickets:read_all"
            if _role_allowed_scopes(cfg, ["tickets:read_all"], session.principal.roles)
            else "tickets:read_own"
        )
        return await _proxy_manual_api(
            session=session,
            method="GET",
            path=f"/api/v1/tickets/{ticket_id}",
            correlation_id=corr_id,
            required_op_scope=op_scope,
        )

    @router.post("/api/tickets/{ticket_id}/triage")
    async def triage_ticket(
        ticket_id: str,
        request: Request,
        zt_session: str | None = Cookie(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> JSONResponse:
        session = session_store.get_valid_session(zt_session)
        corr_id = sanitize_correlation_id(x_correlation_id)
        body = await request.json()
        return await _proxy_manual_api(
            session=session,
            method="POST",
            path=f"/api/v1/tickets/{ticket_id}/triage",
            correlation_id=corr_id,
            required_op_scope="tickets:triage",
            json_body=body,
        )

    @router.post("/api/tickets/{ticket_id}/refund")
    async def refund_ticket(
        ticket_id: str,
        request: Request,
        zt_session: str | None = Cookie(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> JSONResponse:
        session = session_store.get_valid_session(zt_session)
        corr_id = sanitize_correlation_id(x_correlation_id)
        body = await request.json()
        return await _proxy_manual_api(
            session=session,
            method="POST",
            path=f"/api/v1/tickets/{ticket_id}/refund",
            correlation_id=corr_id,
            required_op_scope="tickets:refund",
            json_body=body,
        )

    @router.delete("/api/tickets/{ticket_id}")
    async def delete_ticket(
        ticket_id: str,
        zt_session: str | None = Cookie(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> Response:
        session = session_store.get_valid_session(zt_session)
        corr_id = sanitize_correlation_id(x_correlation_id)
        resp = await _proxy_manual_api(
            session=session,
            method="DELETE",
            path=f"/api/v1/tickets/{ticket_id}",
            correlation_id=corr_id,
            required_op_scope="tickets:delete",
        )
        if resp.status_code == 204:
            return Response(status_code=204, headers={"X-Correlation-Id": corr_id})
        return resp

    @router.post("/api/chat")
    async def api_chat(
        payload: BffChatRequest,
        zt_session: str | None = Cookie(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> JSONResponse:
        session = session_store.get_valid_session(zt_session)
        corr_id = sanitize_correlation_id(x_correlation_id)
        agent_cfg = cfg.oidc.clients["ai-agent"]
        assert isinstance(agent_cfg, ConfidentialOidcClientConfig)
        baseline_candidates = [
            s
            for s in agent_cfg.optional_scopes
            if not s.startswith("aud-") and s not in {"tickets:delete", "tickets:refund"}
        ]
        granted = _role_allowed_scopes(cfg, baseline_candidates, session.principal.roles)
        scope_str = " ".join(["aud-ai-agent", *granted])

        handoff_tok = await get_idp().exchange_token(
            subject_token=session.user_token,
            audience="ai-agent",
            scope=scope_str,
            requested_token_type=RequestedTokenType.REFRESH_TOKEN,
        )
        try:
            resp = await get_http().post(
                f"{agent_url}/api/v1/chat",
                headers={
                    "Authorization": f"Bearer {handoff_tok.access_token}",
                    "X-Correlation-Id": corr_id,
                },
                json=payload.model_dump(mode="json", exclude_none=True),
            )
        except httpx.HTTPError as exc:
            raise DependencyUnavailable(
                f"ai-agent request failed: {exc}",
                code="AGENT_UNAVAILABLE",
                public_message="AI Agent service unavailable.",
            ) from exc

        return JSONResponse(
            status_code=resp.status_code,
            content=resp.json(),
            headers={"X-Correlation-Id": corr_id},
        )

    return router
