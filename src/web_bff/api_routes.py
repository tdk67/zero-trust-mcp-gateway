"""Server-side session store, OIDC PKCE routes, and BFF proxy routes."""

from __future__ import annotations

import base64
import hashlib
import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote, urlencode

import httpx
from fastapi import APIRouter, Cookie, Header, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, ConfigDict, Field

from src.shared.audit_client import sanitize_correlation_id
from src.shared.config import AppConfig, ConfidentialOidcClientConfig
from src.shared.errors import AuthError, BadRequestError, DependencyUnavailable
from src.shared.ports import ClockPort, IdentityProviderPort
from src.shared.schemas import AgentMode, RequestedTokenType, VerifiedPrincipal
from src.shared.token_cache import TokenExchangeCache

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
    """Bounded server-side session & single-use PKCE state store."""

    def __init__(
        self,
        *,
        idle_ttl_seconds: int,
        max_ttl_seconds: int,
        clock: ClockPort,
        pkce_state_ttl_seconds: int = 600,
        max_pkce_states: int = 1000,
        max_sessions: int = 1000,
    ) -> None:
        self._idle_ttl = timedelta(seconds=idle_ttl_seconds)
        self._max_ttl = timedelta(seconds=max_ttl_seconds)
        self._pkce_ttl = timedelta(seconds=pkce_state_ttl_seconds)
        self._max_pkce_states = max_pkce_states
        self._max_sessions = max_sessions
        self._clock = clock
        self._sessions: dict[str, SessionRecord] = {}
        self._pkce_states: dict[str, PendingPkceState] = {}

    @classmethod
    def from_config(cls, cfg: AppConfig, *, clock: ClockPort) -> InMemorySessionStore:
        """Construct InMemorySessionStore strictly from validated AppConfig."""
        scfg = cfg.session
        return cls(
            idle_ttl_seconds=scfg.idle_ttl_seconds,
            max_ttl_seconds=scfg.max_ttl_seconds,
            clock=clock,
            pkce_state_ttl_seconds=scfg.pkce_state_ttl_seconds,
            max_pkce_states=scfg.max_pkce_states,
            max_sessions=scfg.max_sessions,
        )

    def _sweep_pkce_states(self, now: datetime) -> None:
        expired = [k for k, v in self._pkce_states.items() if (now - v.created_at) > self._pkce_ttl]
        for k in expired:
            del self._pkce_states[k]
        while len(self._pkce_states) >= self._max_pkce_states:
            oldest_key = min(self._pkce_states, key=lambda k: self._pkce_states[k].created_at)
            del self._pkce_states[oldest_key]

    def _sweep_sessions(self, now: datetime) -> None:
        expired = [
            k
            for k, v in self._sessions.items()
            if now >= v.expires_at or (now - v.last_seen_at) >= self._idle_ttl
        ]
        for k in expired:
            del self._sessions[k]
        while len(self._sessions) >= self._max_sessions:
            oldest_key = min(self._sessions, key=lambda k: self._sessions[k].last_seen_at)
            del self._sessions[oldest_key]

    def issue_pkce_state(self) -> tuple[str, str]:
        now = self._clock.now()
        self._sweep_pkce_states(now)
        verifier = secrets.token_urlsafe(48)
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
        challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        state = secrets.token_urlsafe(24)
        self._pkce_states[state] = PendingPkceState(
            state=state, code_verifier=verifier, created_at=now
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
        if (self._clock.now() - entry.created_at) > self._pkce_ttl:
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
        self._sweep_sessions(now)
        sid = secrets.token_urlsafe(32)
        token_exp = datetime.fromtimestamp(principal.exp, tz=UTC)
        expires_at = min(now + self._max_ttl, token_exp)
        rec = SessionRecord(
            session_id=sid,
            user_token=user_token,
            refresh_token=refresh_token,
            principal=principal,
            created_at=now,
            last_seen_at=now,
            expires_at=expires_at,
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


def _parse_upstream_json(
    resp: httpx.Response, *, code: str, public_message: str
) -> Any:
    try:
        return resp.json()
    except ValueError as exc:
        raise DependencyUnavailable(
            f"Upstream returned non-JSON HTTP {resp.status_code}",
            code=code,
            public_message=public_message,
        ) from exc


async def _parse_request_json(request: Request) -> Any:
    try:
        return await request.json()
    except ValueError as exc:
        raise BadRequestError(
            "Malformed JSON request body",
            code="INVALID_JSON",
            public_message="Request body must be valid JSON.",
        ) from exc


def build_bff_router(
    *,
    cfg: AppConfig,
    session_store: InMemorySessionStore,
    get_idp: Callable[[], IdentityProviderPort],
    get_client_secret: Callable[[], Awaitable[str]],
    get_http: Callable[[], httpx.AsyncClient],
    is_healthy: Callable[[], bool],
    token_cache: TokenExchangeCache | None = None,
) -> APIRouter:
    """Build web-bff OIDC + manual API proxy + chat BFF routes."""
    router = APIRouter()
    cids = cfg.oidc.client_ids
    web_app_cid = cids.web_app
    ai_agent_cid = cids.ai_agent
    apisix_url = f"http://{cfg.services.apisix.host}:{cfg.services.apisix.port}"
    agent_url = f"http://{cfg.services.ai_agent.host}:{cfg.services.ai_agent.port}"
    manual_tok_cache = (
        token_cache
        if token_cache is not None
        else TokenExchangeCache.from_config(cfg, clock=session_store._clock)
    )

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
                "client_id": web_app_cid,
                "redirect_uri": cfg.oidc.web_app_redirect_uri,
                "scope": f"openid aud-{web_app_cid}",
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
                    "client_id": web_app_cid,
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

        tok_body = _parse_upstream_json(
            tok_resp,
            code="IDP_UNAVAILABLE",
            public_message="Identity provider returned an invalid token payload.",
        )
        access_token = tok_body.get("access_token") if isinstance(tok_body, dict) else None
        refresh_token = tok_body.get("refresh_token") if isinstance(tok_body, dict) else None
        if not isinstance(access_token, str) or not access_token:
            raise DependencyUnavailable("OIDC token response missing access_token")

        principal = await get_idp().verify_access_token(
            access_token, expected_audience=web_app_cid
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
        web_cfg = cfg.oidc.clients[web_app_cid]
        if not isinstance(web_cfg, ConfidentialOidcClientConfig):
            raise RuntimeError(f"Expected confidential client config for {web_app_cid!r}")
        api_aud = cfg.apisix.audience_client_id
        active_scopes = cfg.active_scopes()
        if required_op_scope is not None:
            candidate_scopes = [required_op_scope]
        else:
            candidate_scopes = [
                s
                for s in web_cfg.optional_scopes
                if s in active_scopes and not active_scopes[s].lab_only
            ]
        granted = _role_allowed_scopes(cfg, candidate_scopes, session.principal.roles)
        scope_str = " ".join([f"aud-{api_aud}", *granted])
        manual_tok = await manual_tok_cache.get_or_exchange(
            sub=session.principal.sub,
            sid=session.principal.sid,
            azp=web_app_cid,
            audience=api_aud,
            scope=scope_str,
            fetcher=lambda: get_idp().exchange_token(
                subject_token=session.user_token,
                audience=api_aud,
                scope=scope_str,
                requested_token_type=RequestedTokenType.ACCESS_TOKEN,
            ),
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
        body = _parse_upstream_json(
            resp,
            code="API_UNAVAILABLE",
            public_message="Tickets API returned an invalid response.",
        )
        return JSONResponse(
            status_code=resp.status_code,
            content=body,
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
            required_op_scope=cfg.mcp_gateway.tool_scopes["list_my_tickets"],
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
        body = await _parse_request_json(request)
        return await _proxy_manual_api(
            session=session,
            method="POST",
            path="/api/v1/tickets",
            correlation_id=corr_id,
            required_op_scope=cfg.mcp_gateway.tool_scopes["create_ticket"],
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
            required_op_scope=cfg.mcp_gateway.tool_scopes["list_all_tickets"],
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
        read_all = cfg.mcp_gateway.tool_scopes["list_all_tickets"]
        read_own = cfg.mcp_gateway.tool_scopes["list_my_tickets"]
        op_scope = (
            read_all
            if _role_allowed_scopes(cfg, [read_all], session.principal.roles)
            else read_own
        )
        safe_id = quote(ticket_id, safe="")
        return await _proxy_manual_api(
            session=session,
            method="GET",
            path=f"/api/v1/tickets/{safe_id}",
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
        body = await _parse_request_json(request)
        safe_id = quote(ticket_id, safe="")
        return await _proxy_manual_api(
            session=session,
            method="POST",
            path=f"/api/v1/tickets/{safe_id}/triage",
            correlation_id=corr_id,
            required_op_scope=cfg.mcp_gateway.tool_scopes["triage_ticket"],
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
        body = await _parse_request_json(request)
        safe_id = quote(ticket_id, safe="")
        return await _proxy_manual_api(
            session=session,
            method="POST",
            path=f"/api/v1/tickets/{safe_id}/refund",
            correlation_id=corr_id,
            required_op_scope=cfg.mcp_gateway.tool_scopes["issue_refund"],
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
        safe_id = quote(ticket_id, safe="")
        resp = await _proxy_manual_api(
            session=session,
            method="DELETE",
            path=f"/api/v1/tickets/{safe_id}",
            correlation_id=corr_id,
            required_op_scope=cfg.mcp_gateway.tool_scopes["delete_ticket"],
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
        agent_cfg = cfg.oidc.clients[ai_agent_cid]
        if not isinstance(agent_cfg, ConfidentialOidcClientConfig):
            raise RuntimeError(f"Expected confidential client config for {ai_agent_cid!r}")
        active_scopes = cfg.active_scopes()
        baseline_candidates = [
            s
            for s in agent_cfg.optional_scopes
            if not s.startswith("aud-") and s in active_scopes and not active_scopes[s].lab_only
        ]
        granted = _role_allowed_scopes(cfg, baseline_candidates, session.principal.roles)
        scope_str = " ".join([f"aud-{ai_agent_cid}", *granted])

        handoff_tok = await get_idp().exchange_token(
            subject_token=session.user_token,
            audience=ai_agent_cid,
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

        body = _parse_upstream_json(
            resp,
            code="AGENT_UNAVAILABLE",
            public_message="AI Agent returned an invalid response.",
        )
        return JSONResponse(
            status_code=resp.status_code,
            content=body,
            headers={"X-Correlation-Id": corr_id},
        )

    return router
