"""web-bff login, self-registration, callback, logout and session-claims routes (FR-1, FR-11.1)."""

from __future__ import annotations

from collections.abc import Callable

from fastapi import APIRouter, Cookie
from fastapi.responses import JSONResponse, RedirectResponse

from src.shared.config import AppConfig
from src.shared.errors import BadRequestError
from src.web_bff.auth_service import BffAuthService, role_allowed_scopes
from src.web_bff.session_store import SESSION_COOKIE_NAME, InMemorySessionStore


def build_auth_router(
    *,
    cfg: AppConfig,
    sessions: InMemorySessionStore,
    auth: BffAuthService,
    is_healthy: Callable[[], bool],
) -> APIRouter:
    router = APIRouter()
    ui_scopes = [name for name, scfg in cfg.active_scopes().items() if not scfg.lab_only]

    @router.get("/healthz")
    async def healthz() -> JSONResponse:
        if not is_healthy():
            return JSONResponse(status_code=503, content={"status": "unhealthy"})
        return JSONResponse(status_code=200, content={"status": "ok"})

    @router.get("/auth/login")
    async def auth_login() -> RedirectResponse:
        return RedirectResponse(url=auth.authorization_url(register=False), status_code=302)

    @router.get("/auth/register")
    async def auth_register() -> RedirectResponse:
        return RedirectResponse(url=auth.authorization_url(register=True), status_code=302)

    @router.get("/auth/callback")
    async def auth_callback(code: str | None = None, state: str | None = None) -> RedirectResponse:
        if not code or not state:
            raise BadRequestError(
                "Missing code or state in OIDC callback",
                code="INVALID_OIDC_CALLBACK",
                public_message="Missing code or state parameter.",
            )
        session = await auth.complete_login(code=code, state=state)
        resp = RedirectResponse(url=cfg.session.post_login_redirect_path, status_code=303)
        resp.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=session.session_id,
            httponly=True,
            secure=cfg.session.cookie_secure,
            samesite="lax",
            path="/",
            max_age=cfg.session.max_ttl_seconds,
        )
        return resp

    @router.post("/auth/logout")
    async def auth_logout(zt_session: str | None = Cookie(default=None)) -> JSONResponse:
        sessions.delete_session(zt_session)
        resp = JSONResponse(status_code=200, content={"authenticated": False})
        resp.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
        return resp

    @router.get("/api/me")
    async def api_me(zt_session: str | None = Cookie(default=None)) -> JSONResponse:
        """Decoded User_Token claims only; the raw token never leaves web-bff."""
        session = sessions.get_valid_session(zt_session)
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
                "session_expires_at": session.expires_at.isoformat(),
                # Scopes the user's roles may obtain: drives which UI actions are enabled.
                "allowed_scopes": role_allowed_scopes(cfg, ui_scopes, p.roles),
                "inspector_poll_interval_ms": cfg.session.inspector_poll_interval_ms,
                "csrf_header": {
                    "name": cfg.session.csrf_header_name,
                    "value": cfg.session.csrf_header_value,
                },
            },
        )

    return router
