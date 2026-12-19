"""web-bff proxies to agent-scheduler: grants, schedules, and runs (DESIGN §10.3, §10.5).

All calls exchange User_Token for a fresh, non-cached Scheduler_API_Token
(aud=agent-scheduler-api, azp=web-app, scope=grants:manage). Users lacking
grants:manage (e.g. customer) are rejected with 403 before any token exchange.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any
from urllib.parse import quote

import httpx
from fastapi import APIRouter, Cookie, Header, Request
from fastapi.responses import RedirectResponse, Response

from src.shared.audit_client import sanitize_correlation_id
from src.shared.config import AppConfig, ConfidentialOidcClientConfig
from src.shared.errors import BadRequestError, ForbiddenError
from src.shared.schemas import RequestedTokenType
from src.web_bff.auth_service import BffAuthService, role_allowed_scopes
from src.web_bff.session_store import InMemorySessionStore, SessionRecord
from src.web_bff.upstream import forward_json, read_json_body, relay

_GRANTS_MANAGE_SCOPE = "grants:manage"


def _grant_redirect_uri(cfg: AppConfig) -> str:
    scheduler_cid = cfg.oidc.client_ids.agent_scheduler
    client_cfg = cfg.oidc.clients[scheduler_cid]
    if not isinstance(client_cfg, ConfidentialOidcClientConfig) or not client_cfg.redirect_uris:
        raise RuntimeError(
            f"Expected confidential client config with redirect_uris for {scheduler_cid!r}"
        )
    return client_cfg.redirect_uris[0]


def build_scheduler_router(
    *,
    cfg: AppConfig,
    sessions: InMemorySessionStore,
    auth: BffAuthService,
    get_http: Callable[[], httpx.AsyncClient],
) -> APIRouter:
    router = APIRouter()
    scheduler_url = f"http://{cfg.services.agent_scheduler.host}:{cfg.services.agent_scheduler.port}"
    scheduler_api_aud = cfg.oidc.client_ids.agent_scheduler_api
    grant_redirect_uri = _grant_redirect_uri(cfg)

    def _require_grants_session(zt_session: str | None) -> SessionRecord:
        session = sessions.get_valid_session(zt_session)
        if not role_allowed_scopes(cfg, [_GRANTS_MANAGE_SCOPE], session.principal.roles):
            raise ForbiddenError(
                "User lacks grants:manage scope",
                code="INSUFFICIENT_SCOPE",
                public_message="Delegation grants and schedules require grants:manage permission.",
            )
        return session

    async def _to_scheduler(
        session: SessionRecord,
        *,
        method: str,
        path: str,
        correlation_id: str,
        json_body: Any = None,
        query_params: dict[str, str] | None = None,
    ) -> tuple[int, Any]:
        # Scheduler_API_Token is never cached (matches HITL_Token / non-cacheable rule).
        token = await auth.exchange(
            session,
            audience=scheduler_api_aud,
            candidate_scopes=[_GRANTS_MANAGE_SCOPE],
            requested_token_type=RequestedTokenType.ACCESS_TOKEN,
            cacheable=False,
        )
        return await forward_json(
            get_http(),
            method=method,
            url=f"{scheduler_url}{path}",
            bearer_token=token.access_token,
            correlation_id=correlation_id,
            unavailable_code="SCHEDULER_UNAVAILABLE",
            unavailable_message="Agent Scheduler service unavailable.",
            json_body=json_body,
            query_params=query_params,
        )

    # ---- grants -----------------------------------------------------------

    @router.post("/api/grants")
    async def create_grant(
        request: Request,
        zt_session: str | None = Cookie(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> Response:
        session = _require_grants_session(zt_session)
        corr_id = sanitize_correlation_id(x_correlation_id)
        payload = await read_json_body(request)
        if not isinstance(payload, dict):
            raise BadRequestError(
                "Grant request body must be a JSON object",
                code="INVALID_JSON",
                public_message="Request body must be a JSON object.",
            )
        upstream_body = {**payload, "redirect_uri": grant_redirect_uri}
        status, body = await _to_scheduler(
            session,
            method="POST",
            path="/api/v1/grants",
            correlation_id=corr_id,
            json_body=upstream_body,
        )
        if 200 <= status < 300 and isinstance(body, dict):
            state = body.get("state")
            if isinstance(state, str) and state:
                session.pending_grant_states.add(state)
        return relay(status, body, corr_id)

    @router.get("/api/grants")
    async def list_grants(
        zt_session: str | None = Cookie(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> Response:
        session = _require_grants_session(zt_session)
        corr_id = sanitize_correlation_id(x_correlation_id)
        status, body = await _to_scheduler(
            session,
            method="GET",
            path="/api/v1/grants",
            correlation_id=corr_id,
        )
        return relay(status, body, corr_id)

    @router.get("/api/grants/{grant_id}")
    async def get_grant(
        grant_id: str,
        zt_session: str | None = Cookie(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> Response:
        session = _require_grants_session(zt_session)
        corr_id = sanitize_correlation_id(x_correlation_id)
        status, body = await _to_scheduler(
            session,
            method="GET",
            path=f"/api/v1/grants/{quote(grant_id, safe='')}",
            correlation_id=corr_id,
        )
        return relay(status, body, corr_id)

    @router.post("/api/grants/{grant_id}/revoke")
    async def revoke_grant(
        grant_id: str,
        zt_session: str | None = Cookie(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> Response:
        session = _require_grants_session(zt_session)
        corr_id = sanitize_correlation_id(x_correlation_id)
        status, body = await _to_scheduler(
            session,
            method="POST",
            path=f"/api/v1/grants/{quote(grant_id, safe='')}/revoke",
            correlation_id=corr_id,
        )
        return relay(status, body, corr_id)

    @router.get("/grants/callback")
    async def grants_callback(
        code: str | None = None,
        state: str | None = None,
        zt_session: str | None = Cookie(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> Response:
        session = _require_grants_session(zt_session)
        corr_id = sanitize_correlation_id(x_correlation_id)
        if not state or state not in session.pending_grant_states:
            raise ForbiddenError(
                "Missing, unknown, or wrong-session delegation grant state",
                code="INVALID_GRANT_STATE",
                public_message="Invalid or expired delegation grant state.",
            )
        # Single-use: remove state before forwarding to agent-scheduler.
        session.pending_grant_states.discard(state)
        if not code:
            raise BadRequestError(
                "Missing authorization code in delegation grant callback",
                code="INVALID_GRANT_CALLBACK",
                public_message="Missing authorization code.",
            )
        status, body = await _to_scheduler(
            session,
            method="POST",
            path="/api/v1/grants/callback",
            correlation_id=corr_id,
            json_body={"code": code, "state": state, "redirect_uri": grant_redirect_uri},
        )
        if status >= 400:
            return relay(status, body, corr_id)
        return RedirectResponse(url=cfg.session.post_login_redirect_path, status_code=303)

    # ---- schedules --------------------------------------------------------

    @router.post("/api/schedules")
    async def create_schedule(
        request: Request,
        zt_session: str | None = Cookie(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> Response:
        session = _require_grants_session(zt_session)
        corr_id = sanitize_correlation_id(x_correlation_id)
        status, body = await _to_scheduler(
            session,
            method="POST",
            path="/api/v1/schedules",
            correlation_id=corr_id,
            json_body=await read_json_body(request),
        )
        return relay(status, body, corr_id)

    @router.get("/api/schedules")
    async def list_schedules(
        request: Request,
        zt_session: str | None = Cookie(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> Response:
        session = _require_grants_session(zt_session)
        corr_id = sanitize_correlation_id(x_correlation_id)
        status, body = await _to_scheduler(
            session,
            method="GET",
            path="/api/v1/schedules",
            correlation_id=corr_id,
            query_params=dict(request.query_params),
        )
        return relay(status, body, corr_id)

    @router.get("/api/schedules/{schedule_id}")
    async def get_schedule(
        schedule_id: str,
        zt_session: str | None = Cookie(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> Response:
        session = _require_grants_session(zt_session)
        corr_id = sanitize_correlation_id(x_correlation_id)
        status, body = await _to_scheduler(
            session,
            method="GET",
            path=f"/api/v1/schedules/{quote(schedule_id, safe='')}",
            correlation_id=corr_id,
        )
        return relay(status, body, corr_id)

    def _schedule_action(action: str) -> None:
        async def _handler(
            schedule_id: str,
            zt_session: str | None = Cookie(default=None),
            x_correlation_id: str | None = Header(default=None),
        ) -> Response:
            session = _require_grants_session(zt_session)
            corr_id = sanitize_correlation_id(x_correlation_id)
            status, body = await _to_scheduler(
                session,
                method="POST",
                path=f"/api/v1/schedules/{quote(schedule_id, safe='')}/{action}",
                correlation_id=corr_id,
            )
            return relay(status, body, corr_id)

        router.add_api_route(
            f"/api/schedules/{{schedule_id}}/{action}",
            _handler,
            methods=["POST"],
            name=f"schedule_{action.replace('-', '_')}",
        )

    for _action in ("pause", "resume", "end", "run-now"):
        _schedule_action(_action)

    # ---- runs -------------------------------------------------------------

    @router.get("/api/runs")
    async def list_runs(
        request: Request,
        zt_session: str | None = Cookie(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> Response:
        session = _require_grants_session(zt_session)
        corr_id = sanitize_correlation_id(x_correlation_id)
        status, body = await _to_scheduler(
            session,
            method="GET",
            path="/api/v1/runs",
            correlation_id=corr_id,
            query_params=dict(request.query_params),
        )
        return relay(status, body, corr_id)

    @router.get("/api/runs/{run_id}")
    async def get_run(
        run_id: str,
        zt_session: str | None = Cookie(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> Response:
        session = _require_grants_session(zt_session)
        corr_id = sanitize_correlation_id(x_correlation_id)
        status, body = await _to_scheduler(
            session,
            method="GET",
            path=f"/api/v1/runs/{quote(run_id, safe='')}",
            correlation_id=corr_id,
        )
        return relay(status, body, corr_id)

    return router
