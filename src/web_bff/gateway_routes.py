"""web-bff proxies to mcp-gateway: HITL decisions (HITL_Token) and the Live Security Inspector
(Telemetry_Token), DESIGN §3.4 and §3.6. Both tokens are fresh, non-cached exchanges.
"""

from __future__ import annotations

from collections.abc import Callable
from urllib.parse import quote

import httpx
from fastapi import APIRouter, Cookie, Header, Query
from fastapi.responses import JSONResponse, Response

from src.shared.audit_client import CORRELATION_ID_RE, sanitize_correlation_id
from src.shared.config import AppConfig
from src.shared.errors import BadRequestError
from src.shared.schemas import RequestedTokenType
from src.web_bff.auth_service import BffAuthService
from src.web_bff.session_store import InMemorySessionStore, SessionRecord
from src.web_bff.upstream import forward_json, relay


def build_gateway_router(
    *,
    cfg: AppConfig,
    sessions: InMemorySessionStore,
    auth: BffAuthService,
    get_http: Callable[[], httpx.AsyncClient],
) -> APIRouter:
    router = APIRouter()
    gateway_url = f"http://{cfg.services.mcp_gateway.host}:{cfg.services.mcp_gateway.port}"
    hitl_aud = cfg.oidc.client_ids.mcp_gateway_hitl
    telemetry_aud = cfg.oidc.client_ids.mcp_gateway_telemetry

    async def _to_gateway(
        session: SessionRecord,
        *,
        audience: str,
        scope: str,
        method: str,
        path: str,
        correlation_id: str,
        query_params: dict[str, str] | None = None,
    ) -> tuple[int, object]:
        token = await auth.exchange(
            session,
            audience=audience,
            candidate_scopes=[scope],
            requested_token_type=RequestedTokenType.ACCESS_TOKEN,
            cacheable=False,
        )
        return await forward_json(
            get_http(),
            method=method,
            url=f"{gateway_url}{path}",
            bearer_token=token.access_token,
            correlation_id=correlation_id,
            unavailable_code="GATEWAY_UNAVAILABLE",
            unavailable_message="MCP Gateway unavailable.",
            query_params=query_params,
        )

    @router.get("/api/hitl/pending")
    async def hitl_pending(
        zt_session: str | None = Cookie(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> Response:
        corr_id = sanitize_correlation_id(x_correlation_id)
        status, body = await _to_gateway(
            sessions.get_valid_session(zt_session),
            audience=hitl_aud,
            scope=cfg.hitl.decide_scope,
            method="GET",
            path="/api/v1/hitl/pending",
            correlation_id=corr_id,
        )
        return relay(status, body, corr_id)

    def _decision_route(decision: str) -> None:
        async def _handler(
            approval_id: str,
            zt_session: str | None = Cookie(default=None),
            x_correlation_id: str | None = Header(default=None),
        ) -> Response:
            corr_id = sanitize_correlation_id(x_correlation_id)
            status, body = await _to_gateway(
                sessions.get_valid_session(zt_session),
                audience=hitl_aud,
                scope=cfg.hitl.decide_scope,
                method="POST",
                path=f"/api/v1/hitl/{quote(approval_id, safe='')}/{decision}",
                correlation_id=corr_id,
            )
            return relay(status, body, corr_id)

        router.add_api_route(
            f"/api/hitl/{{approval_id}}/{decision}", _handler, methods=["POST"], name=f"hitl_{decision}"
        )

    _decision_route("approve")
    _decision_route("reject")

    @router.get("/api/inspector/telemetry")
    async def inspector_telemetry(
        zt_session: str | None = Cookie(default=None),
        x_correlation_id: str | None = Header(default=None),
        correlation_id: str | None = Query(default=None),
    ) -> Response:
        """Decoded User_Token / agent token claims + tools/list + the gateway audit feed."""
        session = sessions.get_valid_session(zt_session)
        corr_id = sanitize_correlation_id(x_correlation_id)
        query: dict[str, str] = {}
        if correlation_id is not None:
            if CORRELATION_ID_RE.fullmatch(correlation_id) is None:
                raise BadRequestError(
                    "Invalid correlation_id filter",
                    code="INVALID_CORRELATION_ID",
                    public_message="correlation_id must match ^[A-Za-z0-9-]{1,128}$.",
                )
            query["correlation_id"] = correlation_id
        status, body = await _to_gateway(
            session,
            audience=telemetry_aud,
            scope=cfg.mcp_gateway.telemetry_scope,
            method="GET",
            path="/api/v1/telemetry",
            correlation_id=corr_id,
            query_params=query,
        )
        if status != 200 or not isinstance(body, dict):
            return relay(status, body, corr_id)
        p = session.principal
        return JSONResponse(
            status_code=200,
            headers={"X-Correlation-Id": corr_id},
            content={
                "user_token_claims": {
                    "sub": p.sub,
                    "email": p.email,
                    "roles": sorted(p.roles),
                    "azp": p.azp,
                    "aud": list(p.aud),
                    "scope": " ".join(sorted(p.scopes)),
                    "exp": p.exp,
                },
                "last_agent_turn": session.last_agent_turn,
                "events": body["events"],
            },
        )

    return router
