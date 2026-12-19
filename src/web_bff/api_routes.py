"""web-bff manual ticket API proxy (Manual_API_Token) and AI chat (Agent_Handoff_Token)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any
from urllib.parse import quote

import httpx
from fastapi import APIRouter, Cookie, Header, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from src.shared.audit_client import build_token_summary, sanitize_correlation_id
from src.shared.config import AppConfig, ConfidentialOidcClientConfig
from src.shared.ports import IdentityProviderPort
from src.shared.schemas import AgentMode, RequestedTokenType
from src.web_bff.auth_service import BffAuthService, role_allowed_scopes
from src.web_bff.session_store import InMemorySessionStore, SessionRecord
from src.web_bff.upstream import forward_json, read_json_body, relay


class BffChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    prompt: str = Field(min_length=1, max_length=4000)
    mode: AgentMode | None = None


def _confidential_client(cfg: AppConfig, client_id: str) -> ConfidentialOidcClientConfig:
    client_cfg = cfg.oidc.clients[client_id]
    if not isinstance(client_cfg, ConfidentialOidcClientConfig):
        raise RuntimeError(f"Expected confidential client config for {client_id!r}")
    return client_cfg


def build_api_router(
    *,
    cfg: AppConfig,
    sessions: InMemorySessionStore,
    auth: BffAuthService,
    get_idp: Callable[[], IdentityProviderPort],
    get_http: Callable[[], httpx.AsyncClient],
) -> APIRouter:
    router = APIRouter()
    tool_scopes = cfg.mcp_gateway.tool_scopes
    api_aud = cfg.apisix.audience_client_id
    agent_cid = cfg.oidc.client_ids.ai_agent
    apisix_url = f"http://{cfg.services.apisix.host}:{cfg.services.apisix.port}"
    agent_url = f"http://{cfg.services.ai_agent.host}:{cfg.services.ai_agent.port}"
    active_scopes = cfg.active_scopes()
    # Agent_Handoff_Token baseline: ai-agent's non-lab optional scopes (never delete/refund,
    # which are not among them), intersected with the user's roles at exchange time.
    handoff_candidates = [
        s
        for s in _confidential_client(cfg, agent_cid).optional_scopes
        if not s.startswith("aud-") and s in active_scopes and not active_scopes[s].lab_only
    ]

    async def _manual_api(
        session: SessionRecord,
        *,
        method: str,
        path: str,
        op_scope: str,
        correlation_id: str,
        json_body: Any = None,
        query_params: dict[str, str] | None = None,
        idempotency_key: str | None = None,
    ) -> Response:
        token = await auth.exchange(
            session,
            audience=api_aud,
            candidate_scopes=[op_scope],
            requested_token_type=RequestedTokenType.ACCESS_TOKEN,
            cacheable=active_scopes[op_scope].cacheable,
        )
        status, body = await forward_json(
            get_http(),
            method=method,
            url=f"{apisix_url}{path}",
            bearer_token=token.access_token,
            correlation_id=correlation_id,
            unavailable_code="API_UNAVAILABLE",
            unavailable_message="Tickets API gateway unavailable.",
            json_body=json_body,
            query_params=query_params,
            idempotency_key=idempotency_key,
        )
        return relay(status, body, correlation_id)

    @router.get("/api/tickets/mine")
    async def list_my_tickets(
        request: Request,
        zt_session: str | None = Cookie(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> Response:
        return await _manual_api(
            sessions.get_valid_session(zt_session),
            method="GET",
            path="/api/v1/tickets/mine",
            op_scope=tool_scopes["list_my_tickets"],
            correlation_id=sanitize_correlation_id(x_correlation_id),
            query_params=dict(request.query_params),
        )

    @router.post("/api/tickets")
    async def create_ticket(
        request: Request,
        zt_session: str | None = Cookie(default=None),
        x_correlation_id: str | None = Header(default=None),
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> Response:
        session = sessions.get_valid_session(zt_session)
        return await _manual_api(
            session,
            method="POST",
            path="/api/v1/tickets",
            op_scope=tool_scopes["create_ticket"],
            correlation_id=sanitize_correlation_id(x_correlation_id),
            json_body=await read_json_body(request),
            idempotency_key=idempotency_key,
        )

    @router.get("/api/tickets")
    async def list_all_tickets(
        request: Request,
        zt_session: str | None = Cookie(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> Response:
        return await _manual_api(
            sessions.get_valid_session(zt_session),
            method="GET",
            path="/api/v1/tickets",
            op_scope=tool_scopes["list_all_tickets"],
            correlation_id=sanitize_correlation_id(x_correlation_id),
            query_params=dict(request.query_params),
        )

    @router.get("/api/tickets/{ticket_id}")
    async def get_ticket(
        ticket_id: str,
        zt_session: str | None = Cookie(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> Response:
        session = sessions.get_valid_session(zt_session)
        read_all = tool_scopes["list_all_tickets"]
        can_read_all = bool(role_allowed_scopes(cfg, [read_all], session.principal.roles))
        return await _manual_api(
            session,
            method="GET",
            path=f"/api/v1/tickets/{quote(ticket_id, safe='')}",
            op_scope=read_all if can_read_all else tool_scopes["list_my_tickets"],
            correlation_id=sanitize_correlation_id(x_correlation_id),
        )

    def _ticket_action(path_suffix: str, tool_name: str, method: str = "POST") -> None:
        async def _handler(
            ticket_id: str,
            request: Request,
            zt_session: str | None = Cookie(default=None),
            x_correlation_id: str | None = Header(default=None),
            idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
        ) -> Response:
            session = sessions.get_valid_session(zt_session)
            body = await read_json_body(request) if method == "POST" else None
            return await _manual_api(
                session,
                method=method,
                path=f"/api/v1/tickets/{quote(ticket_id, safe='')}{path_suffix}",
                op_scope=tool_scopes[tool_name],
                correlation_id=sanitize_correlation_id(x_correlation_id),
                json_body=body,
                idempotency_key=idempotency_key,
            )

        router.add_api_route(
            f"/api/tickets/{{ticket_id}}{path_suffix}",
            _handler,
            methods=[method],
            name=tool_name,
        )

    _ticket_action("/triage", "triage_ticket")
    _ticket_action("/refund", "issue_refund")
    _ticket_action("", "delete_ticket", method="DELETE")

    @router.post("/api/chat")
    async def api_chat(
        payload: BffChatRequest,
        zt_session: str | None = Cookie(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> Response:
        session = sessions.get_valid_session(zt_session)
        corr_id = sanitize_correlation_id(x_correlation_id)
        handoff = await auth.exchange(
            session,
            audience=agent_cid,
            candidate_scopes=handoff_candidates,
            requested_token_type=RequestedTokenType.REFRESH_TOKEN,
            cacheable=False,
        )
        handoff_claims = await get_idp().verify_access_token(
            handoff.access_token, expected_audience=agent_cid
        )
        status, body = await forward_json(
            get_http(),
            method="POST",
            url=f"{agent_url}/api/v1/chat",
            bearer_token=handoff.access_token,
            correlation_id=corr_id,
            unavailable_code="AGENT_UNAVAILABLE",
            unavailable_message="AI Agent service unavailable.",
            json_body=payload.model_dump(mode="json", exclude_none=True),
        )
        if status == 200 and isinstance(body, dict):
            session.last_agent_turn = {
                "correlation_id": corr_id,
                "agent_handoff_claims": build_token_summary(handoff_claims).model_dump(mode="json"),
                "token_a_summary": body.get("token_a_summary"),
                "tools_discovered": body.get("tools_discovered", []),
            }
        return relay(status, body, corr_id)

    return router
