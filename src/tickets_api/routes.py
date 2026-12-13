"""FastAPI transport routes for tickets-api (API -> Service -> Repository)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, Query, Request, Response
from fastapi.responses import JSONResponse

from src.shared.audit_client import sanitize_correlation_id
from src.shared.config import AppConfig
from src.shared.errors import BadRequestError, TokenInvalid
from src.shared.ports import IdentityProviderPort
from src.shared.schemas import (
    CreateTicketRequest,
    RefundTicketRequest,
    TicketStatus,
    TriageTicketRequest,
    VerifiedPrincipal,
)
from src.tickets_api.service import TicketService

router = APIRouter()


def _extract_bearer_token(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise TokenInvalid("Missing Bearer authorization header")
    token = authorization.removeprefix("Bearer ").strip()
    if not token:
        raise TokenInvalid("Empty Bearer authorization header")
    return token


def build_tickets_router(
    *,
    cfg: AppConfig,
    get_service: Callable[[], TicketService],
    get_idp: Callable[[], IdentityProviderPort],
    is_healthy: Callable[[], bool],
) -> APIRouter:
    """Create the tickets-api APIRouter bound to injected runtime providers."""
    api_router = APIRouter()

    async def _require_principal(
        authorization: str | None = Header(default=None),
    ) -> tuple[VerifiedPrincipal, str]:
        token = _extract_bearer_token(authorization)
        principal = await get_idp().verify_access_token(
            token, expected_audience=cfg.apisix.audience_client_id
        )
        return principal, token

    @api_router.get("/healthz")
    async def healthz() -> Response:
        if not is_healthy():
            return JSONResponse(status_code=503, content={"status": "unhealthy"})
        return JSONResponse(status_code=200, content={"status": "ok"})

    @api_router.get("/api/v1/tickets/mine")
    async def list_my_tickets(
        request: Request,
        response: Response,
        auth: tuple[VerifiedPrincipal, str] = Depends(_require_principal),
        x_correlation_id: str | None = Header(default=None),
    ) -> dict[str, Any]:
        corr_id = sanitize_correlation_id(x_correlation_id)
        response.headers["X-Correlation-Id"] = corr_id
        if "user_id" in request.query_params or "owner_id" in request.query_params:
            raise BadRequestError(
                "Unexpected user_id or owner_id query parameter",
                code="UNEXPECTED_QUERY_PARAM",
                public_message="Query parameters 'user_id' and 'owner_id' are not allowed.",
            )
        principal, _ = auth
        tickets = await get_service().list_my_tickets(
            principal=principal, correlation_id=corr_id
        )
        return {"tickets": [t.model_dump(mode="json") for t in tickets]}

    @api_router.post("/api/v1/tickets", status_code=201)
    async def create_ticket(
        payload: CreateTicketRequest,
        response: Response,
        auth: tuple[VerifiedPrincipal, str] = Depends(_require_principal),
        x_correlation_id: str | None = Header(default=None),
    ) -> dict[str, Any]:
        corr_id = sanitize_correlation_id(x_correlation_id)
        response.headers["X-Correlation-Id"] = corr_id
        principal, _ = auth
        ticket = await get_service().create_ticket(
            principal=principal, req=payload, correlation_id=corr_id
        )
        return {"ticket": ticket.model_dump(mode="json")}

    @api_router.get("/api/v1/tickets")
    async def list_all_tickets(
        response: Response,
        status: Annotated[TicketStatus | None, Query()] = None,
        auth: tuple[VerifiedPrincipal, str] = Depends(_require_principal),
        x_correlation_id: str | None = Header(default=None),
    ) -> dict[str, Any]:
        corr_id = sanitize_correlation_id(x_correlation_id)
        response.headers["X-Correlation-Id"] = corr_id
        principal, _ = auth
        tickets = await get_service().list_all_tickets(
            principal=principal, status_filter=status, correlation_id=corr_id
        )
        return {"tickets": [t.model_dump(mode="json") for t in tickets]}

    @api_router.get("/api/v1/tickets/{ticket_id}")
    async def get_ticket(
        ticket_id: str,
        response: Response,
        auth: tuple[VerifiedPrincipal, str] = Depends(_require_principal),
        x_correlation_id: str | None = Header(default=None),
    ) -> dict[str, Any]:
        corr_id = sanitize_correlation_id(x_correlation_id)
        response.headers["X-Correlation-Id"] = corr_id
        principal, _ = auth
        ticket = await get_service().get_ticket(
            principal=principal, ticket_id=ticket_id, correlation_id=corr_id
        )
        return {"ticket": ticket.model_dump(mode="json")}

    @api_router.post("/api/v1/tickets/{ticket_id}/triage")
    async def triage_ticket(
        ticket_id: str,
        payload: TriageTicketRequest,
        response: Response,
        auth: tuple[VerifiedPrincipal, str] = Depends(_require_principal),
        x_correlation_id: str | None = Header(default=None),
    ) -> dict[str, Any]:
        corr_id = sanitize_correlation_id(x_correlation_id)
        response.headers["X-Correlation-Id"] = corr_id
        principal, _ = auth
        ticket = await get_service().triage_ticket(
            principal=principal, ticket_id=ticket_id, req=payload, correlation_id=corr_id
        )
        return {"ticket": ticket.model_dump(mode="json")}

    @api_router.post("/api/v1/tickets/{ticket_id}/refund")
    async def refund_ticket(
        ticket_id: str,
        payload: RefundTicketRequest,
        response: Response,
        auth: tuple[VerifiedPrincipal, str] = Depends(_require_principal),
        x_correlation_id: str | None = Header(default=None),
        x_hitl_assertion: str | None = Header(default=None),
    ) -> dict[str, Any]:
        corr_id = sanitize_correlation_id(x_correlation_id)
        response.headers["X-Correlation-Id"] = corr_id
        principal, _ = auth
        ticket = await get_service().refund_ticket(
            principal=principal,
            ticket_id=ticket_id,
            req=payload,
            hitl_assertion_jws=x_hitl_assertion,
            correlation_id=corr_id,
        )
        return {"ticket": ticket.model_dump(mode="json")}

    @api_router.delete("/api/v1/tickets/{ticket_id}", status_code=204)
    async def delete_ticket(
        ticket_id: str,
        auth: tuple[VerifiedPrincipal, str] = Depends(_require_principal),
        x_correlation_id: str | None = Header(default=None),
    ) -> Response:
        corr_id = sanitize_correlation_id(x_correlation_id)
        principal, _ = auth
        await get_service().delete_ticket(
            principal=principal, ticket_id=ticket_id, correlation_id=corr_id
        )
        return Response(status_code=204, headers={"X-Correlation-Id": corr_id})

    @api_router.post("/api/v1/admin/reset")
    async def admin_reset(
        response: Response,
        auth: tuple[VerifiedPrincipal, str] = Depends(_require_principal),
        x_correlation_id: str | None = Header(default=None),
    ) -> dict[str, Any]:
        corr_id = sanitize_correlation_id(x_correlation_id)
        response.headers["X-Correlation-Id"] = corr_id
        principal, raw_token = auth
        new_epoch = await get_service().admin_reset(
            principal=principal, bearer_token=raw_token, correlation_id=corr_id
        )
        return {"lab_run_id": new_epoch}

    return api_router
