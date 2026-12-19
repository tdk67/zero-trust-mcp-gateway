"""FastAPI transport routes for tickets-api (API -> Service -> Repository)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, Query, Request, Response
from fastapi.responses import JSONResponse

from src.shared.audit_client import sanitize_correlation_id
from src.shared.config import AppConfig
from src.shared.errors import BadRequestError
from src.shared.ports import IdentityProviderPort
from src.shared.schemas import (
    CreateTicketRequest,
    RefundTicketRequest,
    TicketStatus,
    TriageTicketRequest,
    VerifiedPrincipal,
    project_ticket_for_principal,
)
from src.shared.service_runtime import extract_bearer_token
from src.tickets_api.service import TicketService


def _idempotent_response(
    *, status_code: int, body: dict[str, Any] | None, corr_id: str
) -> Response:
    headers = {"X-Correlation-Id": corr_id}
    if status_code == 204 or body is None:
        return Response(status_code=status_code, headers=headers)
    return JSONResponse(status_code=status_code, content=body, headers=headers)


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
        token = extract_bearer_token(authorization)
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
        limit: int | None = Query(default=None),
        offset: int = Query(default=0),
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
            principal=principal, correlation_id=corr_id, limit=limit, offset=offset
        )
        return {"tickets": [project_ticket_for_principal(t, principal) for t in tickets]}

    @api_router.post("/api/v1/tickets", status_code=201)
    async def create_ticket(
        payload: CreateTicketRequest,
        auth: tuple[VerifiedPrincipal, str] = Depends(_require_principal),
        x_correlation_id: str | None = Header(default=None),
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> Response:
        corr_id = sanitize_correlation_id(x_correlation_id)
        principal, _ = auth
        svc = get_service()

        async def _action() -> tuple[int, dict[str, Any]]:
            ticket = await svc.create_ticket(
                principal=principal, req=payload, correlation_id=corr_id
            )
            return 201, {"ticket": project_ticket_for_principal(ticket, principal)}

        status_code, body = await svc.execute_idempotent(
            principal=principal,
            idempotency_key=idempotency_key,
            method="POST",
            path="/api/v1/tickets",
            payload=payload.model_dump(mode="json"),
            action=_action,
        )
        return _idempotent_response(status_code=status_code, body=body, corr_id=corr_id)

    @api_router.get("/api/v1/tickets")
    async def list_all_tickets(
        response: Response,
        status: Annotated[TicketStatus | None, Query()] = None,
        limit: int | None = Query(default=None),
        offset: int = Query(default=0),
        auth: tuple[VerifiedPrincipal, str] = Depends(_require_principal),
        x_correlation_id: str | None = Header(default=None),
    ) -> dict[str, Any]:
        corr_id = sanitize_correlation_id(x_correlation_id)
        response.headers["X-Correlation-Id"] = corr_id
        principal, _ = auth
        tickets = await get_service().list_all_tickets(
            principal=principal,
            status_filter=status,
            correlation_id=corr_id,
            limit=limit,
            offset=offset,
        )
        return {"tickets": [project_ticket_for_principal(t, principal) for t in tickets]}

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
        return {"ticket": project_ticket_for_principal(ticket, principal)}

    @api_router.post("/api/v1/tickets/{ticket_id}/triage")
    async def triage_ticket(
        ticket_id: str,
        payload: TriageTicketRequest,
        auth: tuple[VerifiedPrincipal, str] = Depends(_require_principal),
        x_correlation_id: str | None = Header(default=None),
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> Response:
        corr_id = sanitize_correlation_id(x_correlation_id)
        principal, _ = auth
        svc = get_service()

        async def _action() -> tuple[int, dict[str, Any]]:
            ticket = await svc.triage_ticket(
                principal=principal, ticket_id=ticket_id, req=payload, correlation_id=corr_id
            )
            return 200, {"ticket": project_ticket_for_principal(ticket, principal)}

        status_code, body = await svc.execute_idempotent(
            principal=principal,
            idempotency_key=idempotency_key,
            method="POST",
            path=f"/api/v1/tickets/{ticket_id}/triage",
            payload=payload.model_dump(mode="json"),
            action=_action,
        )
        return _idempotent_response(status_code=status_code, body=body, corr_id=corr_id)

    @api_router.post("/api/v1/tickets/{ticket_id}/refund")
    async def refund_ticket(
        ticket_id: str,
        payload: RefundTicketRequest,
        auth: tuple[VerifiedPrincipal, str] = Depends(_require_principal),
        x_correlation_id: str | None = Header(default=None),
        x_hitl_assertion: str | None = Header(default=None),
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> Response:
        corr_id = sanitize_correlation_id(x_correlation_id)
        principal, _ = auth
        svc = get_service()

        async def _action() -> tuple[int, dict[str, Any]]:
            ticket = await svc.refund_ticket(
                principal=principal,
                ticket_id=ticket_id,
                req=payload,
                hitl_assertion_jws=x_hitl_assertion,
                correlation_id=corr_id,
            )
            return 200, {"ticket": project_ticket_for_principal(ticket, principal)}

        status_code, body = await svc.execute_idempotent(
            principal=principal,
            idempotency_key=idempotency_key,
            method="POST",
            path=f"/api/v1/tickets/{ticket_id}/refund",
            payload=payload.model_dump(mode="json"),
            action=_action,
        )
        return _idempotent_response(status_code=status_code, body=body, corr_id=corr_id)

    @api_router.delete("/api/v1/tickets/{ticket_id}", status_code=204)
    async def delete_ticket(
        ticket_id: str,
        auth: tuple[VerifiedPrincipal, str] = Depends(_require_principal),
        x_correlation_id: str | None = Header(default=None),
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> Response:
        corr_id = sanitize_correlation_id(x_correlation_id)
        principal, _ = auth
        svc = get_service()

        async def _action() -> tuple[int, dict[str, Any] | None]:
            await svc.delete_ticket(
                principal=principal, ticket_id=ticket_id, correlation_id=corr_id
            )
            return 204, None

        status_code, body = await svc.execute_idempotent(
            principal=principal,
            idempotency_key=idempotency_key,
            method="DELETE",
            path=f"/api/v1/tickets/{ticket_id}",
            payload=None,
            action=_action,
        )
        return _idempotent_response(status_code=status_code, body=body, corr_id=corr_id)

    @api_router.post("/api/v1/admin/reset")
    async def admin_reset(
        auth: tuple[VerifiedPrincipal, str] = Depends(_require_principal),
        x_correlation_id: str | None = Header(default=None),
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> Response:
        corr_id = sanitize_correlation_id(x_correlation_id)
        principal, _ = auth
        svc = get_service()

        async def _action() -> tuple[int, dict[str, Any]]:
            new_epoch = await svc.admin_reset(
                principal=principal, correlation_id=corr_id
            )
            return 200, {"lab_run_id": new_epoch}

        status_code, body = await svc.execute_idempotent(
            principal=principal,
            idempotency_key=idempotency_key,
            method="POST",
            path="/api/v1/admin/reset",
            payload=None,
            action=_action,
            allow_missing_reservation=True,
        )
        return _idempotent_response(status_code=status_code, body=body, corr_id=corr_id)

    return api_router
