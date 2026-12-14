"""Pure HTTP transport routes for human-only HITL approvals (API -> HitlService -> Repo)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import APIRouter, Header, Request, Response

from src.mcp_gateway.hitl_service import HitlService
from src.shared.audit_client import sanitize_correlation_id
from src.shared.errors import DependencyUnavailable
from src.shared.service_runtime import extract_bearer_token


def build_hitl_router(*, get_service: Callable[[], HitlService | None]) -> APIRouter:
    """Build `/api/v1/hitl/*` routes delegating all business & authZ logic to HitlService."""
    router = APIRouter()

    def _require_service() -> HitlService:
        svc = get_service()
        if svc is None:
            raise DependencyUnavailable("mcp-gateway HITL service not initialized")
        return svc

    def _init_corr_id(
        request: Request, response: Response, x_correlation_id: str | None
    ) -> str:
        corr_id = sanitize_correlation_id(x_correlation_id)
        request.state.correlation_id = corr_id
        response.headers["X-Correlation-Id"] = corr_id
        return corr_id

    @router.get("/api/v1/hitl/pending")
    async def list_pending_approvals(
        request: Request,
        response: Response,
        authorization: str | None = Header(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> dict[str, Any]:
        corr_id = _init_corr_id(request, response, x_correlation_id)
        token = extract_bearer_token(authorization)
        approvals = await _require_service().list_pending(
            bearer_token=token, correlation_id=corr_id
        )
        return {"approvals": [a.model_dump(mode="json") for a in approvals]}

    @router.post("/api/v1/hitl/{approval_id}/approve")
    async def approve_hitl(
        approval_id: str,
        request: Request,
        response: Response,
        authorization: str | None = Header(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> dict[str, Any]:
        corr_id = _init_corr_id(request, response, x_correlation_id)
        token = extract_bearer_token(authorization)
        approved = await _require_service().approve(
            bearer_token=token, approval_id=approval_id, correlation_id=corr_id
        )
        return {"approval": approved.model_dump(mode="json")}

    @router.post("/api/v1/hitl/{approval_id}/reject")
    async def reject_hitl(
        approval_id: str,
        request: Request,
        response: Response,
        authorization: str | None = Header(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> dict[str, Any]:
        corr_id = _init_corr_id(request, response, x_correlation_id)
        token = extract_bearer_token(authorization)
        rejected = await _require_service().reject(
            bearer_token=token, approval_id=approval_id, correlation_id=corr_id
        )
        return {"approval": rejected.model_dump(mode="json")}

    return router
