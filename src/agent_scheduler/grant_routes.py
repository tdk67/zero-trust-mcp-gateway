"""FastAPI routes for delegation grant management (`/api/v1/grants`)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from fastapi import APIRouter, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from src.agent_scheduler.grant_service import GrantService
from src.agent_scheduler.schedule_service import ScheduleService
from src.shared.config import AppConfig
from src.shared.errors import ForbiddenError, NotFoundError
from src.shared.jwt_auth import JwtAuthAdapter
from src.shared.ports import ClockPort
from src.shared.schemas import VerifiedPrincipal
from src.shared.service_runtime import (
    INTERNAL_AUTH_HEADER,
    extract_bearer_token,
    verify_internal_grant_action_request,
)


class CreateGrantRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: str = Field(min_length=1)
    lifetime_seconds: int = Field(ge=1)
    redirect_uri: str = Field(min_length=1)


class CompleteConsentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=1)
    state: str = Field(min_length=1)
    redirect_uri: str = Field(min_length=1)


def _is_admin(principal: VerifiedPrincipal) -> bool:
    return bool(principal.roles & {"admin", "lab_admin"})


def build_grant_router(
    *,
    cfg: AppConfig,
    get_grant_service: Any,
    get_auth_adapter: Any,
) -> APIRouter:
    """Create `/api/v1/grants` router enforcing `aud`, `azp`, and `grants:manage`."""
    router = APIRouter(prefix="/api/v1/grants", tags=["grants"])

    async def _require_principal(request: Request) -> VerifiedPrincipal:
        auth_adapter: JwtAuthAdapter = get_auth_adapter()
        token = extract_bearer_token(request.headers.get("Authorization"))
        principal = await auth_adapter.verify_access_token(
            token,
            expected_audience=cfg.oidc.client_ids.agent_scheduler_api,
        )
        if principal.azp != cfg.oidc.client_ids.web_app:
            raise ForbiddenError(
                "Grant management endpoints require web-app client authorization"
            )
        if "grants:manage" not in principal.effective_permissions:
            raise ForbiddenError("Missing required 'grants:manage' permission")
        return principal

    def _service() -> GrantService:
        return get_grant_service()

    @router.post("", status_code=status.HTTP_201_CREATED)
    async def create_grant(body: CreateGrantRequest, request: Request) -> JSONResponse:
        principal = await _require_principal(request)
        result = await _service().create_grant(
            principal=principal,
            action=body.action,
            lifetime_seconds=body.lifetime_seconds,
            redirect_uri=body.redirect_uri,
        )
        return JSONResponse(status_code=201, content=result.to_response_dict())

    @router.post("/callback")
    async def complete_consent(
        body: CompleteConsentRequest, request: Request
    ) -> JSONResponse:
        await _require_principal(request)
        grant = await _service().complete_consent(
            code=body.code,
            state=body.state,
            redirect_uri=body.redirect_uri,
        )
        return JSONResponse(status_code=200, content=grant.to_public_dict())

    @router.get("")
    async def list_grants(request: Request) -> JSONResponse:
        principal = await _require_principal(request)
        grants = await _service().list_grants(principal.sub)
        return JSONResponse(
            status_code=200,
            content=[g.to_public_dict() for g in grants],
        )

    @router.get("/{grant_id}")
    async def get_grant(grant_id: str, request: Request) -> JSONResponse:
        principal = await _require_principal(request)
        grant = await _service().get_grant(
            grant_id,
            actor_sub=principal.sub,
            is_admin=_is_admin(principal),
        )
        return JSONResponse(status_code=200, content=grant.to_public_dict())

    @router.post("/{grant_id}/revoke")
    async def revoke_grant(grant_id: str, request: Request) -> JSONResponse:
        principal = await _require_principal(request)
        grant = await _service().revoke_grant(
            grant_id,
            actor_sub=principal.sub,
            is_admin=_is_admin(principal),
        )
        return JSONResponse(status_code=200, content=grant.to_public_dict())

    return router


def build_internal_router(
    *,
    get_grant_service: Any,
    get_schedule_service: Any,
    get_internal_auth_key: Callable[[], Awaitable[bytes]],
    clock: ClockPort,
    max_skew_seconds: int,
) -> APIRouter:
    """Internal HMAC-authenticated router for mcp-gateway per-action grant resolution."""
    router = APIRouter(prefix="/internal/v1/grants", tags=["internal"])

    @router.get("/{grant_id}/action")
    async def resolve_grant_action(
        grant_id: str,
        request: Request,
        offline_sid: str = Query(min_length=1),
        schedule_id: str | None = Query(default=None),
    ) -> JSONResponse:
        key = await get_internal_auth_key()
        verify_internal_grant_action_request(
            key=key,
            header_value=request.headers.get(INTERNAL_AUTH_HEADER),
            grant_id=grant_id,
            offline_sid=offline_sid,
            schedule_id=schedule_id,
            now_timestamp=int(clock.now().timestamp()),
            max_skew_seconds=max_skew_seconds,
        )
        grant_svc: GrantService = get_grant_service()
        grant = await grant_svc.resolve_active_grant_action(
            grant_id=grant_id,
            offline_sid=offline_sid,
        )
        if schedule_id is not None:
            sched_svc: ScheduleService = get_schedule_service()
            ok = await sched_svc.verify_schedule_belongs_to_grant(
                schedule_id=schedule_id,
                grant_id=grant.grant_id,
            )
            if not ok:
                raise NotFoundError("Schedule not found for grant")
        return JSONResponse(
            status_code=200,
            content={"grant_id": grant.grant_id, "action": grant.action},
        )

    return router
