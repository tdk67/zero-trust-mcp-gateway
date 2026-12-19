"""FastAPI routes for schedule and run management (`/api/v1/schedules`, `/api/v1/runs`)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from src.agent_scheduler.schedule_service import ScheduleService
from src.shared.config import AppConfig
from src.shared.errors import BadRequestError, ForbiddenError
from src.shared.jwt_auth import JwtAuthAdapter
from src.shared.schemas import VerifiedPrincipal
from src.shared.service_runtime import extract_bearer_token


class CreateScheduleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    grant_id: str = Field(min_length=1)
    interval_seconds: int = Field(ge=1)
    approval_window_seconds: int | None = Field(default=None, ge=1)


def _make_auth_dependency(cfg: AppConfig, get_auth_adapter: Any) -> Any:
    async def _require_principal(request: Request) -> VerifiedPrincipal:
        auth_adapter: JwtAuthAdapter = get_auth_adapter()
        token = extract_bearer_token(request.headers.get("Authorization"))
        principal = await auth_adapter.verify_access_token(
            token,
            expected_audience=cfg.oidc.client_ids.agent_scheduler_api,
        )
        if principal.azp != cfg.oidc.client_ids.web_app:
            raise ForbiddenError(
                "Schedule management endpoints require web-app client authorization"
            )
        if "grants:manage" not in principal.effective_permissions:
            raise ForbiddenError("Missing required 'grants:manage' permission")
        return principal

    return _require_principal


def build_schedule_router(
    *,
    cfg: AppConfig,
    get_schedule_service: Any,
    get_auth_adapter: Any,
) -> APIRouter:
    """Create `/api/v1/schedules` router enforcing `aud`, `azp`, and `grants:manage`."""
    router = APIRouter(prefix="/api/v1/schedules", tags=["schedules"])
    require_principal = _make_auth_dependency(cfg, get_auth_adapter)

    def _service() -> ScheduleService:
        return get_schedule_service()

    @router.post("", status_code=status.HTTP_201_CREATED)
    async def create_schedule(
        body: CreateScheduleRequest, request: Request
    ) -> JSONResponse:
        principal = await require_principal(request)
        schedule = await _service().create_schedule(
            principal=principal,
            grant_id=body.grant_id,
            interval_seconds=body.interval_seconds,
            approval_window_seconds=body.approval_window_seconds,
        )
        return JSONResponse(status_code=201, content=schedule.to_public_dict())

    @router.get("")
    async def list_schedules(
        request: Request,
        grant_id: str | None = Query(default=None),
        limit: int | None = Query(default=None),
        offset: int = Query(default=0),
    ) -> JSONResponse:
        principal = await require_principal(request)
        schedules = await _service().list_schedules(
            principal=principal,
            grant_id=grant_id,
            limit=limit,
            offset=offset,
        )
        return JSONResponse(
            status_code=200,
            content=[s.to_public_dict() for s in schedules],
        )

    @router.get("/{schedule_id}")
    async def get_schedule(schedule_id: str, request: Request) -> JSONResponse:
        principal = await require_principal(request)
        schedule = await _service().get_schedule(
            principal=principal,
            schedule_id=schedule_id,
        )
        return JSONResponse(status_code=200, content=schedule.to_public_dict())

    @router.post("/{schedule_id}/pause")
    async def pause_schedule(schedule_id: str, request: Request) -> JSONResponse:
        principal = await require_principal(request)
        schedule = await _service().pause_schedule(
            principal=principal,
            schedule_id=schedule_id,
        )
        return JSONResponse(status_code=200, content=schedule.to_public_dict())

    @router.post("/{schedule_id}/resume")
    async def resume_schedule(schedule_id: str, request: Request) -> JSONResponse:
        principal = await require_principal(request)
        schedule = await _service().resume_schedule(
            principal=principal,
            schedule_id=schedule_id,
        )
        return JSONResponse(status_code=200, content=schedule.to_public_dict())

    @router.post("/{schedule_id}/end")
    async def end_schedule(schedule_id: str, request: Request) -> JSONResponse:
        principal = await require_principal(request)
        schedule = await _service().end_schedule(
            principal=principal,
            schedule_id=schedule_id,
        )
        return JSONResponse(status_code=200, content=schedule.to_public_dict())

    @router.post("/{schedule_id}/run-now", status_code=status.HTTP_201_CREATED)
    async def run_now(schedule_id: str, request: Request) -> JSONResponse:
        principal = await require_principal(request)
        run = await _service().run_now(
            principal=principal,
            schedule_id=schedule_id,
        )
        return JSONResponse(status_code=201, content=run.to_public_dict())

    return router


def build_run_router(
    *,
    cfg: AppConfig,
    get_schedule_service: Any,
    get_auth_adapter: Any,
) -> APIRouter:
    """Create `/api/v1/runs` router enforcing `aud`, `azp`, and `grants:manage`."""
    router = APIRouter(prefix="/api/v1/runs", tags=["runs"])
    require_principal = _make_auth_dependency(cfg, get_auth_adapter)

    def _service() -> ScheduleService:
        return get_schedule_service()

    @router.get("")
    async def list_runs(
        request: Request,
        schedule_id: str | None = Query(default=None),
        grant_id: str | None = Query(default=None),
        limit: int | None = Query(default=None),
        before: str | None = Query(default=None),
    ) -> JSONResponse:
        principal = await require_principal(request)
        parsed_before: datetime | None = None
        if before is not None:
            try:
                parsed_before = datetime.fromisoformat(before)
            except ValueError as exc:
                raise BadRequestError("before must be a valid ISO-8601 timestamp") from exc
        runs = await _service().list_runs(
            principal=principal,
            schedule_id=schedule_id,
            grant_id=grant_id,
            limit=limit,
            before=parsed_before,
        )
        return JSONResponse(
            status_code=200,
            content=[r.to_public_dict() for r in runs],
        )

    @router.get("/{run_id}")
    async def get_run(run_id: str, request: Request) -> JSONResponse:
        principal = await require_principal(request)
        run = await _service().get_run(principal=principal, run_id=run_id)
        return JSONResponse(status_code=200, content=run.to_public_dict())

    return router
