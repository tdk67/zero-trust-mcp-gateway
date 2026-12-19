"""Schedule management and run-now orchestration service (DESIGN §10.4, ADR-12)."""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta

from src.agent_scheduler.dispatcher import RunLauncher
from src.agent_scheduler.repository import GrantRecord, GrantRepository, GrantStatus
from src.agent_scheduler.schedule_repository import (
    RunOutcome,
    RunRecord,
    RunTriggerType,
    ScheduleRecord,
    ScheduleRunRepository,
    ScheduleStatus,
)
from src.shared.config import AppConfig
from src.shared.errors import (
    BadRequestError,
    ConflictError,
    DependencyUnavailable,
    ForbiddenError,
    NotFoundError,
)
from src.shared.ports import ClockPort
from src.shared.schemas import VerifiedPrincipal

log = logging.getLogger(__name__)


def _is_admin(principal: VerifiedPrincipal) -> bool:
    return bool(principal.roles & {"admin", "lab_admin"})


class ScheduleService:
    """Business logic for creating, controlling, querying schedules, and run-now execution."""

    def __init__(
        self,
        *,
        cfg: AppConfig,
        repository: ScheduleRunRepository,
        grant_repository: GrantRepository,
        clock: ClockPort,
        run_launcher: RunLauncher | None = None,
    ) -> None:
        self._cfg = cfg
        self._repo = repository
        self._grant_repo = grant_repository
        self._clock = clock
        self._run_launcher = run_launcher

    def _clamp_approval_window(self, requested: int | None) -> int:
        bounds = self._cfg.hitl.unattended_window_seconds
        if requested is None:
            return bounds.default
        return max(bounds.min, min(bounds.max, requested))

    async def _require_grant_access(
        self, grant_id: str, principal: VerifiedPrincipal
    ) -> GrantRecord:
        grant = await self._grant_repo.get_by_id(grant_id)
        if grant is None:
            raise NotFoundError(f"Grant {grant_id!r} not found")
        if not _is_admin(principal) and grant.owner_sub != principal.sub:
            raise ForbiddenError("Only the grant owner or an admin may access this grant")
        return grant

    async def _require_schedule_access(
        self, schedule_id: str, principal: VerifiedPrincipal
    ) -> tuple[ScheduleRecord, GrantRecord]:
        schedule = await self._repo.get_schedule(schedule_id)
        if schedule is None:
            raise NotFoundError(f"Schedule {schedule_id!r} not found")
        grant = await self._require_grant_access(schedule.grant_id, principal)
        return schedule, grant

    async def create_schedule(
        self,
        *,
        principal: VerifiedPrincipal,
        grant_id: str,
        interval_seconds: int,
        approval_window_seconds: int | None = None,
    ) -> ScheduleRecord:
        """Create a recurring ACTIVE schedule attached to an ACTIVE grant owned by principal."""
        grant = await self._grant_repo.get_by_id(grant_id)
        if grant is None:
            raise NotFoundError(f"Grant {grant_id!r} not found")
        if grant.owner_sub != principal.sub:
            raise ForbiddenError("Schedule grant must belong to the authenticated caller")
        now = self._clock.now()
        if grant.status != GrantStatus.ACTIVE or grant.expires_at <= now:
            raise ConflictError(
                f"Cannot create schedule for grant with status={grant.status.value}"
            )
        min_interval = self._cfg.scheduler.min_interval_seconds
        if interval_seconds < min_interval:
            raise BadRequestError(
                f"interval_seconds must be >= {min_interval}",
                details={"min_interval_seconds": min_interval},
            )

        clamped_window = self._clamp_approval_window(approval_window_seconds)
        record = ScheduleRecord(
            schedule_id=f"sch_{uuid.uuid4().hex}",
            grant_id=grant.grant_id,
            interval_seconds=interval_seconds,
            approval_window_seconds=clamped_window,
            next_due_at=now + timedelta(seconds=interval_seconds),
            pending_late=False,
            active_run_id=None,
            status=ScheduleStatus.ACTIVE,
            consecutive_failures=0,
        )
        return await self._repo.create_schedule(record)

    async def pause_schedule(
        self, *, principal: VerifiedPrincipal, schedule_id: str
    ) -> ScheduleRecord:
        schedule, _ = await self._require_schedule_access(schedule_id, principal)
        if schedule.status == ScheduleStatus.ENDED:
            raise ConflictError("Cannot pause an ENDED schedule")
        if schedule.status == ScheduleStatus.PAUSED:
            return schedule
        return await self._repo.update_schedule(schedule_id, status=ScheduleStatus.PAUSED)

    async def resume_schedule(
        self, *, principal: VerifiedPrincipal, schedule_id: str
    ) -> ScheduleRecord:
        schedule, grant = await self._require_schedule_access(schedule_id, principal)
        if schedule.status == ScheduleStatus.ENDED:
            raise ConflictError("Cannot resume an ENDED schedule")
        now = self._clock.now()
        if grant.status != GrantStatus.ACTIVE or grant.expires_at <= now:
            raise ConflictError(
                f"Cannot resume schedule when grant is {grant.status.value}"
            )
        if schedule.status == ScheduleStatus.ACTIVE:
            return schedule
        return await self._repo.update_schedule(
            schedule_id,
            status=ScheduleStatus.ACTIVE,
            consecutive_failures=0,
            next_due_at=max(schedule.next_due_at, now),
        )

    async def end_schedule(
        self, *, principal: VerifiedPrincipal, schedule_id: str
    ) -> ScheduleRecord:
        schedule, _ = await self._require_schedule_access(schedule_id, principal)
        if schedule.status == ScheduleStatus.ENDED:
            return schedule
        return await self._repo.update_schedule(
            schedule_id,
            status=ScheduleStatus.ENDED,
            pending_late=False,
        )

    async def run_now(
        self, *, principal: VerifiedPrincipal, schedule_id: str
    ) -> RunRecord:
        """Trigger an immediate non-overlapping manual run for a schedule."""
        schedule, grant = await self._require_schedule_access(schedule_id, principal)
        if schedule.status == ScheduleStatus.ENDED:
            raise ConflictError("Cannot run an ENDED schedule")
        now = self._clock.now()
        if grant.status != GrantStatus.ACTIVE or grant.expires_at <= now:
            raise ConflictError(
                f"Cannot run schedule when grant is {grant.status.value}"
            )
        if schedule.active_run_id is not None:
            raise ConflictError(
                "Schedule already has an active run",
                details={"active_run_id": schedule.active_run_id},
            )
        if self._run_launcher is None:
            raise DependencyUnavailable(
                "Run launcher is not configured for agent-scheduler",
                code="SCHEDULER_MISCONFIGURED",
                public_message="Scheduler execution engine is not configured.",
            )

        run_id = f"{schedule_id}:manual:{uuid.uuid4().hex[:12]}"
        run_record = RunRecord(
            run_id=run_id,
            schedule_id=schedule.schedule_id,
            grant_id=grant.grant_id,
            trigger_type=RunTriggerType.RUN_NOW,
            slot=now,
            late=False,
            coalesced=0,
            outcome=None,
            started_at=now,
            finished_at=None,
            report=None,
        )
        claimed_schedule, created = await self._repo.claim_schedule_run(
            schedule_id=schedule.schedule_id,
            run_record=run_record,
            allowed_statuses=(
                ScheduleStatus.ACTIVE,
                ScheduleStatus.PAUSED,
                ScheduleStatus.PAUSED_ERRORS,
            ),
        )
        try:
            await self._run_launcher(
                run_id=run_id,
                schedule=claimed_schedule,
                grant=grant,
                trigger_type=RunTriggerType.RUN_NOW,
                slot=now,
                late=False,
                coalesced=0,
            )
        except BaseException as exc:
            try:
                await self._repo.update_run(
                    run_id,
                    outcome=RunOutcome.FAILED,
                    finished_at=self._clock.now(),
                    report={
                        "error_code": "RUN_LAUNCH_FAILED",
                        "message": str(exc)[:300],
                    },
                )
                await self._repo.release_active_run(schedule.schedule_id, run_id)
                latest = await self._repo.get_schedule(schedule.schedule_id)
                if latest is not None:
                    new_failures = latest.consecutive_failures + 1
                    updates: dict[str, object] = {"consecutive_failures": new_failures}
                    if (
                        new_failures >= self._cfg.scheduler.failure_pause_threshold
                        and latest.status == ScheduleStatus.ACTIVE
                    ):
                        updates["status"] = ScheduleStatus.PAUSED_ERRORS
                    await self._repo.update_schedule(schedule.schedule_id, **updates)
            except Exception:
                log.exception("Failed compensating run_now launch failure for run %s", run_id)
            raise
        return created

    def _validate_limit(self, limit: int | None) -> int:
        if limit is None:
            return self._cfg.scheduler.default_page_size
        max_size = self._cfg.scheduler.max_page_size
        if limit < 1 or limit > max_size:
            raise BadRequestError(
                f"limit must be between 1 and {max_size}",
                details={"max_page_size": max_size},
            )
        return limit

    def _validate_offset(self, offset: int) -> int:
        if offset < 0:
            raise BadRequestError("offset must be >= 0")
        return offset

    async def list_schedules(
        self,
        *,
        principal: VerifiedPrincipal,
        grant_id: str | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[ScheduleRecord]:
        resolved_limit = self._validate_limit(limit)
        resolved_offset = self._validate_offset(offset)
        owner_filter = None if _is_admin(principal) else principal.sub
        return await self._repo.list_schedules(
            grant_id=grant_id,
            owner_sub=owner_filter,
            limit=resolved_limit,
            offset=resolved_offset,
        )

    async def get_schedule(
        self, *, principal: VerifiedPrincipal, schedule_id: str
    ) -> ScheduleRecord:
        schedule, _ = await self._require_schedule_access(schedule_id, principal)
        return schedule

    async def list_runs(
        self,
        *,
        principal: VerifiedPrincipal,
        schedule_id: str | None = None,
        grant_id: str | None = None,
        limit: int | None = None,
        before: datetime | None = None,
    ) -> list[RunRecord]:
        resolved_limit = self._validate_limit(limit)
        owner_filter = None if _is_admin(principal) else principal.sub
        return await self._repo.list_runs(
            owner_sub=owner_filter,
            schedule_id=schedule_id,
            grant_id=grant_id,
            limit=resolved_limit,
            before=before,
        )

    async def get_run(self, *, principal: VerifiedPrincipal, run_id: str) -> RunRecord:
        run = await self._repo.get_run(run_id)
        if run is None:
            raise NotFoundError(f"Run {run_id!r} not found")
        await self._require_grant_access(run.grant_id, principal)
        return run

    async def verify_schedule_belongs_to_grant(
        self, *, schedule_id: str, grant_id: str
    ) -> bool:
        schedule = await self._repo.get_schedule(schedule_id)
        return schedule is not None and schedule.grant_id == grant_id
