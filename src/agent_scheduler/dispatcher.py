"""Quartz-style schedule dispatcher with @DisallowConcurrentExecution and FIRE_ONCE_NOW."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from typing import Any, Protocol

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
from src.shared.errors import NotFoundError
from src.shared.ports import ClockPort

log = logging.getLogger(__name__)

_FORBIDDEN_REPORT_KEYS = frozenset(
    {
        "access_token",
        "refresh_token",
        "id_token",
        "authorization",
        "client_secret",
        "bearer",
        "offline_token",
    }
)


def _assert_no_token_material(value: Any, path: str = "report") -> None:
    """Reject report payloads that contain token or secret field names."""
    if isinstance(value, dict):
        for k, v in value.items():
            key_lower = str(k).lower()
            if key_lower in _FORBIDDEN_REPORT_KEYS:
                raise ValueError(f"Run report must not contain token material key {path}.{k}")
            _assert_no_token_material(v, f"{path}.{k}")
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _assert_no_token_material(item, f"{path}[{idx}]")


def _slot_run_id(schedule_id: str, slot: datetime) -> str:
    return f"{schedule_id}:{slot.isoformat()}"


class RunLauncher(Protocol):
    """Async port for launching a scheduler run workflow."""

    async def __call__(
        self,
        *,
        run_id: str,
        schedule: ScheduleRecord,
        grant: GrantRecord,
        trigger_type: RunTriggerType,
        slot: datetime | None,
        late: bool,
        coalesced: int,
    ) -> None: ...


class Dispatcher:
    """Dispatches due schedules with no overlap and coalesced downtime misfires."""

    def __init__(
        self,
        *,
        cfg: AppConfig,
        repo: ScheduleRunRepository,
        grant_repo: GrantRepository,
        clock: ClockPort,
        run_launcher: RunLauncher,
        started_at: datetime | None = None,
    ) -> None:
        self._cfg = cfg
        self._repo = repo
        self._grant_repo = grant_repo
        self._clock = clock
        self._run_launcher = run_launcher
        self.started_at = started_at if started_at is not None else clock.now()

    def _compute_due_slots(self, schedule: ScheduleRecord, now: datetime) -> list[datetime]:
        slots: list[datetime] = []
        cursor = schedule.next_due_at
        step = timedelta(seconds=schedule.interval_seconds)
        while cursor <= now:
            slots.append(cursor)
            cursor = cursor + step
        return slots

    async def tick(self) -> list[str]:
        """Evaluate all due ACTIVE schedules and launch eligible runs."""
        now = self._clock.now()
        launched: list[str] = []
        for schedule in await self._repo.list_due_schedules(now):
            run_id = await self._process_schedule(schedule, now)
            if run_id is not None:
                launched.append(run_id)
        return launched

    async def _process_schedule(self, schedule: ScheduleRecord, now: datetime) -> str | None:
        grant = await self._grant_repo.get_by_id(schedule.grant_id)
        if (
            grant is None
            or grant.status != GrantStatus.ACTIVE
            or grant.expires_at <= now
        ):
            await self._repo.update_schedule(
                schedule.schedule_id,
                status=ScheduleStatus.ENDED,
                pending_late=False,
            )
            return None

        slots = self._compute_due_slots(schedule, now)
        if not slots:
            if schedule.pending_late and schedule.active_run_id is None:
                return await self._launch_run(
                    schedule=schedule,
                    grant=grant,
                    slot=schedule.next_due_at - timedelta(seconds=schedule.interval_seconds),
                    next_due_at=schedule.next_due_at,
                    late=True,
                    coalesced=1,
                    now=now,
                )
            return None

        before_start = [s for s in slots if s < self.started_at]
        after_start = [s for s in slots if s >= self.started_at]
        next_due_at = slots[-1] + timedelta(seconds=schedule.interval_seconds)

        if schedule.active_run_id is not None:
            for slot in after_start:
                skip_id = _slot_run_id(schedule.schedule_id, slot)
                if await self._repo.get_run(skip_id) is None:
                    await self._repo.create_run(
                        RunRecord(
                            run_id=skip_id,
                            schedule_id=schedule.schedule_id,
                            grant_id=grant.grant_id,
                            trigger_type=RunTriggerType.SCHEDULED,
                            slot=slot,
                            late=False,
                            coalesced=1,
                            outcome=RunOutcome.SKIPPED_OVERLAP,
                            started_at=now,
                            finished_at=now,
                            report={"reason": "overlap", "active_run_id": schedule.active_run_id},
                        )
                    )
            await self._repo.update_schedule(
                schedule.schedule_id,
                next_due_at=next_due_at,
                pending_late=schedule.pending_late or bool(before_start),
            )
            return None

        if before_start or schedule.pending_late:
            return await self._launch_run(
                schedule=schedule,
                grant=grant,
                slot=slots[-1],
                next_due_at=next_due_at,
                late=True,
                coalesced=len(slots),
                now=now,
            )

        return await self._launch_run(
            schedule=schedule,
            grant=grant,
            slot=after_start[-1],
            next_due_at=next_due_at,
            late=False,
            coalesced=len(after_start),
            now=now,
        )

    async def _launch_run(
        self,
        *,
        schedule: ScheduleRecord,
        grant: GrantRecord,
        slot: datetime,
        next_due_at: datetime,
        late: bool,
        coalesced: int,
        now: datetime,
    ) -> str | None:
        run_id = _slot_run_id(schedule.schedule_id, slot)
        if await self._repo.get_run(run_id) is not None:
            await self._repo.update_schedule(
                schedule.schedule_id,
                next_due_at=next_due_at,
                pending_late=False,
            )
            return None

        await self._repo.create_run(
            RunRecord(
                run_id=run_id,
                schedule_id=schedule.schedule_id,
                grant_id=grant.grant_id,
                trigger_type=RunTriggerType.SCHEDULED,
                slot=slot,
                late=late,
                coalesced=coalesced,
                outcome=None,
                started_at=now,
                finished_at=None,
                report=None,
            )
        )
        updated_schedule = await self._repo.update_schedule(
            schedule.schedule_id,
            active_run_id=run_id,
            next_due_at=next_due_at,
            pending_late=False,
        )
        await self._run_launcher(
            run_id=run_id,
            schedule=updated_schedule,
            grant=grant,
            trigger_type=RunTriggerType.SCHEDULED,
            slot=slot,
            late=late,
            coalesced=coalesced,
        )
        return run_id

    async def record_run_finished(
        self,
        run_id: str,
        outcome: RunOutcome,
        report: dict[str, Any] | None = None,
    ) -> RunRecord:
        """Record terminal run outcome, clear active_run_id, and apply failure-pause rule."""
        _assert_no_token_material(report)
        existing = await self._repo.get_run(run_id)
        if existing is None:
            raise NotFoundError(f"Run {run_id!r} not found")

        finished_at = self._clock.now()
        updated_run = await self._repo.update_run(
            run_id,
            outcome=outcome,
            finished_at=finished_at,
            report=report,
        )

        if existing.schedule_id is not None:
            schedule = await self._repo.get_schedule(existing.schedule_id)
            if schedule is not None:
                updates: dict[str, Any] = {}
                if schedule.active_run_id == run_id:
                    updates["active_run_id"] = None
                if outcome == RunOutcome.FAILED:
                    new_failures = schedule.consecutive_failures + 1
                    updates["consecutive_failures"] = new_failures
                    if (
                        new_failures >= self._cfg.scheduler.failure_pause_threshold
                        and schedule.status == ScheduleStatus.ACTIVE
                    ):
                        updates["status"] = ScheduleStatus.PAUSED_ERRORS
                elif outcome == RunOutcome.EXECUTED:
                    updates["consecutive_failures"] = 0
                if updates:
                    await self._repo.update_schedule(schedule.schedule_id, **updates)

        return updated_run
