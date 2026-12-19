"""Async-safe in-memory ScheduleRunRepository for unit tests."""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from dataclasses import replace
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

from src.agent_scheduler.repository import GrantRepository
from src.shared.errors import ConflictError, NotFoundError

if TYPE_CHECKING:
    from src.agent_scheduler.schedule_repository import (
        RunOutcome,
        RunRecord,
        ScheduleRecord,
        ScheduleStatus,
    )


class InMemoryScheduleRunRepository:
    """Async-safe in-memory ScheduleRunRepository for unit tests."""

    def __init__(self, grant_repo: GrantRepository | None = None) -> None:
        self._lock: asyncio.Lock | None = None
        self._grant_repo = grant_repo
        self._schedules: dict[str, ScheduleRecord] = {}
        self._runs: dict[str, RunRecord] = {}

    def _get_lock(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    async def _owner_grant_ids(self, owner_sub: str) -> set[str]:
        if self._grant_repo is None:
            return set()
        grants = await self._grant_repo.list_for_owner(owner_sub)
        return {g.grant_id for g in grants}

    async def create_schedule(self, record: ScheduleRecord) -> ScheduleRecord:
        if record.interval_seconds < 1:
            raise ValueError("interval_seconds must be >= 1")
        if record.approval_window_seconds < 1:
            raise ValueError("approval_window_seconds must be >= 1")
        async with self._get_lock():
            if record.schedule_id in self._schedules:
                raise ConflictError(f"Schedule {record.schedule_id!r} already exists")
            self._schedules[record.schedule_id] = record
            return record

    async def get_schedule(self, schedule_id: str) -> ScheduleRecord | None:
        async with self._get_lock():
            return self._schedules.get(schedule_id)

    async def list_schedules(
        self,
        *,
        grant_id: str | None = None,
        owner_sub: str | None = None,
        status: ScheduleStatus | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[ScheduleRecord]:
        allowed_grants = await self._owner_grant_ids(owner_sub) if owner_sub is not None else None
        async with self._get_lock():
            items = list(self._schedules.values())
        result: list[ScheduleRecord] = []
        for s in items:
            if grant_id is not None and s.grant_id != grant_id:
                continue
            if allowed_grants is not None and s.grant_id not in allowed_grants:
                continue
            if status is not None and s.status != status:
                continue
            result.append(s)
        ordered = sorted(result, key=lambda r: r.next_due_at)
        if offset > 0:
            ordered = ordered[offset:]
        if limit is not None:
            ordered = ordered[:limit]
        return ordered

    async def list_due_schedules(self, now: datetime) -> list[ScheduleRecord]:
        from src.agent_scheduler.schedule_repository import ScheduleStatus

        async with self._get_lock():
            return sorted(
                (
                    s
                    for s in self._schedules.values()
                    if s.status == ScheduleStatus.ACTIVE
                    and (s.next_due_at <= now or (s.pending_late and s.active_run_id is None))
                ),
                key=lambda r: r.next_due_at,
            )

    async def list_schedules_with_active_run(
        self, *, older_than: datetime | None = None
    ) -> list[ScheduleRecord]:
        async with self._get_lock():
            matches: list[ScheduleRecord] = []
            for s in self._schedules.values():
                if s.active_run_id is None:
                    continue
                if older_than is not None:
                    run = self._runs.get(s.active_run_id)
                    if (
                        run is not None
                        and run.finished_at is None
                        and run.started_at is not None
                        and run.started_at > older_than
                    ):
                        continue
                matches.append(s)
            return sorted(matches, key=lambda r: r.next_due_at)

    async def update_schedule(self, schedule_id: str, **fields: Any) -> ScheduleRecord:
        from src.agent_scheduler.schedule_repository import _UPDATABLE_SCHEDULE_FIELDS

        invalid = set(fields) - _UPDATABLE_SCHEDULE_FIELDS
        if invalid:
            raise ValueError(f"Unsupported schedule update fields: {sorted(invalid)}")
        async with self._get_lock():
            existing = self._schedules.get(schedule_id)
            if existing is None:
                raise NotFoundError(f"Schedule {schedule_id!r} not found")
            updated = replace(existing, **fields)
            self._schedules[schedule_id] = updated
            return updated

    async def claim_schedule_run(
        self,
        *,
        schedule_id: str,
        run_record: RunRecord,
        next_due_at: datetime | None = None,
        pending_late: bool | None = None,
        allowed_statuses: Sequence[ScheduleStatus] | None = None,
    ) -> tuple[ScheduleRecord, RunRecord]:
        async with self._get_lock():
            existing = self._schedules.get(schedule_id)
            if existing is None:
                raise NotFoundError(f"Schedule {schedule_id!r} not found")
            if allowed_statuses is not None and existing.status not in allowed_statuses:
                raise ConflictError(f"Cannot run schedule with status={existing.status.value}")
            if existing.active_run_id is not None:
                raise ConflictError(
                    "Schedule already has an active run",
                    details={"active_run_id": existing.active_run_id},
                )
            if run_record.run_id in self._runs:
                raise ConflictError(f"Run {run_record.run_id!r} already exists")
            for other in self._runs.values():
                if other.schedule_id == schedule_id and other.finished_at is None:
                    raise ConflictError(
                        "Schedule already has an unfinished run",
                        details={"active_run_id": other.run_id},
                    )
            updates: dict[str, Any] = {"active_run_id": run_record.run_id}
            if next_due_at is not None:
                updates["next_due_at"] = next_due_at
            if pending_late is not None:
                updates["pending_late"] = pending_late
            updated = replace(existing, **updates)
            self._schedules[schedule_id] = updated
            self._runs[run_record.run_id] = run_record
            return updated, run_record

    async def release_active_run(
        self, schedule_id: str, expected_run_id: str
    ) -> ScheduleRecord | None:
        async with self._get_lock():
            existing = self._schedules.get(schedule_id)
            if existing is None or existing.active_run_id != expected_run_id:
                return None
            updated = replace(existing, active_run_id=None)
            self._schedules[schedule_id] = updated
            return updated

    async def end_schedules_for_grant(self, grant_id: str) -> list[ScheduleRecord]:
        from src.agent_scheduler.schedule_repository import ScheduleStatus

        ended: list[ScheduleRecord] = []
        async with self._get_lock():
            for schedule_id, existing in list(self._schedules.items()):
                if existing.grant_id == grant_id and existing.status != ScheduleStatus.ENDED:
                    updated = replace(
                        existing,
                        status=ScheduleStatus.ENDED,
                        pending_late=False,
                        active_run_id=None,
                    )
                    self._schedules[schedule_id] = updated
                    ended.append(updated)
        return ended

    async def create_run(self, record: RunRecord) -> RunRecord:
        async with self._get_lock():
            if record.run_id in self._runs:
                raise ConflictError(f"Run {record.run_id!r} already exists")
            if record.schedule_id is not None and record.finished_at is None:
                for other in self._runs.values():
                    if other.schedule_id == record.schedule_id and other.finished_at is None:
                        raise ConflictError(
                            "Schedule already has an unfinished run",
                            details={"active_run_id": other.run_id},
                        )
            self._runs[record.run_id] = record
            return record

    async def get_run(self, run_id: str) -> RunRecord | None:
        async with self._get_lock():
            return self._runs.get(run_id)

    async def list_runs(
        self,
        *,
        owner_sub: str | None = None,
        schedule_id: str | None = None,
        grant_id: str | None = None,
        limit: int | None = None,
        before: datetime | None = None,
    ) -> list[RunRecord]:
        allowed_grants = await self._owner_grant_ids(owner_sub) if owner_sub is not None else None
        async with self._get_lock():
            items = list(self._runs.values())
        result: list[RunRecord] = []
        for r in items:
            if schedule_id is not None and r.schedule_id != schedule_id:
                continue
            if grant_id is not None and r.grant_id != grant_id:
                continue
            if allowed_grants is not None and r.grant_id not in allowed_grants:
                continue
            sort_ts = r.started_at or r.slot
            if before is not None and (sort_ts is None or sort_ts >= before):
                continue
            result.append(r)
        ordered = sorted(
            result,
            key=lambda r: r.started_at or r.slot or datetime.min,
            reverse=True,
        )
        if limit is not None:
            ordered = ordered[:limit]
        return ordered

    async def update_run(
        self,
        run_id: str,
        *,
        outcome: RunOutcome | None = None,
        finished_at: datetime | None = None,
        report: dict[str, Any] | None = None,
    ) -> RunRecord:
        async with self._get_lock():
            existing = self._runs.get(run_id)
            if existing is None:
                raise NotFoundError(f"Run {run_id!r} not found")
            updates: dict[str, Any] = {}
            if outcome is not None:
                updates["outcome"] = outcome
            if finished_at is not None:
                updates["finished_at"] = finished_at
            if report is not None:
                updates["report"] = report
            updated = replace(existing, **updates)
            self._runs[run_id] = updated
            return updated

    async def finish_run_if_unfinished(
        self,
        run_id: str,
        *,
        outcome: RunOutcome,
        finished_at: datetime,
        report: dict[str, Any] | None = None,
    ) -> RunRecord | None:
        async with self._get_lock():
            existing = self._runs.get(run_id)
            if existing is None or existing.finished_at is not None:
                return None
            updates: dict[str, Any] = {
                "outcome": outcome,
                "finished_at": finished_at,
            }
            if report is not None:
                updates["report"] = report
            updated = replace(existing, **updates)
            self._runs[run_id] = updated
            return updated

    async def find_active_runs_for_grant(self, grant_id: str) -> list[str]:
        active: list[str] = []
        seen: set[str] = set()
        async with self._get_lock():
            for s in self._schedules.values():
                if s.grant_id == grant_id and s.active_run_id is not None:
                    if s.active_run_id not in seen:
                        seen.add(s.active_run_id)
                        active.append(s.active_run_id)
            for r in self._runs.values():
                if r.grant_id == grant_id and r.finished_at is None and r.outcome is None:
                    if r.run_id not in seen:
                        seen.add(r.run_id)
                        active.append(r.run_id)
        return active

    async def prune_old_runs(
        self,
        *,
        now: datetime,
        retention_seconds: int,
    ) -> int:
        cutoff = now - timedelta(seconds=retention_seconds)
        async with self._get_lock():
            to_delete = [
                rid
                for rid, r in self._runs.items()
                if r.finished_at is not None and r.finished_at < cutoff
            ]
            for rid in to_delete:
                del self._runs[rid]
            return len(to_delete)
