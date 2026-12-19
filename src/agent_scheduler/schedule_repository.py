"""Async schedule and run persistence layer (`scheduler.schedules`, `scheduler.runs`)."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Protocol, runtime_checkable

import asyncpg

from src.agent_scheduler.schedule_repository_memory import InMemoryScheduleRunRepository
from src.shared.db_pool import HotSwappableAsyncpgPool
from src.shared.errors import ConflictError, NotFoundError

__all__ = [
    "InMemoryScheduleRunRepository",
    "PostgresScheduleRunRepository",
    "RunOutcome",
    "RunRecord",
    "RunTriggerType",
    "ScheduleRecord",
    "ScheduleRunRepository",
    "ScheduleStatus",
]


class ScheduleStatus(str, Enum):
    """Lifecycle states for a recurring schedule (DESIGN §10.4)."""

    ACTIVE = "ACTIVE"
    PAUSED = "PAUSED"
    PAUSED_ERRORS = "PAUSED_ERRORS"
    ENDED = "ENDED"


class RunOutcome(str, Enum):
    """Terminal outcomes for a scheduler run (DESIGN §10.4)."""

    EXECUTED = "EXECUTED"
    SKIPPED_OVERLAP = "SKIPPED_OVERLAP"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class RunTriggerType(str, Enum):
    """Trigger source for a scheduler run (DESIGN §10.4)."""

    SCHEDULED = "scheduled"
    RUN_NOW = "run_now"


_UPDATABLE_SCHEDULE_FIELDS = frozenset(
    {
        "interval_seconds",
        "approval_window_seconds",
        "next_due_at",
        "pending_late",
        "active_run_id",
        "status",
        "consecutive_failures",
    }
)


@dataclass(frozen=True, slots=True)
class ScheduleRecord:
    """Domain record matching `scheduler.schedules`."""

    schedule_id: str
    grant_id: str
    interval_seconds: int
    approval_window_seconds: int
    next_due_at: datetime
    pending_late: bool = False
    active_run_id: str | None = None
    status: ScheduleStatus = ScheduleStatus.ACTIVE
    consecutive_failures: int = 0

    def to_public_dict(self) -> dict[str, Any]:
        """Serialize safe API fields for a schedule."""
        return {
            "schedule_id": self.schedule_id,
            "grant_id": self.grant_id,
            "interval_seconds": self.interval_seconds,
            "approval_window_seconds": self.approval_window_seconds,
            "next_due_at": self.next_due_at.isoformat(),
            "pending_late": self.pending_late,
            "active_run_id": self.active_run_id,
            "status": self.status.value,
            "consecutive_failures": self.consecutive_failures,
        }


@dataclass(frozen=True, slots=True)
class RunRecord:
    """Domain record matching `scheduler.runs`."""

    run_id: str
    schedule_id: str | None
    grant_id: str
    trigger_type: RunTriggerType
    slot: datetime | None
    late: bool = False
    coalesced: int = 1
    outcome: RunOutcome | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    report: dict[str, Any] | None = None

    def to_public_dict(self) -> dict[str, Any]:
        """Serialize safe API fields for a run record."""
        return {
            "run_id": self.run_id,
            "schedule_id": self.schedule_id,
            "grant_id": self.grant_id,
            "trigger_type": self.trigger_type.value,
            "slot": self.slot.isoformat() if self.slot is not None else None,
            "late": self.late,
            "coalesced": self.coalesced,
            "outcome": self.outcome.value if self.outcome is not None else None,
            "started_at": self.started_at.isoformat() if self.started_at is not None else None,
            "finished_at": self.finished_at.isoformat() if self.finished_at is not None else None,
            "report": self.report,
        }


@runtime_checkable
class ScheduleRunRepository(Protocol):
    """Async repository boundary for `scheduler.schedules` and `scheduler.runs`."""

    async def create_schedule(self, record: ScheduleRecord) -> ScheduleRecord: ...

    async def get_schedule(self, schedule_id: str) -> ScheduleRecord | None: ...

    async def list_schedules(
        self,
        *,
        grant_id: str | None = None,
        owner_sub: str | None = None,
        status: ScheduleStatus | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[ScheduleRecord]: ...

    async def list_due_schedules(self, now: datetime) -> list[ScheduleRecord]: ...

    async def list_schedules_with_active_run(
        self, *, older_than: datetime | None = None
    ) -> list[ScheduleRecord]: ...

    async def update_schedule(self, schedule_id: str, **fields: Any) -> ScheduleRecord: ...

    async def claim_schedule_run(
        self,
        *,
        schedule_id: str,
        run_record: RunRecord,
        next_due_at: datetime | None = None,
        pending_late: bool | None = None,
        allowed_statuses: Sequence[ScheduleStatus] | None = None,
    ) -> tuple[ScheduleRecord, RunRecord]: ...

    async def release_active_run(
        self, schedule_id: str, expected_run_id: str
    ) -> ScheduleRecord | None: ...

    async def end_schedules_for_grant(self, grant_id: str) -> list[ScheduleRecord]: ...

    async def create_run(self, record: RunRecord) -> RunRecord: ...

    async def get_run(self, run_id: str) -> RunRecord | None: ...

    async def list_runs(
        self,
        *,
        owner_sub: str | None = None,
        schedule_id: str | None = None,
        grant_id: str | None = None,
        limit: int | None = None,
        before: datetime | None = None,
    ) -> list[RunRecord]: ...

    async def update_run(
        self,
        run_id: str,
        *,
        outcome: RunOutcome | None = None,
        finished_at: datetime | None = None,
        report: dict[str, Any] | None = None,
    ) -> RunRecord: ...

    async def finish_run_if_unfinished(
        self,
        run_id: str,
        *,
        outcome: RunOutcome,
        finished_at: datetime,
        report: dict[str, Any] | None = None,
    ) -> RunRecord | None: ...

    async def find_active_runs_for_grant(self, grant_id: str) -> list[str]: ...

    async def prune_old_runs(
        self,
        *,
        now: datetime,
        retention_seconds: int,
    ) -> int: ...


_SCHEDULE_COLUMNS = (
    "schedule_id, grant_id, interval_seconds, approval_window_seconds, "
    "next_due_at, pending_late, active_run_id, status, consecutive_failures"
)

_RUN_COLUMNS = (
    "run_id, schedule_id, grant_id, trigger_type, slot, late, coalesced, "
    "outcome, started_at, finished_at, report"
)


def _row_to_schedule(row: Mapping[str, Any]) -> ScheduleRecord:
    return ScheduleRecord(
        schedule_id=str(row["schedule_id"]),
        grant_id=str(row["grant_id"]),
        interval_seconds=int(row["interval_seconds"]),
        approval_window_seconds=int(row["approval_window_seconds"]),
        next_due_at=row["next_due_at"],
        pending_late=bool(row["pending_late"]),
        active_run_id=row["active_run_id"],
        status=ScheduleStatus(str(row["status"])),
        consecutive_failures=int(row["consecutive_failures"]),
    )


def _parse_report(raw: Any) -> dict[str, Any] | None:
    if raw is None:
        return None
    if isinstance(raw, str):
        parsed = json.loads(raw)
        return dict(parsed) if isinstance(parsed, dict) else None
    if isinstance(raw, Mapping):
        return dict(raw)
    return None


def _row_to_run(row: Mapping[str, Any]) -> RunRecord:
    raw_outcome = row["outcome"]
    outcome = RunOutcome(str(raw_outcome)) if raw_outcome is not None else None
    return RunRecord(
        run_id=str(row["run_id"]),
        schedule_id=row["schedule_id"],
        grant_id=str(row["grant_id"]),
        trigger_type=RunTriggerType(str(row["trigger_type"])),
        slot=row["slot"],
        late=bool(row["late"]),
        coalesced=int(row["coalesced"]),
        outcome=outcome,
        started_at=row["started_at"],
        finished_at=row["finished_at"],
        report=_parse_report(row["report"]),
    )


class PostgresScheduleRunRepository:
    """Async asyncpg repository backed by `scheduler.schedules` and `scheduler.runs`."""

    def __init__(self, pool: HotSwappableAsyncpgPool) -> None:
        self._pool = pool

    async def create_schedule(self, record: ScheduleRecord) -> ScheduleRecord:
        try:
            row = await self._pool.fetchrow(
                f"INSERT INTO scheduler.schedules ({_SCHEDULE_COLUMNS}) "
                "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) "
                f"RETURNING {_SCHEDULE_COLUMNS}",
                record.schedule_id,
                record.grant_id,
                record.interval_seconds,
                record.approval_window_seconds,
                record.next_due_at,
                record.pending_late,
                record.active_run_id,
                record.status.value,
                record.consecutive_failures,
            )
        except (
            asyncpg.UniqueViolationError,
            asyncpg.ForeignKeyViolationError,
            asyncpg.CheckViolationError,
        ) as exc:
            raise ConflictError("Schedule violates uniqueness or integrity constraint") from exc
        if row is None:
            raise RuntimeError("INSERT INTO scheduler.schedules returned no row")
        return _row_to_schedule(row)

    async def get_schedule(self, schedule_id: str) -> ScheduleRecord | None:
        row = await self._pool.fetchrow(
            f"SELECT {_SCHEDULE_COLUMNS} FROM scheduler.schedules WHERE schedule_id = $1",
            schedule_id,
            idempotent=True,
        )
        return _row_to_schedule(row) if row is not None else None

    async def list_schedules(
        self,
        *,
        grant_id: str | None = None,
        owner_sub: str | None = None,
        status: ScheduleStatus | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[ScheduleRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if owner_sub is not None:
            sql = (
                "SELECT s.schedule_id, s.grant_id, s.interval_seconds, s.approval_window_seconds, "
                "s.next_due_at, s.pending_late, s.active_run_id, s.status, s.consecutive_failures "
                "FROM scheduler.schedules s "
                "JOIN scheduler.grants g ON s.grant_id = g.grant_id"
            )
            params.append(owner_sub)
            clauses.append(f"g.owner_sub = ${len(params)}")
            prefix = "s."
        else:
            sql = f"SELECT {_SCHEDULE_COLUMNS} FROM scheduler.schedules"
            prefix = ""
        if grant_id is not None:
            params.append(grant_id)
            clauses.append(f"{prefix}grant_id = ${len(params)}")
        if status is not None:
            params.append(status.value)
            clauses.append(f"{prefix}status = ${len(params)}")
        if clauses:
            sql = f"{sql} WHERE {' AND '.join(clauses)}"
        sql = f"{sql} ORDER BY {prefix}next_due_at ASC"
        if limit is not None:
            params.append(limit)
            sql = f"{sql} LIMIT ${len(params)}"
        if offset > 0:
            params.append(offset)
            sql = f"{sql} OFFSET ${len(params)}"
        rows = await self._pool.fetch(sql, *params, idempotent=True)
        return [_row_to_schedule(r) for r in rows]

    async def list_due_schedules(self, now: datetime) -> list[ScheduleRecord]:
        rows = await self._pool.fetch(
            f"SELECT {_SCHEDULE_COLUMNS} FROM scheduler.schedules "
            "WHERE status = $1 "
            "AND (next_due_at <= $2 OR (pending_late IS TRUE AND active_run_id IS NULL)) "
            "ORDER BY next_due_at ASC",
            ScheduleStatus.ACTIVE.value,
            now,
            idempotent=True,
        )
        return [_row_to_schedule(r) for r in rows]

    async def list_schedules_with_active_run(
        self, *, older_than: datetime | None = None
    ) -> list[ScheduleRecord]:
        if older_than is None:
            rows = await self._pool.fetch(
                f"SELECT {_SCHEDULE_COLUMNS} FROM scheduler.schedules "
                "WHERE active_run_id IS NOT NULL "
                "ORDER BY next_due_at ASC",
                idempotent=True,
            )
        else:
            rows = await self._pool.fetch(
                "SELECT s.schedule_id, s.grant_id, s.interval_seconds, s.approval_window_seconds, "
                "s.next_due_at, s.pending_late, s.active_run_id, s.status, s.consecutive_failures "
                "FROM scheduler.schedules s "
                "LEFT JOIN scheduler.runs r ON r.run_id = s.active_run_id "
                "WHERE s.active_run_id IS NOT NULL "
                "AND (r.run_id IS NULL OR r.finished_at IS NOT NULL OR r.started_at IS NULL OR r.started_at <= $1) "
                "ORDER BY s.next_due_at ASC",
                older_than,
                idempotent=True,
            )
        return [_row_to_schedule(r) for r in rows]

    async def update_schedule(self, schedule_id: str, **fields: Any) -> ScheduleRecord:
        invalid = set(fields) - _UPDATABLE_SCHEDULE_FIELDS
        if invalid:
            raise ValueError(f"Unsupported schedule update fields: {sorted(invalid)}")
        if not fields:
            existing = await self.get_schedule(schedule_id)
            if existing is None:
                raise NotFoundError(f"Schedule {schedule_id!r} not found")
            return existing
        set_parts: list[str] = []
        params: list[Any] = [schedule_id]
        for k, v in fields.items():
            params.append(v.value if isinstance(v, ScheduleStatus) else v)
            set_parts.append(f"{k} = ${len(params)}")
        row = await self._pool.fetchrow(
            f"UPDATE scheduler.schedules SET {', '.join(set_parts)} "
            f"WHERE schedule_id = $1 RETURNING {_SCHEDULE_COLUMNS}",
            *params,
        )
        if row is None:
            raise NotFoundError(f"Schedule {schedule_id!r} not found")
        return _row_to_schedule(row)

    async def claim_schedule_run(
        self,
        *,
        schedule_id: str,
        run_record: RunRecord,
        next_due_at: datetime | None = None,
        pending_late: bool | None = None,
        allowed_statuses: Sequence[ScheduleStatus] | None = None,
    ) -> tuple[ScheduleRecord, RunRecord]:
        encoded_report = json.dumps(run_record.report) if run_record.report is not None else None

        async def _claim(conn: asyncpg.Connection) -> tuple[ScheduleRecord, RunRecord]:
            set_parts = ["active_run_id = $2"]
            params: list[Any] = [schedule_id, run_record.run_id]
            if next_due_at is not None:
                params.append(next_due_at)
                set_parts.append(f"next_due_at = ${len(params)}")
            if pending_late is not None:
                params.append(pending_late)
                set_parts.append(f"pending_late = ${len(params)}")

            where_parts = ["schedule_id = $1", "active_run_id IS NULL"]
            if allowed_statuses is not None:
                params.append([s.value for s in allowed_statuses])
                where_parts.append(f"status = ANY(${len(params)}::text[])")

            sched_row = await conn.fetchrow(
                f"UPDATE scheduler.schedules SET {', '.join(set_parts)} "
                f"WHERE {' AND '.join(where_parts)} "
                f"RETURNING {_SCHEDULE_COLUMNS}",
                *params,
            )
            if sched_row is None:
                current = await conn.fetchrow(
                    "SELECT status, active_run_id FROM scheduler.schedules WHERE schedule_id = $1",
                    schedule_id,
                )
                if current is None:
                    raise NotFoundError(f"Schedule {schedule_id!r} not found")
                if current["active_run_id"] is not None:
                    raise ConflictError(
                        "Schedule already has an active run",
                        details={"active_run_id": str(current["active_run_id"])},
                    )
                raise ConflictError(f"Cannot run schedule with status={current['status']}")

            try:
                run_row = await conn.fetchrow(
                    f"INSERT INTO scheduler.runs ({_RUN_COLUMNS}) "
                    "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb) "
                    f"RETURNING {_RUN_COLUMNS}",
                    run_record.run_id,
                    run_record.schedule_id,
                    run_record.grant_id,
                    run_record.trigger_type.value,
                    run_record.slot,
                    run_record.late,
                    run_record.coalesced,
                    run_record.outcome.value if run_record.outcome is not None else None,
                    run_record.started_at,
                    run_record.finished_at,
                    encoded_report,
                )
            except (
                asyncpg.UniqueViolationError,
                asyncpg.ForeignKeyViolationError,
                asyncpg.CheckViolationError,
            ) as exc:
                raise ConflictError("Run violates uniqueness or integrity constraint") from exc
            if run_row is None:
                raise RuntimeError("INSERT INTO scheduler.runs returned no row")
            return _row_to_schedule(sched_row), _row_to_run(run_row)

        return await self._pool.run_in_transaction(_claim)

    async def release_active_run(
        self, schedule_id: str, expected_run_id: str
    ) -> ScheduleRecord | None:
        row = await self._pool.fetchrow(
            "UPDATE scheduler.schedules SET active_run_id = NULL "
            f"WHERE schedule_id = $1 AND active_run_id = $2 RETURNING {_SCHEDULE_COLUMNS}",
            schedule_id,
            expected_run_id,
        )
        return _row_to_schedule(row) if row is not None else None

    async def end_schedules_for_grant(self, grant_id: str) -> list[ScheduleRecord]:
        rows = await self._pool.fetch(
            "UPDATE scheduler.schedules "
            "SET status = $2, pending_late = FALSE, active_run_id = NULL "
            "WHERE grant_id = $1 AND status != $2 "
            f"RETURNING {_SCHEDULE_COLUMNS}",
            grant_id,
            ScheduleStatus.ENDED.value,
        )
        return [_row_to_schedule(r) for r in rows]

    async def create_run(self, record: RunRecord) -> RunRecord:
        encoded_report = json.dumps(record.report) if record.report is not None else None
        try:
            row = await self._pool.fetchrow(
                f"INSERT INTO scheduler.runs ({_RUN_COLUMNS}) "
                "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb) "
                f"RETURNING {_RUN_COLUMNS}",
                record.run_id,
                record.schedule_id,
                record.grant_id,
                record.trigger_type.value,
                record.slot,
                record.late,
                record.coalesced,
                record.outcome.value if record.outcome is not None else None,
                record.started_at,
                record.finished_at,
                encoded_report,
            )
        except (
            asyncpg.UniqueViolationError,
            asyncpg.ForeignKeyViolationError,
            asyncpg.CheckViolationError,
        ) as exc:
            raise ConflictError("Run violates uniqueness or integrity constraint") from exc
        if row is None:
            raise RuntimeError("INSERT INTO scheduler.runs returned no row")
        return _row_to_run(row)

    async def get_run(self, run_id: str) -> RunRecord | None:
        row = await self._pool.fetchrow(
            f"SELECT {_RUN_COLUMNS} FROM scheduler.runs WHERE run_id = $1",
            run_id,
            idempotent=True,
        )
        return _row_to_run(row) if row is not None else None

    async def list_runs(
        self,
        *,
        owner_sub: str | None = None,
        schedule_id: str | None = None,
        grant_id: str | None = None,
        limit: int | None = None,
        before: datetime | None = None,
    ) -> list[RunRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if owner_sub is not None:
            sql = (
                "SELECT r.run_id, r.schedule_id, r.grant_id, r.trigger_type, r.slot, r.late, "
                "r.coalesced, r.outcome, r.started_at, r.finished_at, r.report "
                "FROM scheduler.runs r "
                "JOIN scheduler.grants g ON r.grant_id = g.grant_id"
            )
            params.append(owner_sub)
            clauses.append(f"g.owner_sub = ${len(params)}")
            prefix = "r."
        else:
            sql = f"SELECT {_RUN_COLUMNS} FROM scheduler.runs"
            prefix = ""
        if schedule_id is not None:
            params.append(schedule_id)
            clauses.append(f"{prefix}schedule_id = ${len(params)}")
        if grant_id is not None:
            params.append(grant_id)
            clauses.append(f"{prefix}grant_id = ${len(params)}")
        if before is not None:
            params.append(before)
            clauses.append(f"COALESCE({prefix}started_at, {prefix}slot) < ${len(params)}")
        if clauses:
            sql = f"{sql} WHERE {' AND '.join(clauses)}"
        sql = f"{sql} ORDER BY {prefix}started_at DESC NULLS LAST"
        if limit is not None:
            params.append(limit)
            sql = f"{sql} LIMIT ${len(params)}"
        rows = await self._pool.fetch(sql, *params, idempotent=True)
        return [_row_to_run(r) for r in rows]

    async def update_run(
        self,
        run_id: str,
        *,
        outcome: RunOutcome | None = None,
        finished_at: datetime | None = None,
        report: dict[str, Any] | None = None,
    ) -> RunRecord:
        set_parts: list[str] = []
        params: list[Any] = [run_id]
        if outcome is not None:
            params.append(outcome.value)
            set_parts.append(f"outcome = ${len(params)}")
        if finished_at is not None:
            params.append(finished_at)
            set_parts.append(f"finished_at = ${len(params)}")
        if report is not None:
            params.append(json.dumps(report))
            set_parts.append(f"report = ${len(params)}::jsonb")
        if not set_parts:
            existing = await self.get_run(run_id)
            if existing is None:
                raise NotFoundError(f"Run {run_id!r} not found")
            return existing
        row = await self._pool.fetchrow(
            f"UPDATE scheduler.runs SET {', '.join(set_parts)} "
            f"WHERE run_id = $1 RETURNING {_RUN_COLUMNS}",
            *params,
        )
        if row is None:
            raise NotFoundError(f"Run {run_id!r} not found")
        return _row_to_run(row)

    async def finish_run_if_unfinished(
        self,
        run_id: str,
        *,
        outcome: RunOutcome,
        finished_at: datetime,
        report: dict[str, Any] | None = None,
    ) -> RunRecord | None:
        encoded_report = json.dumps(report) if report is not None else None
        row = await self._pool.fetchrow(
            "UPDATE scheduler.runs "
            "SET outcome = $2, finished_at = $3, report = $4::jsonb "
            f"WHERE run_id = $1 AND finished_at IS NULL RETURNING {_RUN_COLUMNS}",
            run_id,
            outcome.value,
            finished_at,
            encoded_report,
        )
        return _row_to_run(row) if row is not None else None

    async def find_active_runs_for_grant(self, grant_id: str) -> list[str]:
        active: list[str] = []
        seen: set[str] = set()
        sched_rows = await self._pool.fetch(
            "SELECT active_run_id FROM scheduler.schedules "
            "WHERE grant_id = $1 AND active_run_id IS NOT NULL",
            grant_id,
            idempotent=True,
        )
        for row in sched_rows:
            rid = row["active_run_id"]
            if rid is not None and str(rid) not in seen:
                seen.add(str(rid))
                active.append(str(rid))
        run_rows = await self._pool.fetch(
            "SELECT run_id FROM scheduler.runs "
            "WHERE grant_id = $1 AND finished_at IS NULL",
            grant_id,
            idempotent=True,
        )
        for row in run_rows:
            rid = str(row["run_id"])
            if rid not in seen:
                seen.add(rid)
                active.append(rid)
        return active

    async def prune_old_runs(
        self,
        *,
        now: datetime,
        retention_seconds: int,
    ) -> int:
        cutoff = now - timedelta(seconds=retention_seconds)
        result = await self._pool.execute(
            "DELETE FROM scheduler.runs "
            "WHERE finished_at IS NOT NULL AND finished_at < $1",
            cutoff,
            idempotent=True,
        )
        parts = str(result).split()
        if len(parts) == 2 and parts[0] == "DELETE" and parts[1].isdigit():
            return int(parts[1])
        return 0
