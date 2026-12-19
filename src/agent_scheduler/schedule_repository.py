"""Schedule and run persistence layer (`scheduler.schedules`, `scheduler.runs`)."""

from __future__ import annotations

import threading
from dataclasses import dataclass, replace
from datetime import datetime
from enum import Enum
from typing import Any, Protocol, runtime_checkable

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from src.agent_scheduler.repository import _GRANTS_TABLE, GrantRepository
from src.shared.errors import ConflictError, NotFoundError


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
    """Repository boundary for `scheduler.schedules` and `scheduler.runs`."""

    def create_schedule(self, record: ScheduleRecord) -> ScheduleRecord: ...

    def get_schedule(self, schedule_id: str) -> ScheduleRecord | None: ...

    def list_schedules(
        self,
        *,
        grant_id: str | None = None,
        owner_sub: str | None = None,
        status: ScheduleStatus | None = None,
    ) -> list[ScheduleRecord]: ...

    def list_due_schedules(self, now: datetime) -> list[ScheduleRecord]: ...

    def update_schedule(self, schedule_id: str, **fields: Any) -> ScheduleRecord: ...

    def end_schedules_for_grant(self, grant_id: str) -> list[ScheduleRecord]: ...

    def create_run(self, record: RunRecord) -> RunRecord: ...

    def get_run(self, run_id: str) -> RunRecord | None: ...

    def list_runs(
        self,
        *,
        owner_sub: str | None = None,
        schedule_id: str | None = None,
        grant_id: str | None = None,
    ) -> list[RunRecord]: ...

    def update_run(
        self,
        run_id: str,
        *,
        outcome: RunOutcome | None = None,
        finished_at: datetime | None = None,
        report: dict[str, Any] | None = None,
    ) -> RunRecord: ...

    def find_active_runs_for_grant(self, grant_id: str) -> list[str]: ...


class InMemoryScheduleRunRepository:
    """Thread-safe in-memory ScheduleRunRepository for unit tests."""

    def __init__(self, grant_repo: GrantRepository | None = None) -> None:
        self._lock = threading.Lock()
        self._grant_repo = grant_repo
        self._schedules: dict[str, ScheduleRecord] = {}
        self._runs: dict[str, RunRecord] = {}

    def _owner_grant_ids(self, owner_sub: str) -> set[str]:
        if self._grant_repo is None:
            return set()
        return {g.grant_id for g in self._grant_repo.list_for_owner(owner_sub)}

    def create_schedule(self, record: ScheduleRecord) -> ScheduleRecord:
        if record.interval_seconds < 1:
            raise ValueError("interval_seconds must be >= 1")
        if record.approval_window_seconds < 1:
            raise ValueError("approval_window_seconds must be >= 1")
        with self._lock:
            if record.schedule_id in self._schedules:
                raise ConflictError(f"Schedule {record.schedule_id!r} already exists")
            self._schedules[record.schedule_id] = record
            return record

    def get_schedule(self, schedule_id: str) -> ScheduleRecord | None:
        with self._lock:
            return self._schedules.get(schedule_id)

    def list_schedules(
        self,
        *,
        grant_id: str | None = None,
        owner_sub: str | None = None,
        status: ScheduleStatus | None = None,
    ) -> list[ScheduleRecord]:
        allowed_grants = self._owner_grant_ids(owner_sub) if owner_sub is not None else None
        with self._lock:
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
        return sorted(result, key=lambda r: r.next_due_at)

    def list_due_schedules(self, now: datetime) -> list[ScheduleRecord]:
        with self._lock:
            return sorted(
                (
                    s
                    for s in self._schedules.values()
                    if s.status == ScheduleStatus.ACTIVE
                    and (s.next_due_at <= now or (s.pending_late and s.active_run_id is None))
                ),
                key=lambda r: r.next_due_at,
            )

    def update_schedule(self, schedule_id: str, **fields: Any) -> ScheduleRecord:
        invalid = set(fields) - _UPDATABLE_SCHEDULE_FIELDS
        if invalid:
            raise ValueError(f"Unsupported schedule update fields: {sorted(invalid)}")
        with self._lock:
            existing = self._schedules.get(schedule_id)
            if existing is None:
                raise NotFoundError(f"Schedule {schedule_id!r} not found")
            updated = replace(existing, **fields)
            self._schedules[schedule_id] = updated
            return updated

    def end_schedules_for_grant(self, grant_id: str) -> list[ScheduleRecord]:
        ended: list[ScheduleRecord] = []
        with self._lock:
            for schedule_id, existing in list(self._schedules.items()):
                if existing.grant_id == grant_id and existing.status != ScheduleStatus.ENDED:
                    updated = replace(
                        existing,
                        status=ScheduleStatus.ENDED,
                        pending_late=False,
                    )
                    self._schedules[schedule_id] = updated
                    ended.append(updated)
        return ended

    def create_run(self, record: RunRecord) -> RunRecord:
        with self._lock:
            if record.run_id in self._runs:
                raise ConflictError(f"Run {record.run_id!r} already exists")
            self._runs[record.run_id] = record
            return record

    def get_run(self, run_id: str) -> RunRecord | None:
        with self._lock:
            return self._runs.get(run_id)

    def list_runs(
        self,
        *,
        owner_sub: str | None = None,
        schedule_id: str | None = None,
        grant_id: str | None = None,
    ) -> list[RunRecord]:
        allowed_grants = self._owner_grant_ids(owner_sub) if owner_sub is not None else None
        with self._lock:
            items = list(self._runs.values())
        result: list[RunRecord] = []
        for r in items:
            if schedule_id is not None and r.schedule_id != schedule_id:
                continue
            if grant_id is not None and r.grant_id != grant_id:
                continue
            if allowed_grants is not None and r.grant_id not in allowed_grants:
                continue
            result.append(r)
        return sorted(
            result,
            key=lambda r: r.started_at or r.slot or datetime.min,
            reverse=True,
        )

    def update_run(
        self,
        run_id: str,
        *,
        outcome: RunOutcome | None = None,
        finished_at: datetime | None = None,
        report: dict[str, Any] | None = None,
    ) -> RunRecord:
        with self._lock:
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

    def find_active_runs_for_grant(self, grant_id: str) -> list[str]:
        active: list[str] = []
        seen: set[str] = set()
        with self._lock:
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


_METADATA = sa.MetaData(schema="scheduler")

_SCHEDULES_TABLE = sa.Table(
    "schedules",
    _METADATA,
    sa.Column("schedule_id", sa.Text(), primary_key=True),
    sa.Column("grant_id", sa.Text(), nullable=False),
    sa.Column("interval_seconds", sa.Integer(), nullable=False),
    sa.Column("approval_window_seconds", sa.Integer(), nullable=False),
    sa.Column("next_due_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("pending_late", sa.Boolean(), nullable=False),
    sa.Column("active_run_id", sa.Text(), nullable=True),
    sa.Column("status", sa.Text(), nullable=False),
    sa.Column("consecutive_failures", sa.Integer(), nullable=False),
)

_RUNS_TABLE = sa.Table(
    "runs",
    _METADATA,
    sa.Column("run_id", sa.Text(), primary_key=True),
    sa.Column("schedule_id", sa.Text(), nullable=True),
    sa.Column("grant_id", sa.Text(), nullable=False),
    sa.Column("trigger_type", sa.Text(), nullable=False),
    sa.Column("slot", sa.DateTime(timezone=True), nullable=True),
    sa.Column("late", sa.Boolean(), nullable=False),
    sa.Column("coalesced", sa.Integer(), nullable=False),
    sa.Column("outcome", sa.Text(), nullable=False),
    sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
    sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
    sa.Column("report", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
)


def _row_to_schedule(row: sa.RowMapping) -> ScheduleRecord:
    return ScheduleRecord(
        schedule_id=row["schedule_id"],
        grant_id=row["grant_id"],
        interval_seconds=row["interval_seconds"],
        approval_window_seconds=row["approval_window_seconds"],
        next_due_at=row["next_due_at"],
        pending_late=bool(row["pending_late"]),
        active_run_id=row["active_run_id"],
        status=ScheduleStatus(row["status"]),
        consecutive_failures=row["consecutive_failures"],
    )


def _row_to_run(row: sa.RowMapping) -> RunRecord:
    finished_at = row["finished_at"]
    outcome = RunOutcome(row["outcome"]) if finished_at is not None else None
    return RunRecord(
        run_id=row["run_id"],
        schedule_id=row["schedule_id"],
        grant_id=row["grant_id"],
        trigger_type=RunTriggerType(row["trigger_type"]),
        slot=row["slot"],
        late=bool(row["late"]),
        coalesced=row["coalesced"],
        outcome=outcome,
        started_at=row["started_at"],
        finished_at=finished_at,
        report=row["report"],
    )


class PostgresScheduleRunRepository:
    """SQLAlchemy Core repository backed by `scheduler.schedules` and `scheduler.runs`."""

    def __init__(self, engine: sa.Engine) -> None:
        self._engine = engine

    def create_schedule(self, record: ScheduleRecord) -> ScheduleRecord:
        stmt = (
            sa.insert(_SCHEDULES_TABLE)
            .values(
                schedule_id=record.schedule_id,
                grant_id=record.grant_id,
                interval_seconds=record.interval_seconds,
                approval_window_seconds=record.approval_window_seconds,
                next_due_at=record.next_due_at,
                pending_late=record.pending_late,
                active_run_id=record.active_run_id,
                status=record.status.value,
                consecutive_failures=record.consecutive_failures,
            )
            .returning(*_SCHEDULES_TABLE.c)
        )
        try:
            with self._engine.begin() as conn:
                row = conn.execute(stmt).mappings().one()
        except sa.exc.IntegrityError as exc:
            raise ConflictError("Schedule violates uniqueness or integrity constraint") from exc
        return _row_to_schedule(row)

    def get_schedule(self, schedule_id: str) -> ScheduleRecord | None:
        stmt = sa.select(_SCHEDULES_TABLE).where(
            _SCHEDULES_TABLE.c.schedule_id == schedule_id
        )
        with self._engine.connect() as conn:
            row = conn.execute(stmt).mappings().one_or_none()
        return _row_to_schedule(row) if row is not None else None

    def list_schedules(
        self,
        *,
        grant_id: str | None = None,
        owner_sub: str | None = None,
        status: ScheduleStatus | None = None,
    ) -> list[ScheduleRecord]:
        if owner_sub is not None:
            stmt = sa.select(_SCHEDULES_TABLE).select_from(
                _SCHEDULES_TABLE.join(
                    _GRANTS_TABLE,
                    _SCHEDULES_TABLE.c.grant_id == _GRANTS_TABLE.c.grant_id,
                )
            ).where(_GRANTS_TABLE.c.owner_sub == owner_sub)
        else:
            stmt = sa.select(_SCHEDULES_TABLE)
        if grant_id is not None:
            stmt = stmt.where(_SCHEDULES_TABLE.c.grant_id == grant_id)
        if status is not None:
            stmt = stmt.where(_SCHEDULES_TABLE.c.status == status.value)
        stmt = stmt.order_by(_SCHEDULES_TABLE.c.next_due_at.asc())
        with self._engine.connect() as conn:
            rows = conn.execute(stmt).mappings().all()
        return [_row_to_schedule(r) for r in rows]

    def list_due_schedules(self, now: datetime) -> list[ScheduleRecord]:
        stmt = (
            sa.select(_SCHEDULES_TABLE)
            .where(
                _SCHEDULES_TABLE.c.status == ScheduleStatus.ACTIVE.value,
                sa.or_(
                    _SCHEDULES_TABLE.c.next_due_at <= now,
                    sa.and_(
                        _SCHEDULES_TABLE.c.pending_late.is_(True),
                        _SCHEDULES_TABLE.c.active_run_id.is_(None),
                    ),
                ),
            )
            .order_by(_SCHEDULES_TABLE.c.next_due_at.asc())
        )
        with self._engine.connect() as conn:
            rows = conn.execute(stmt).mappings().all()
        return [_row_to_schedule(r) for r in rows]

    def update_schedule(self, schedule_id: str, **fields: Any) -> ScheduleRecord:
        invalid = set(fields) - _UPDATABLE_SCHEDULE_FIELDS
        if invalid:
            raise ValueError(f"Unsupported schedule update fields: {sorted(invalid)}")
        values = {
            k: (v.value if isinstance(v, ScheduleStatus) else v)
            for k, v in fields.items()
        }
        stmt = (
            sa.update(_SCHEDULES_TABLE)
            .where(_SCHEDULES_TABLE.c.schedule_id == schedule_id)
            .values(**values)
            .returning(*_SCHEDULES_TABLE.c)
        )
        with self._engine.begin() as conn:
            row = conn.execute(stmt).mappings().one_or_none()
        if row is None:
            raise NotFoundError(f"Schedule {schedule_id!r} not found")
        return _row_to_schedule(row)

    def end_schedules_for_grant(self, grant_id: str) -> list[ScheduleRecord]:
        stmt = (
            sa.update(_SCHEDULES_TABLE)
            .where(
                _SCHEDULES_TABLE.c.grant_id == grant_id,
                _SCHEDULES_TABLE.c.status != ScheduleStatus.ENDED.value,
            )
            .values(status=ScheduleStatus.ENDED.value, pending_late=False)
            .returning(*_SCHEDULES_TABLE.c)
        )
        with self._engine.begin() as conn:
            rows = conn.execute(stmt).mappings().all()
        return [_row_to_schedule(r) for r in rows]

    def create_run(self, record: RunRecord) -> RunRecord:
        # Match migration CHECK (coalesced >= 1) and NOT NULL outcome on in-flight rows.
        db_outcome = (
            record.outcome.value
            if record.outcome is not None
            else RunOutcome.EXECUTED.value
        )
        stmt = (
            sa.insert(_RUNS_TABLE)
            .values(
                run_id=record.run_id,
                schedule_id=record.schedule_id,
                grant_id=record.grant_id,
                trigger_type=record.trigger_type.value,
                slot=record.slot,
                late=record.late,
                coalesced=max(1, record.coalesced),
                outcome=db_outcome,
                started_at=record.started_at,
                finished_at=record.finished_at,
                report=record.report,
            )
            .returning(*_RUNS_TABLE.c)
        )
        try:
            with self._engine.begin() as conn:
                row = conn.execute(stmt).mappings().one()
        except sa.exc.IntegrityError as exc:
            raise ConflictError("Run violates uniqueness or integrity constraint") from exc
        return _row_to_run(row)

    def get_run(self, run_id: str) -> RunRecord | None:
        stmt = sa.select(_RUNS_TABLE).where(_RUNS_TABLE.c.run_id == run_id)
        with self._engine.connect() as conn:
            row = conn.execute(stmt).mappings().one_or_none()
        return _row_to_run(row) if row is not None else None

    def list_runs(
        self,
        *,
        owner_sub: str | None = None,
        schedule_id: str | None = None,
        grant_id: str | None = None,
    ) -> list[RunRecord]:
        if owner_sub is not None:
            stmt = sa.select(_RUNS_TABLE).select_from(
                _RUNS_TABLE.join(
                    _GRANTS_TABLE,
                    _RUNS_TABLE.c.grant_id == _GRANTS_TABLE.c.grant_id,
                )
            ).where(_GRANTS_TABLE.c.owner_sub == owner_sub)
        else:
            stmt = sa.select(_RUNS_TABLE)
        if schedule_id is not None:
            stmt = stmt.where(_RUNS_TABLE.c.schedule_id == schedule_id)
        if grant_id is not None:
            stmt = stmt.where(_RUNS_TABLE.c.grant_id == grant_id)
        stmt = stmt.order_by(_RUNS_TABLE.c.started_at.desc().nulls_last())
        with self._engine.connect() as conn:
            rows = conn.execute(stmt).mappings().all()
        return [_row_to_run(r) for r in rows]

    def update_run(
        self,
        run_id: str,
        *,
        outcome: RunOutcome | None = None,
        finished_at: datetime | None = None,
        report: dict[str, Any] | None = None,
    ) -> RunRecord:
        values: dict[str, Any] = {}
        if outcome is not None:
            values["outcome"] = outcome.value
        if finished_at is not None:
            values["finished_at"] = finished_at
        if report is not None:
            values["report"] = report
        if not values:
            existing = self.get_run(run_id)
            if existing is None:
                raise NotFoundError(f"Run {run_id!r} not found")
            return existing
        stmt = (
            sa.update(_RUNS_TABLE)
            .where(_RUNS_TABLE.c.run_id == run_id)
            .values(**values)
            .returning(*_RUNS_TABLE.c)
        )
        with self._engine.begin() as conn:
            row = conn.execute(stmt).mappings().one_or_none()
        if row is None:
            raise NotFoundError(f"Run {run_id!r} not found")
        return _row_to_run(row)

    def find_active_runs_for_grant(self, grant_id: str) -> list[str]:
        active: list[str] = []
        seen: set[str] = set()
        sched_stmt = sa.select(_SCHEDULES_TABLE.c.active_run_id).where(
            _SCHEDULES_TABLE.c.grant_id == grant_id,
            _SCHEDULES_TABLE.c.active_run_id.is_not(None),
        )
        run_stmt = sa.select(_RUNS_TABLE.c.run_id).where(
            _RUNS_TABLE.c.grant_id == grant_id,
            _RUNS_TABLE.c.finished_at.is_(None),
        )
        with self._engine.connect() as conn:
            for (run_id,) in conn.execute(sched_stmt).all():
                if run_id is not None and run_id not in seen:
                    seen.add(run_id)
                    active.append(run_id)
            for (run_id,) in conn.execute(run_stmt).all():
                if run_id not in seen:
                    seen.add(run_id)
                    active.append(run_id)
        return active
