"""Single source of truth for terminal run finalization and safe launch compensation."""

from __future__ import annotations

import logging
from typing import Any, Protocol

from src.agent_scheduler.schedule_repository import (
    RunOutcome,
    RunRecord,
    ScheduleRunRepository,
    ScheduleStatus,
)
from src.shared.config import AppConfig
from src.shared.errors import NotFoundError
from src.shared.ports import ClockPort

log = logging.getLogger(__name__)

TERMINAL_DBOS_STATUSES = frozenset(
    {"SUCCESS", "ERROR", "CANCELLED", "MAX_RECOVERY_ATTEMPTS_EXCEEDED"}
)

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


def assert_no_token_material(value: Any, path: str = "report") -> None:
    """Reject report payloads that contain token or secret field names."""
    if isinstance(value, dict):
        for k, v in value.items():
            key_lower = str(k).lower()
            if key_lower in _FORBIDDEN_REPORT_KEYS:
                raise ValueError(f"Run report must not contain token material key {path}.{k}")
            assert_no_token_material(v, f"{path}.{k}")
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            assert_no_token_material(item, f"{path}[{idx}]")


class WorkflowStatusReader(Protocol):
    """Async port returning the DBOS workflow status string, or None if not found."""

    async def __call__(self, workflow_id: str) -> str | None: ...


class RunFinalizer:
    """Conditionally finalizes runs, clears `active_run_id`, and applies failure-pause policy."""

    def __init__(
        self,
        *,
        cfg: AppConfig,
        repo: ScheduleRunRepository,
        clock: ClockPort,
        workflow_status_reader: WorkflowStatusReader | None = None,
    ) -> None:
        self._cfg = cfg
        self._repo = repo
        self._clock = clock
        self._workflow_status_reader = workflow_status_reader

    async def record_run_finished(
        self,
        run_id: str,
        outcome: RunOutcome,
        report: dict[str, Any] | None = None,
    ) -> RunRecord:
        """Persist terminal run outcome once (`finished_at IS NULL`), release slot, update failures."""
        assert_no_token_material(report)
        existing = await self._repo.get_run(run_id)
        if existing is None:
            raise NotFoundError(f"Run {run_id!r} not found")

        finished_at = self._clock.now()
        updated_run = await self._repo.finish_run_if_unfinished(
            run_id,
            outcome=outcome,
            finished_at=finished_at,
            report=report,
        )
        if updated_run is None:
            if existing.schedule_id is not None:
                await self._repo.release_active_run(existing.schedule_id, run_id)
            refreshed = await self._repo.get_run(run_id)
            return refreshed if refreshed is not None else existing

        if existing.schedule_id is not None:
            await self._repo.release_active_run(existing.schedule_id, run_id)
            schedule = await self._repo.get_schedule(existing.schedule_id)
            if schedule is not None:
                updates: dict[str, Any] = {}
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

    async def compensate_launch_failure(self, run_id: str, exc: BaseException) -> bool:
        """Mark run FAILED and free its slot ONLY if DBOS has not persisted the workflow."""
        if self._workflow_status_reader is not None:
            try:
                wf_status = await self._workflow_status_reader(run_id)
            except Exception:
                log.warning(
                    "Skipping launch compensation for run %s: DBOS status check failed; leaving to reconciler",
                    run_id,
                    exc_info=True,
                )
                return False
            if wf_status is not None:
                log.warning(
                    "Skipping launch compensation for run %s: workflow already exists with status=%s",
                    run_id,
                    wf_status,
                )
                return False
        await self.record_run_finished(
            run_id,
            RunOutcome.FAILED,
            {
                "error_code": "RUN_LAUNCH_FAILED",
                "message": str(exc)[:300],
            },
        )
        return True
