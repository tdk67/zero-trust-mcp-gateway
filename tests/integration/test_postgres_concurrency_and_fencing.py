"""Live PostgreSQL integration tests for atomic slot claiming and fenced idempotency reclaim."""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from src.agent_scheduler.repository import (
    GrantRecord,
    GrantStatus,
    PostgresGrantRepository,
)
from src.agent_scheduler.schedule_repository import (
    PostgresScheduleRunRepository,
    RunRecord,
    RunTriggerType,
    ScheduleRecord,
    ScheduleStatus,
)
from src.shared.config import AppConfig
from src.shared.db_pool import HotSwappableAsyncpgPool
from src.shared.errors import ConflictError
from src.shared.openbao_client import OpenBaoClient
from src.tickets_api.idempotency import compute_request_sha256
from src.tickets_api.repository import PostgresTicketRepository
from tests.support.clocks import FrozenClock

pytestmark = pytest.mark.integration


def test_live_postgres_claim_schedule_run_mutual_exclusion(app_cfg: AppConfig) -> None:
    """5 concurrent Postgres claim_schedule_run calls yield 1 winner and 4 ConflictErrors."""
    approle_path = Path(app_cfg.openbao.secrets_dir) / "approle.json"
    sched_role = app_cfg.openbao.db_roles.scheduler
    suffix = uuid.uuid4().hex[:10]
    grant_id = f"gr-pg-race-{suffix}"
    schedule_id = f"sch-pg-race-{suffix}"
    now = datetime.now(tz=UTC)

    async def _run() -> None:
        async with OpenBaoClient.from_config(app_cfg) as bao:
            await bao.startup_from_file(approle_path, start_background_tasks=False)
            pool = HotSwappableAsyncpgPool.from_config(
                app_cfg,
                database=app_cfg.services.postgres.databases.scheduler,
                lease_refresher=lambda: bao.get_db_credentials(sched_role),
            )
            bao.set_db_lease_change_callback(pool.swap_lease, role=sched_role)
            await bao.get_db_credentials(sched_role)
            grant_repo = PostgresGrantRepository(pool)
            sched_repo = PostgresScheduleRunRepository(pool)
            try:
                await grant_repo.create_grant(
                    GrantRecord(
                        grant_id=grant_id,
                        owner_sub="diana-sub",
                        action="triage_new_open_tickets",
                        scopes=("tickets:read_all", "tickets:triage"),
                        offline_sid=f"sid-{suffix}",
                        refresh_token_ciphertext="enc:test",
                        status=GrantStatus.ACTIVE,
                        created_at=now,
                        expires_at=now + timedelta(hours=1),
                    )
                )
                await sched_repo.create_schedule(
                    ScheduleRecord(
                        schedule_id=schedule_id,
                        grant_id=grant_id,
                        interval_seconds=60,
                        approval_window_seconds=900,
                        next_due_at=now,
                        status=ScheduleStatus.ACTIVE,
                    )
                )

                async def _attempt(idx: int) -> str:
                    rec = RunRecord(
                        run_id=f"{schedule_id}:race:{idx}",
                        schedule_id=schedule_id,
                        grant_id=grant_id,
                        trigger_type=RunTriggerType.RUN_NOW,
                        slot=now,
                        coalesced=0,
                        started_at=now,
                    )
                    _, created = await sched_repo.claim_schedule_run(
                        schedule_id=schedule_id,
                        run_record=rec,
                        allowed_statuses=(ScheduleStatus.ACTIVE,),
                    )
                    return created.run_id

                results = await asyncio.gather(
                    *[_attempt(i) for i in range(5)],
                    return_exceptions=True,
                )
                winners = [r for r in results if isinstance(r, str)]
                conflicts = [r for r in results if isinstance(r, ConflictError)]
                assert len(winners) == 1, f"Expected 1 winner, got {results!r}"
                assert len(conflicts) == 4, f"Expected 4 conflicts, got {results!r}"

                # Partial unique index uq_runs_one_inflight_per_schedule rejects direct 2nd insert.
                with pytest.raises(ConflictError):
                    await sched_repo.create_run(
                        RunRecord(
                            run_id=f"{schedule_id}:direct-dup",
                            schedule_id=schedule_id,
                            grant_id=grant_id,
                            trigger_type=RunTriggerType.RUN_NOW,
                            slot=now,
                            coalesced=0,
                            started_at=now,
                        )
                    )
            finally:
                await pool.execute(
                    "DELETE FROM scheduler.runs WHERE schedule_id = $1",
                    schedule_id,
                    idempotent=True,
                )
                await pool.execute(
                    "DELETE FROM scheduler.schedules WHERE schedule_id = $1",
                    schedule_id,
                    idempotent=True,
                )
                await pool.execute(
                    "DELETE FROM scheduler.grants WHERE grant_id = $1",
                    grant_id,
                    idempotent=True,
                )
                await pool.close()

    asyncio.run(_run())


def test_live_postgres_fenced_idempotency_rolls_back_stale_writer(
    app_cfg: AppConfig,
) -> None:
    """Reclaimed IN_PROGRESS key fences the slow original tx and rolls back its mutation."""
    approle_path = Path(app_cfg.openbao.secrets_dir) / "approle.json"
    tickets_role = app_cfg.openbao.db_roles.tickets_api
    suffix = uuid.uuid4().hex[:10]
    idem_key = f"pg-fence-{suffix}"
    req_hash = compute_request_sha256(
        method="POST",
        path="/api/v1/tickets",
        payload={"subject": f"Fence {suffix}", "body": "Body"},
    )
    clock = FrozenClock(datetime.now(tz=UTC))

    async def _run() -> None:
        async with OpenBaoClient.from_config(app_cfg) as bao:
            await bao.startup_from_file(approle_path, start_background_tasks=False)
            pool = HotSwappableAsyncpgPool.from_config(
                app_cfg,
                database=app_cfg.services.postgres.databases.tickets,
                lease_refresher=lambda: bao.get_db_credentials(tickets_role),
            )
            bao.set_db_lease_change_callback(pool.swap_lease, role=tickets_role)
            await bao.get_db_credentials(tickets_role)
            repo = PostgresTicketRepository(pool=pool, cfg=app_cfg, clock=clock)
            created_ids: list[str] = []
            try:
                won1, _ = await repo.reserve_idempotency_key(
                    key=idem_key,
                    principal_sub="alice-sub",
                    azp="web-app",
                    request_sha256=req_hash,
                    reservation_id="res-orig",
                    now=clock.now(),
                    retention_seconds=app_cfg.idempotency.retention_seconds,
                    in_progress_timeout_seconds=app_cfg.idempotency.in_progress_timeout_seconds,
                )
                assert won1 is True

                # Advance past lease expiry and reclaim with a retry reservation.
                clock.advance(app_cfg.idempotency.in_progress_timeout_seconds + 1)
                won2, _ = await repo.reserve_idempotency_key(
                    key=idem_key,
                    principal_sub="alice-sub",
                    azp="web-app",
                    request_sha256=req_hash,
                    reservation_id="res-retry",
                    now=clock.now(),
                    retention_seconds=app_cfg.idempotency.retention_seconds,
                    in_progress_timeout_seconds=app_cfg.idempotency.in_progress_timeout_seconds,
                )
                assert won2 is True

                retry_subject = f"FenceRetry-{suffix}"
                stale_subject = f"FenceStale-{suffix}"

                async def _create_retry() -> tuple[int, dict[str, Any]]:
                    t = await repo.create_ticket(
                        "alice-sub", "alice@support.local", retry_subject, "Retry body"
                    )
                    created_ids.append(t.ticket_id)
                    return 201, {"ticket_id": t.ticket_id}

                retry_status, retry_body = await repo.run_in_idempotent_transaction(
                    key=idem_key,
                    principal_sub="alice-sub",
                    azp="web-app",
                    request_sha256=req_hash,
                    reservation_id="res-retry",
                    now=clock.now(),
                    statement_timeout_seconds=app_cfg.idempotency.tx_statement_timeout_seconds,
                    action=_create_retry,
                )
                assert retry_status == 201
                assert retry_body is not None

                # Stale original finishes late -> fence rejects and rolls back its INSERT.
                async def _create_stale() -> tuple[int, dict[str, Any]]:
                    t = await repo.create_ticket(
                        "alice-sub", "alice@support.local", stale_subject, "Stale body"
                    )
                    return 201, {"ticket_id": t.ticket_id}

                with pytest.raises(ConflictError) as exc:
                    await repo.run_in_idempotent_transaction(
                        key=idem_key,
                        principal_sub="alice-sub",
                        azp="web-app",
                        request_sha256=req_hash,
                        reservation_id="res-orig",
                        now=clock.now(),
                        statement_timeout_seconds=app_cfg.idempotency.tx_statement_timeout_seconds,
                        action=_create_stale,
                    )
                assert exc.value.code == "IDEMPOTENCY_RESERVATION_LOST"

                # Release by stale writer must not delete the retry's COMPLETED row.
                await repo.release_idempotency_key(
                    key=idem_key,
                    principal_sub="alice-sub",
                    azp="web-app",
                    reservation_id="res-orig",
                )

                stale_count = await pool.fetchval(
                    "SELECT COUNT(*) FROM tickets WHERE subject = $1",
                    stale_subject,
                    idempotent=True,
                )
                retry_count = await pool.fetchval(
                    "SELECT COUNT(*) FROM tickets WHERE subject = $1",
                    retry_subject,
                    idempotent=True,
                )
                assert int(stale_count) == 0
                assert int(retry_count) == 1
                row = await pool.fetchrow(
                    "SELECT status, reservation_id FROM idempotency_keys "
                    "WHERE key = $1 AND principal_sub = 'alice-sub' AND azp = 'web-app'",
                    idem_key,
                    idempotent=True,
                )
                assert row is not None
                assert row["status"] == "COMPLETED"
                assert row["reservation_id"] == "res-retry"
            finally:
                for tid in created_ids:
                    await pool.execute("DELETE FROM tickets WHERE ticket_id = $1", tid, idempotent=True)
                await pool.execute(
                    "DELETE FROM idempotency_keys WHERE key = $1",
                    idem_key,
                    idempotent=True,
                )
                await pool.close()

    asyncio.run(_run())
