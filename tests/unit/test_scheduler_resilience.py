"""Unit tests for review_16 scheduler resilience and security fixes (M-1, M-2, L-2, L-4, L-5)."""

from __future__ import annotations

import asyncio
import json
import threading
from datetime import UTC, datetime, timedelta
from typing import Any

import asyncpg
import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.agent_scheduler.db import build_sync_openbao_db_refresher
from src.agent_scheduler.dispatcher import Dispatcher
from src.agent_scheduler.grant_routes import build_internal_router
from src.agent_scheduler.repository import (
    GrantRecord,
    GrantStatus,
    InMemoryGrantRepository,
)
from src.agent_scheduler.schedule_repository import (
    InMemoryScheduleRunRepository,
    PostgresScheduleRunRepository,
    RunOutcome,
    RunRecord,
    RunTriggerType,
    ScheduleRecord,
    ScheduleStatus,
)
from src.agent_scheduler.schedule_service import ScheduleService
from src.mcp_gateway.rules.unattended_ceiling import HttpUnattendedActionResolver
from src.shared.config import load_config
from src.shared.errors import BadRequestError, ConflictError
from src.shared.schemas import DbLease, VerifiedPrincipal
from src.shared.service_runtime import (
    INTERNAL_AUTH_HEADER,
    register_service_error_handler,
    sign_internal_grant_action_request,
)


class _FakeClock:
    def __init__(self, start: datetime) -> None:
        self._now = start

    def now(self) -> datetime:
        return self._now

    def advance(self, seconds: int) -> None:
        self._now += timedelta(seconds=seconds)


def _principal(sub: str = "diana-sub") -> VerifiedPrincipal:
    return VerifiedPrincipal(
        sub=sub,
        azp="web-app",
        aud=["agent-scheduler-api"],
        sid="sess-1",
        email=f"{sub}@support.local",
        email_verified=True,
        roles=frozenset({"support_agent"}),
        scopes=frozenset({"openid", "grants:manage"}),
        effective_permissions=frozenset({"grants:manage"}),
        exp=int(datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC).timestamp()),
    )


async def _seed_grant_and_schedule(
    clock: _FakeClock,
    *,
    interval_seconds: int = 60,
    next_due_offset: int = 0,
) -> tuple[InMemoryGrantRepository, InMemoryScheduleRunRepository, GrantRecord, ScheduleRecord]:
    grant_repo = InMemoryGrantRepository()
    sched_repo = InMemoryScheduleRunRepository(grant_repo=grant_repo)
    now = clock.now()
    grant = await grant_repo.create_grant(
        GrantRecord(
            grant_id="gr-res-1",
            owner_sub="diana-sub",
            action="triage_new_open_tickets",
            scopes=("tickets:read_all", "tickets:triage"),
            offline_sid="sid-res-1",
            refresh_token_ciphertext="enc:rt",
            status=GrantStatus.ACTIVE,
            created_at=now,
            expires_at=now + timedelta(hours=1),
        )
    )
    sched = await sched_repo.create_schedule(
        ScheduleRecord(
            schedule_id="sch-res-1",
            grant_id=grant.grant_id,
            interval_seconds=interval_seconds,
            approval_window_seconds=900,
            next_due_at=now + timedelta(seconds=next_due_offset),
            status=ScheduleStatus.ACTIVE,
        )
    )
    return grant_repo, sched_repo, grant, sched


class TestLaunchCompensationAndReconcilerM1:
    def test_run_now_failed_launch_compensates_and_allows_retry(self) -> None:
        cfg = load_config(profile="test")
        clock = _FakeClock(datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC))
        grant_repo, sched_repo, _grant, sched = asyncio.run(_seed_grant_and_schedule(clock))
        attempts = 0

        async def _flaky_launcher(**_kw: Any) -> None:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise RuntimeError("DBOS system DB blip")

        service = ScheduleService(
            cfg=cfg,
            repository=sched_repo,
            grant_repository=grant_repo,
            clock=clock,
            run_launcher=_flaky_launcher,
        )
        principal = _principal()

        with pytest.raises(RuntimeError, match="DBOS system DB blip"):
            asyncio.run(service.run_now(principal=principal, schedule_id=sched.schedule_id))

        after_fail = asyncio.run(sched_repo.get_schedule(sched.schedule_id))
        assert after_fail is not None
        assert after_fail.active_run_id is None
        assert after_fail.consecutive_failures == 1

        runs = asyncio.run(sched_repo.list_runs(schedule_id=sched.schedule_id))
        assert len(runs) == 1
        assert runs[0].outcome == RunOutcome.FAILED
        assert runs[0].finished_at is not None
        assert runs[0].report is not None
        assert runs[0].report["error_code"] == "RUN_LAUNCH_FAILED"

        # Immediate retry succeeds without 409 ConflictError.
        retried = asyncio.run(service.run_now(principal=principal, schedule_id=sched.schedule_id))
        assert retried.outcome is None
        assert attempts == 2

    def test_dispatcher_failed_launch_compensates_and_pauses_at_threshold(self) -> None:
        cfg = load_config(profile="test")
        clock = _FakeClock(datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC))
        grant_repo, sched_repo, _grant, sched = asyncio.run(
            _seed_grant_and_schedule(clock, interval_seconds=10, next_due_offset=0)
        )

        async def _always_fail(**_kw: Any) -> None:
            raise RuntimeError("workflow start failed")

        dispatcher = Dispatcher(
            cfg=cfg,
            repo=sched_repo,
            grant_repo=grant_repo,
            clock=clock,
            run_launcher=_always_fail,
            started_at=clock.now(),
        )
        for idx in range(cfg.scheduler.failure_pause_threshold):
            with pytest.raises(RuntimeError, match="workflow start failed"):
                asyncio.run(dispatcher.tick())
            after = asyncio.run(sched_repo.get_schedule(sched.schedule_id))
            assert after is not None
            assert after.active_run_id is None
            assert after.consecutive_failures == idx + 1
            if idx + 1 < cfg.scheduler.failure_pause_threshold:
                assert after.status == ScheduleStatus.ACTIVE
            else:
                assert after.status == ScheduleStatus.PAUSED_ERRORS
            clock.advance(10)

        runs = asyncio.run(sched_repo.list_runs(schedule_id=sched.schedule_id))
        assert all(r.outcome == RunOutcome.FAILED for r in runs)
        assert not any(r.outcome == RunOutcome.SKIPPED_OVERLAP for r in runs)

    def test_reconciler_clears_missing_and_terminal_workflows_respecting_grace(self) -> None:
        cfg = load_config(profile="test")
        clock = _FakeClock(datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC))
        grant_repo, sched_repo, grant, sched = asyncio.run(
            _seed_grant_and_schedule(clock, interval_seconds=60, next_due_offset=300)
        )
        statuses: dict[str, str | None | Exception] = {}
        reader_calls: list[str] = []

        async def _reader(wf_id: str) -> str | None:
            reader_calls.append(wf_id)
            val = statuses.get(wf_id)
            if isinstance(val, Exception):
                raise val
            return val

        launched: list[str] = []

        async def _ok_launcher(**kw: Any) -> None:
            launched.append(kw["run_id"])

        dispatcher = Dispatcher(
            cfg=cfg,
            repo=sched_repo,
            grant_repo=grant_repo,
            clock=clock,
            run_launcher=_ok_launcher,
            workflow_status_reader=_reader,
            started_at=clock.now(),
        )

        # 1. Missing workflow within grace period -> filtered out before calling DBOS status reader.
        run1 = RunRecord(
            run_id="run-orphan-1",
            schedule_id=sched.schedule_id,
            grant_id=grant.grant_id,
            trigger_type=RunTriggerType.RUN_NOW,
            slot=clock.now(),
            started_at=clock.now(),
        )
        asyncio.run(sched_repo.claim_schedule_run(schedule_id=sched.schedule_id, run_record=run1))
        statuses["run-orphan-1"] = None
        assert asyncio.run(dispatcher.reconcile_orphaned_runs(clock.now())) == []
        assert reader_calls == []

        # 2. Missing workflow past grace period -> reconciled to FAILED and cleared.
        clock.advance(cfg.scheduler.orphan_reconcile_grace_seconds + 1)
        assert asyncio.run(dispatcher.reconcile_orphaned_runs(clock.now())) == ["run-orphan-1"]
        assert reader_calls == ["run-orphan-1"]
        s_after = asyncio.run(sched_repo.get_schedule(sched.schedule_id))
        r_after = asyncio.run(sched_repo.get_run("run-orphan-1"))
        assert s_after is not None and s_after.active_run_id is None
        assert r_after is not None and r_after.outcome == RunOutcome.FAILED

        # 3. Terminal DBOS status past grace -> reconciled to matching outcome.
        for wf_id, dbos_status, expected in (
            ("run-term-ok", "SUCCESS", RunOutcome.EXECUTED),
            ("run-term-cancel", "CANCELLED", RunOutcome.CANCELLED),
            ("run-term-err", "ERROR", RunOutcome.FAILED),
        ):
            rec = RunRecord(
                run_id=wf_id,
                schedule_id=sched.schedule_id,
                grant_id=grant.grant_id,
                trigger_type=RunTriggerType.RUN_NOW,
                slot=clock.now(),
                started_at=clock.now(),
            )
            asyncio.run(sched_repo.claim_schedule_run(schedule_id=sched.schedule_id, run_record=rec))
            statuses[wf_id] = dbos_status
            clock.advance(cfg.scheduler.orphan_reconcile_grace_seconds + 1)
            assert asyncio.run(dispatcher.reconcile_orphaned_runs(clock.now())) == [wf_id]
            done = asyncio.run(sched_repo.get_run(wf_id))
            assert done is not None and done.outcome == expected

        # 4. Status reader error -> fail safe, leave active_run_id untouched.
        pending = RunRecord(
            run_id="run-err-read",
            schedule_id=sched.schedule_id,
            grant_id=grant.grant_id,
            trigger_type=RunTriggerType.RUN_NOW,
            slot=clock.now(),
            started_at=clock.now(),
        )
        asyncio.run(sched_repo.claim_schedule_run(schedule_id=sched.schedule_id, run_record=pending))
        statuses["run-err-read"] = RuntimeError("dbos unavailable")
        clock.advance(cfg.scheduler.orphan_reconcile_grace_seconds + 1)
        assert asyncio.run(dispatcher.reconcile_orphaned_runs(clock.now())) == []
        still_active = asyncio.run(sched_repo.get_schedule(sched.schedule_id))
        assert still_active is not None and still_active.active_run_id == "run-err-read"

        # 5. PENDING workflow -> left untouched.
        statuses["run-err-read"] = "PENDING"
        assert asyncio.run(dispatcher.reconcile_orphaned_runs(clock.now())) == []

        # 6. Tick throttling skips reconciler until reconcile_interval_seconds elapses.
        calls_before = len(reader_calls)
        asyncio.run(dispatcher.tick())
        assert len(reader_calls) == calls_before + 1
        clock.advance(cfg.scheduler.reconcile_interval_seconds - 1)
        asyncio.run(dispatcher.tick())
        assert len(reader_calls) == calls_before + 1
        clock.advance(1)
        asyncio.run(dispatcher.tick())
        assert len(reader_calls) == calls_before + 2

    def test_compensation_skips_when_workflow_persisted_or_status_fails_and_no_overwrite(
        self,
    ) -> None:
        from src.agent_scheduler.run_finalizer import RunFinalizer

        cfg = load_config(profile="test")
        clock = _FakeClock(datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC))
        grant_repo, sched_repo, _grant, sched = asyncio.run(
            _seed_grant_and_schedule(clock, interval_seconds=10, next_due_offset=0)
        )
        reader_result: str | None | Exception = "PENDING"

        async def _reader(_wf_id: str) -> str | None:
            if isinstance(reader_result, Exception):
                raise reader_result
            return reader_result

        async def _cancel_launcher(**_kw: Any) -> None:
            raise asyncio.CancelledError("shutdown during start_workflow_async")

        finalizer = RunFinalizer(
            cfg=cfg,
            repo=sched_repo,
            clock=clock,
            workflow_status_reader=_reader,
        )
        service = ScheduleService(
            cfg=cfg,
            repository=sched_repo,
            grant_repository=grant_repo,
            clock=clock,
            run_launcher=_cancel_launcher,
            run_finalizer=finalizer,
        )
        principal = _principal()

        # 1. CancelledError after DBOS persisted workflow -> slot stays reserved.
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(service.run_now(principal=principal, schedule_id=sched.schedule_id))
        sched_after = asyncio.run(sched_repo.get_schedule(sched.schedule_id))
        assert sched_after is not None and sched_after.active_run_id is not None
        active_run_id = sched_after.active_run_id
        run_row = asyncio.run(sched_repo.get_run(active_run_id))
        assert run_row is not None and run_row.outcome is None

        # 2. Status reader failure during compensation -> fail safe, slot stays reserved.
        reader_result = RuntimeError("dbos unreachable")
        compensated = asyncio.run(
            finalizer.compensate_launch_failure(active_run_id, RuntimeError("timeout"))
        )
        assert compensated is False
        sched_still = asyncio.run(sched_repo.get_schedule(sched.schedule_id))
        assert sched_still is not None and sched_still.active_run_id == active_run_id

        # 3. Terminal run cannot be overwritten and consecutive_failures not double-counted.
        asyncio.run(finalizer.record_run_finished(active_run_id, RunOutcome.FAILED, {"e": 1}))
        asyncio.run(finalizer.record_run_finished(active_run_id, RunOutcome.EXECUTED, {"e": 2}))
        asyncio.run(finalizer.record_run_finished(active_run_id, RunOutcome.FAILED, {"e": 3}))
        final_run = asyncio.run(sched_repo.get_run(active_run_id))
        final_sched = asyncio.run(sched_repo.get_schedule(sched.schedule_id))
        assert final_run is not None and final_run.outcome == RunOutcome.FAILED
        assert final_run.report == {"e": 1}
        assert final_sched is not None and final_sched.consecutive_failures == 1
        assert final_sched.active_run_id is None


class TestAtomicSlotClaimM2:
    def test_concurrent_run_now_and_tick_claim_exactly_one_run(self) -> None:
        cfg = load_config(profile="test")
        clock = _FakeClock(datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC))
        grant_repo, sched_repo, _grant, sched = asyncio.run(
            _seed_grant_and_schedule(clock, interval_seconds=10, next_due_offset=0)
        )
        launched: list[str] = []

        async def _slow_launcher(**kw: Any) -> None:
            await asyncio.sleep(0.02)
            launched.append(kw["run_id"])

        service = ScheduleService(
            cfg=cfg,
            repository=sched_repo,
            grant_repository=grant_repo,
            clock=clock,
            run_launcher=_slow_launcher,
        )
        dispatcher = Dispatcher(
            cfg=cfg,
            repo=sched_repo,
            grant_repo=grant_repo,
            clock=clock,
            run_launcher=_slow_launcher,
            started_at=clock.now(),
        )
        principal = _principal()

        async def _race() -> list[Any]:
            return await asyncio.gather(
                service.run_now(principal=principal, schedule_id=sched.schedule_id),
                service.run_now(principal=principal, schedule_id=sched.schedule_id),
                dispatcher.tick(),
                return_exceptions=True,
            )

        outcomes = asyncio.run(_race())
        assert len(launched) == 1
        conflicts = [o for o in outcomes if isinstance(o, ConflictError)]
        assert len(conflicts) == 1

    def test_postgres_claim_schedule_run_rolls_back_on_insert_violation(self) -> None:
        class _FakeConn:
            def __init__(self) -> None:
                self.active_run_id: str | None = None
                self.queries: list[str] = []

            async def fetchrow(self, query: str, *args: Any) -> dict[str, Any] | None:
                self.queries.append(query)
                if "UPDATE scheduler.schedules" in query and "active_run_id IS NULL" in query:
                    if self.active_run_id is not None:
                        return None
                    self.active_run_id = str(args[1])
                    return {
                        "schedule_id": args[0],
                        "grant_id": "gr-1",
                        "interval_seconds": 60,
                        "approval_window_seconds": 900,
                        "next_due_at": datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC),
                        "pending_late": False,
                        "active_run_id": self.active_run_id,
                        "status": "ACTIVE",
                        "consecutive_failures": 0,
                    }
                if "INSERT INTO scheduler.runs" in query:
                    raise asyncpg.UniqueViolationError("uq_runs_one_inflight_per_schedule")
                return None

        class _FakePool:
            def __init__(self) -> None:
                self.conn = _FakeConn()

            async def run_in_transaction(self, fn: Any, **_kw: Any) -> Any:
                snapshot = self.conn.active_run_id
                try:
                    return await fn(self.conn)
                except BaseException:
                    self.conn.active_run_id = snapshot
                    raise

        pool = _FakePool()
        repo = PostgresScheduleRunRepository(pool)  # type: ignore[arg-type]
        rec = RunRecord(
            run_id="run-dup-1",
            schedule_id="sch-1",
            grant_id="gr-1",
            trigger_type=RunTriggerType.RUN_NOW,
            slot=datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC),
        )
        with pytest.raises(ConflictError):
            asyncio.run(repo.claim_schedule_run(schedule_id="sch-1", run_record=rec))
        assert pool.conn.active_run_id is None
        assert any("active_run_id IS NULL" in q for q in pool.conn.queries)


class TestInternalAuthAndResolverL2:
    def test_internal_action_endpoint_enforces_hmac_signature_and_skew(self) -> None:
        cfg = load_config(profile="test")
        clock = _FakeClock(datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC))
        secret = b"shared-openbao-internal-key-32b"

        class _GrantSvc:
            async def resolve_active_grant_action(
                self, *, grant_id: str, offline_sid: str
            ) -> GrantRecord:
                assert offline_sid == "sid-off-1"
                return GrantRecord(
                    grant_id=grant_id,
                    owner_sub="diana",
                    action="triage_new_open_tickets",
                    scopes=("tickets:read_all",),
                    offline_sid=offline_sid,
                    refresh_token_ciphertext="enc:rt",
                    status=GrantStatus.ACTIVE,
                    created_at=clock.now(),
                    expires_at=clock.now() + timedelta(hours=1),
                )

        class _SchedSvc:
            async def verify_schedule_belongs_to_grant(
                self, *, schedule_id: str, grant_id: str
            ) -> bool:
                return schedule_id == "sch-1" and grant_id == "gr-1"

        async def _key() -> bytes:
            return secret

        app = FastAPI()
        register_service_error_handler(app)
        app.include_router(
            build_internal_router(
                get_grant_service=lambda: _GrantSvc(),
                get_schedule_service=lambda: _SchedSvc(),
                get_internal_auth_key=_key,
                clock=clock,
                max_skew_seconds=cfg.scheduler.internal_auth_max_skew_seconds,
            )
        )

        with TestClient(app) as client:
            params = {"offline_sid": "sid-off-1", "schedule_id": "sch-1"}
            assert client.get("/internal/v1/grants/gr-1/action", params=params).status_code == 401
            assert (
                client.get(
                    "/internal/v1/grants/gr-1/action",
                    params=params,
                    headers={INTERNAL_AUTH_HEADER: "12345.deadbeef"},
                ).status_code
                == 401
            )
            stale_sig = sign_internal_grant_action_request(
                key=secret,
                grant_id="gr-1",
                offline_sid="sid-off-1",
                schedule_id="sch-1",
                timestamp=int(clock.now().timestamp()) - 120,
            )
            assert (
                client.get(
                    "/internal/v1/grants/gr-1/action",
                    params=params,
                    headers={INTERNAL_AUTH_HEADER: stale_sig},
                ).status_code
                == 401
            )
            good_sig = sign_internal_grant_action_request(
                key=secret,
                grant_id="gr-1",
                offline_sid="sid-off-1",
                schedule_id="sch-1",
                timestamp=int(clock.now().timestamp()),
            )
            assert (
                client.get(
                    "/internal/v1/grants/gr-1/action",
                    params={**params, "schedule_id": "sch-tampered"},
                    headers={INTERNAL_AUTH_HEADER: good_sig},
                ).status_code
                == 401
            )
            ok = client.get(
                "/internal/v1/grants/gr-1/action",
                params=params,
                headers={INTERNAL_AUTH_HEADER: good_sig},
            )
            assert ok.status_code == 200
            assert ok.json() == {"grant_id": "gr-1", "action": "triage_new_open_tickets"}

            # HttpUnattendedActionResolver attaches a valid X-Internal-Auth header.
            captured_headers: dict[str, str] = {}

            def _handler(req: httpx.Request) -> httpx.Response:
                captured_headers.update(dict(req.headers))
                return httpx.Response(
                    200,
                    content=json.dumps({"grant_id": "gr-1", "action": "triage_new_open_tickets"}),
                )

            async def _resolve() -> str | None:
                async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as http_c:
                    resolver = HttpUnattendedActionResolver.from_config(
                        cfg,
                        auth_key_provider=_key,
                        clock=clock,
                        client=http_c,
                    )
                    return await resolver.resolve_action(
                        grant_id="gr-1", schedule_id="sch-1", offline_sid="sid-off-1"
                    )

            assert asyncio.run(_resolve()) == "triage_new_open_tickets"
            assert captured_headers.get("x-internal-auth") == good_sig


class TestTrackedDbLeaseRefresherL4:
    def test_reuses_rotated_lease_delegates_off_loop_and_registers_fallback(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = load_config(profile="test")
        http_calls = 0

        class _TrackedBao:
            def __init__(self) -> None:
                self.tracked: dict[str, DbLease] = {}
                self.async_calls = 0

            def current_token_snapshot(self) -> str:
                return "tok-live"

            def current_db_lease(self, role: str) -> DbLease | None:
                return self.tracked.get(role)

            def register_db_lease(self, role: str, lease: DbLease) -> None:
                self.tracked[role] = lease

            async def get_db_credentials(self, role: str) -> DbLease:
                self.async_calls += 1
                lease = DbLease(
                    lease_id=f"lease-async-{self.async_calls}",
                    username=f"u-async-{self.async_calls}",
                    password="pw",
                    ttl_seconds=180,
                )
                self.tracked[role] = lease
                return lease

        class _Resp:
            status_code = 200

            def json(self) -> dict[str, Any]:
                return {
                    "lease_id": "lease-sync-fallback",
                    "lease_duration": 180,
                    "data": {"username": "u-sync", "password": "pw"},
                }

        def _fake_get(*_a: Any, **_kw: Any) -> _Resp:
            nonlocal http_calls
            http_calls += 1
            return _Resp()

        monkeypatch.setattr(httpx, "get", _fake_get)
        bao = _TrackedBao()

        async def _scenario() -> None:
            loop = asyncio.get_running_loop()
            refresher = build_sync_openbao_db_refresher(
                cfg, bao, "scheduler-role", loop=loop  # type: ignore[arg-type]
            )
            # 1. Event-loop fallback fetches via httpx and registers into bao.
            l1 = refresher()
            assert l1.lease_id == "lease-sync-fallback"
            assert http_calls == 1
            assert bao.current_db_lease("scheduler-role") == l1

            # 2. Already-rotated tracked lease is reused with zero HTTP/async calls.
            rotated = DbLease(
                lease_id="lease-rotated-2", username="u-rot", password="pw", ttl_seconds=180
            )
            bao.register_db_lease("scheduler-role", rotated)
            assert refresher() == rotated
            assert http_calls == 1
            assert bao.async_calls == 0

            # 3. Worker-thread call delegates to bao.get_db_credentials via event loop.
            result_holder: list[DbLease] = []

            def _worker() -> None:
                result_holder.append(refresher())

            t = threading.Thread(target=_worker)
            t.start()
            while t.is_alive():
                await asyncio.sleep(0.01)
            assert result_holder[0].lease_id == "lease-async-1"
            assert bao.async_calls == 1
            assert http_calls == 1

        asyncio.run(_scenario())


class TestPagingAndRunPruningL5:
    def test_list_schedules_runs_paging_validation_and_prune(self) -> None:
        cfg = load_config(profile="test")
        clock = _FakeClock(datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC))
        grant_repo, sched_repo, grant, sched = asyncio.run(_seed_grant_and_schedule(clock))
        service = ScheduleService(
            cfg=cfg,
            repository=sched_repo,
            grant_repository=grant_repo,
            clock=clock,
        )
        principal = _principal()

        for idx in range(5):
            ts = clock.now() + timedelta(minutes=idx)
            asyncio.run(
                sched_repo.create_run(
                    RunRecord(
                        run_id=f"run-pg-{idx}",
                        schedule_id=sched.schedule_id,
                        grant_id=grant.grant_id,
                        trigger_type=RunTriggerType.RUN_NOW,
                        slot=ts,
                        outcome=RunOutcome.EXECUTED,
                        started_at=ts,
                        finished_at=ts,
                    )
                )
            )
        # Keep one recent unfinished run that must survive pruning.
        inflight_ts = clock.now() + timedelta(minutes=10)
        asyncio.run(
            sched_repo.create_run(
                RunRecord(
                    run_id="run-inflight",
                    schedule_id=sched.schedule_id,
                    grant_id=grant.grant_id,
                    trigger_type=RunTriggerType.RUN_NOW,
                    slot=inflight_ts,
                    started_at=inflight_ts,
                )
            )
        )

        page1 = asyncio.run(service.list_runs(principal=principal, limit=2))
        assert [r.run_id for r in page1] == ["run-inflight", "run-pg-4"]
        page2 = asyncio.run(
            service.list_runs(principal=principal, limit=2, before=page1[-1].started_at)
        )
        assert [r.run_id for r in page2] == ["run-pg-3", "run-pg-2"]

        with pytest.raises(BadRequestError):
            asyncio.run(
                service.list_runs(principal=principal, limit=cfg.scheduler.max_page_size + 1)
            )
        with pytest.raises(BadRequestError):
            asyncio.run(service.list_schedules(principal=principal, limit=0))
        with pytest.raises(BadRequestError):
            asyncio.run(service.list_schedules(principal=principal, offset=-1))

        # Prune deletes finished runs older than retention while keeping in-flight run.
        clock.advance(cfg.scheduler.run_retention_seconds + 120)
        deleted = asyncio.run(
            sched_repo.prune_old_runs(
                now=clock.now(),
                retention_seconds=cfg.scheduler.run_retention_seconds,
            )
        )
        assert deleted == 2
        remaining_ids = {r.run_id for r in asyncio.run(sched_repo.list_runs())}
        assert remaining_ids == {"run-pg-2", "run-pg-3", "run-pg-4", "run-inflight"}
