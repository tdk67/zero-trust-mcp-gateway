"""Unit tests for T-18e: async agent-scheduler dispatcher, schedules API, run-now, and failure pause."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient

from src.agent_scheduler.crypto import InMemoryGrantCipher
from src.agent_scheduler.db import DynamicDbCredentialProvider
from src.agent_scheduler.dispatcher import Dispatcher
from src.agent_scheduler.main import SchedulerDeps, create_app
from src.agent_scheduler.oidc_client import TokenExchangeResult
from src.agent_scheduler.repository import (
    GrantRecord,
    GrantStatus,
    InMemoryGrantRepository,
)
from src.agent_scheduler.schedule_repository import (
    InMemoryScheduleRunRepository,
    RunOutcome,
    RunTriggerType,
    ScheduleRecord,
    ScheduleStatus,
)
from src.agent_scheduler.schedule_service import ScheduleService
from src.shared.config import load_config
from src.shared.errors import BadRequestError, ConflictError, ForbiddenError
from src.shared.schemas import DbLease, VerifiedPrincipal
from src.shared.service_runtime import (
    INTERNAL_AUTH_HEADER,
    sign_internal_grant_action_request,
)

_TEST_INTERNAL_KEY = b"test-dispatcher-internal-hmac-key-32b"


async def _test_internal_key_provider() -> bytes:
    return _TEST_INTERNAL_KEY


class _FakeClock:
    def __init__(self, start: datetime) -> None:
        self._now = start

    def now(self) -> datetime:
        return self._now

    def advance(self, seconds: int) -> None:
        self._now += timedelta(seconds=seconds)


class _RecordingLauncher:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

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
    ) -> None:
        self.calls.append(
            {
                "run_id": run_id,
                "schedule_id": schedule.schedule_id,
                "grant_id": grant.grant_id,
                "trigger_type": trigger_type,
                "slot": slot,
                "late": late,
                "coalesced": coalesced,
            }
        )


def _principal(
    sub: str = "agent-1",
    roles: frozenset[str] = frozenset({"support_agent"}),
    azp: str = "web-app",
    aud: list[str] | None = None,
    permissions: frozenset[str] = frozenset({"grants:manage"}),
) -> VerifiedPrincipal:
    return VerifiedPrincipal(
        sub=sub,
        azp=azp,
        aud=aud if aud is not None else ["agent-scheduler-api"],
        sid="sess-1",
        email=f"{sub}@support.local",
        email_verified=True,
        roles=roles,
        scopes=frozenset({"openid", *permissions}),
        effective_permissions=permissions,
        exp=int((datetime.now(UTC) + timedelta(minutes=10)).timestamp()),
    )


async def _make_active_grant(
    grant_repo: InMemoryGrantRepository,
    clock: _FakeClock,
    *,
    grant_id: str = "gr-1",
    owner_sub: str = "agent-1",
    action: str = "triage_new_open_tickets",
    lifetime_seconds: int = 86400,
) -> GrantRecord:
    now = clock.now()
    return await grant_repo.create_grant(
        GrantRecord(
            grant_id=grant_id,
            owner_sub=owner_sub,
            action=action,
            scopes=("tickets:read_all", "tickets:triage"),
            offline_sid=f"sid-{grant_id}",
            refresh_token_ciphertext="enc:rt",
            status=GrantStatus.ACTIVE,
            created_at=now,
            expires_at=now + timedelta(seconds=lifetime_seconds),
        )
    )


class _FakeAuthAdapter:
    def __init__(self, principal: VerifiedPrincipal) -> None:
        self.principal = principal

    async def verify_access_token(
        self, _token: str, *, expected_audience: str
    ) -> VerifiedPrincipal:
        if expected_audience not in self.principal.aud:
            raise ForbiddenError("Audience mismatch")
        return self.principal


class _FakeDbosRuntime:
    def __init__(self, dbos_cfg: dict[str, Any]) -> None:
        self.dbos_cfg = dbos_cfg

    def launch(self) -> None:
        pass

    def destroy(self) -> None:
        pass


class _FakeOidcClient:
    def __init__(self) -> None:
        self.revoked: list[str] = []

    async def exchange_authorization_code(
        self, code: str, code_verifier: str, redirect_uri: str
    ) -> TokenExchangeResult:
        raise NotImplementedError

    async def refresh_offline_token(self, refresh_token: str) -> TokenExchangeResult:
        raise NotImplementedError

    async def exchange_token_for_audience(
        self,
        subject_token: str,
        *,
        audience: str,
        scopes: tuple[str, ...],
    ) -> TokenExchangeResult:
        raise NotImplementedError

    async def revoke_token(self, token: str) -> None:
        self.revoked.append(token)


class TestDispatcherSemantics:
    def test_on_time_tick_launches_single_run_and_is_idempotent(self) -> None:
        async def _run() -> None:
            cfg = load_config(profile="test")
            t0 = datetime(2026, 12, 19, 10, 0, 0, tzinfo=UTC)
            clock = _FakeClock(t0)
            grant_repo = InMemoryGrantRepository()
            repo = InMemoryScheduleRunRepository(grant_repo=grant_repo)
            launcher = _RecordingLauncher()

            grant = await _make_active_grant(grant_repo, clock)
            schedule = await repo.create_schedule(
                ScheduleRecord(
                    schedule_id="sch-1",
                    grant_id=grant.grant_id,
                    interval_seconds=60,
                    approval_window_seconds=5,
                    next_due_at=t0 + timedelta(seconds=60),
                )
            )
            dispatcher = Dispatcher(
                cfg=cfg,
                repo=repo,
                grant_repo=grant_repo,
                clock=clock,
                run_launcher=launcher,
                started_at=t0,
            )

            assert await dispatcher.tick() == []
            assert launcher.calls == []

            clock.advance(60)
            launched = await dispatcher.tick()
            expected_slot = t0 + timedelta(seconds=60)
            expected_run_id = f"{schedule.schedule_id}:{expected_slot.isoformat()}"
            assert launched == [expected_run_id]
            assert len(launcher.calls) == 1
            assert launcher.calls[0]["late"] is False
            assert launcher.calls[0]["coalesced"] == 1
            assert launcher.calls[0]["trigger_type"] == RunTriggerType.SCHEDULED

            updated = await repo.get_schedule("sch-1")
            assert updated is not None
            assert updated.active_run_id == expected_run_id
            assert updated.next_due_at == t0 + timedelta(seconds=120)

            assert await dispatcher.tick() == []
            assert len(launcher.calls) == 1

        asyncio.run(_run())

    def test_overlap_records_skipped_overlap_and_advances_slot(self) -> None:
        async def _run() -> None:
            cfg = load_config(profile="test")
            t0 = datetime(2026, 12, 19, 10, 0, 0, tzinfo=UTC)
            clock = _FakeClock(t0)
            grant_repo = InMemoryGrantRepository()
            repo = InMemoryScheduleRunRepository(grant_repo=grant_repo)
            launcher = _RecordingLauncher()

            grant = await _make_active_grant(grant_repo, clock)
            await repo.create_schedule(
                ScheduleRecord(
                    schedule_id="sch-ov",
                    grant_id=grant.grant_id,
                    interval_seconds=60,
                    approval_window_seconds=5,
                    next_due_at=t0 + timedelta(seconds=60),
                )
            )
            dispatcher = Dispatcher(
                cfg=cfg,
                repo=repo,
                grant_repo=grant_repo,
                clock=clock,
                run_launcher=launcher,
                started_at=t0,
            )

            clock.advance(60)
            [first_run_id] = await dispatcher.tick()

            clock.advance(60)
            assert await dispatcher.tick() == []
            assert len(launcher.calls) == 1

            skip_slot = t0 + timedelta(seconds=120)
            skip_run = await repo.get_run(f"sch-ov:{skip_slot.isoformat()}")
            assert skip_run is not None
            assert skip_run.outcome == RunOutcome.SKIPPED_OVERLAP
            assert skip_run.finished_at is not None

            await dispatcher.record_run_finished(first_run_id, RunOutcome.EXECUTED, {"triaged": 2})
            sched = await repo.get_schedule("sch-ov")
            assert sched is not None
            assert sched.active_run_id is None
            assert sched.next_due_at == t0 + timedelta(seconds=180)

            clock.advance(60)
            launched = await dispatcher.tick()
            assert launched == [f"sch-ov:{(t0 + timedelta(seconds=180)).isoformat()}"]

        asyncio.run(_run())

    def test_downtime_misfires_coalesce_into_one_late_run(self) -> None:
        async def _run() -> None:
            cfg = load_config(profile="test")
            t0 = datetime(2026, 12, 19, 10, 0, 0, tzinfo=UTC)
            started_at = t0 + timedelta(seconds=185)
            clock = _FakeClock(started_at)
            grant_repo = InMemoryGrantRepository()
            repo = InMemoryScheduleRunRepository(grant_repo=grant_repo)
            launcher = _RecordingLauncher()

            grant = await _make_active_grant(grant_repo, clock, lifetime_seconds=3600)
            await repo.create_schedule(
                ScheduleRecord(
                    schedule_id="sch-late",
                    grant_id=grant.grant_id,
                    interval_seconds=60,
                    approval_window_seconds=5,
                    next_due_at=t0 + timedelta(seconds=60),
                )
            )
            dispatcher = Dispatcher(
                cfg=cfg,
                repo=repo,
                grant_repo=grant_repo,
                clock=clock,
                run_launcher=launcher,
                started_at=started_at,
            )

            launched = await dispatcher.tick()
            assert len(launched) == 1
            assert len(launcher.calls) == 1
            assert launcher.calls[0]["late"] is True
            assert launcher.calls[0]["coalesced"] == 3
            assert launcher.calls[0]["slot"] == t0 + timedelta(seconds=180)

            sched = await repo.get_schedule("sch-late")
            assert sched is not None
            assert sched.pending_late is False
            assert sched.next_due_at == t0 + timedelta(seconds=240)

        asyncio.run(_run())

    def test_downtime_with_active_run_sets_pending_late_then_runs_after_finish(self) -> None:
        async def _run() -> None:
            cfg = load_config(profile="test")
            t0 = datetime(2026, 12, 19, 10, 0, 0, tzinfo=UTC)
            started_at = t0 + timedelta(seconds=185)
            clock = _FakeClock(started_at)
            grant_repo = InMemoryGrantRepository()
            repo = InMemoryScheduleRunRepository(grant_repo=grant_repo)
            launcher = _RecordingLauncher()

            grant = await _make_active_grant(grant_repo, clock, lifetime_seconds=3600)
            await repo.create_schedule(
                ScheduleRecord(
                    schedule_id="sch-defer",
                    grant_id=grant.grant_id,
                    interval_seconds=60,
                    approval_window_seconds=5,
                    next_due_at=t0 + timedelta(seconds=60),
                    active_run_id="existing-active-run",
                )
            )
            dispatcher = Dispatcher(
                cfg=cfg,
                repo=repo,
                grant_repo=grant_repo,
                clock=clock,
                run_launcher=launcher,
                started_at=started_at,
            )

            assert await dispatcher.tick() == []
            sched = await repo.get_schedule("sch-defer")
            assert sched is not None
            assert sched.pending_late is True
            assert sched.active_run_id == "existing-active-run"

            await repo.update_schedule("sch-defer", active_run_id=None)
            launched = await dispatcher.tick()
            assert len(launched) == 1
            assert launcher.calls[0]["late"] is True
            sched_after = await repo.get_schedule("sch-defer")
            assert sched_after is not None
            assert sched_after.pending_late is False

        asyncio.run(_run())

    def test_ends_schedule_when_grant_inactive_or_expired(self) -> None:
        async def _run() -> None:
            cfg = load_config(profile="test")
            t0 = datetime(2026, 12, 19, 10, 0, 0, tzinfo=UTC)
            clock = _FakeClock(t0)
            grant_repo = InMemoryGrantRepository()
            repo = InMemoryScheduleRunRepository(grant_repo=grant_repo)
            launcher = _RecordingLauncher()

            grant = await _make_active_grant(grant_repo, clock, lifetime_seconds=30)
            await repo.create_schedule(
                ScheduleRecord(
                    schedule_id="sch-exp",
                    grant_id=grant.grant_id,
                    interval_seconds=60,
                    approval_window_seconds=5,
                    next_due_at=t0 + timedelta(seconds=60),
                )
            )
            dispatcher = Dispatcher(
                cfg=cfg,
                repo=repo,
                grant_repo=grant_repo,
                clock=clock,
                run_launcher=launcher,
                started_at=t0,
            )

            clock.advance(60)
            assert await dispatcher.tick() == []
            assert launcher.calls == []
            sched = await repo.get_schedule("sch-exp")
            assert sched is not None
            assert sched.status == ScheduleStatus.ENDED

        asyncio.run(_run())

    def test_failure_pause_threshold_and_success_reset_and_report_hygiene(self) -> None:
        async def _run() -> None:
            cfg = load_config(profile="test")
            threshold = cfg.scheduler.failure_pause_threshold
            assert threshold == 3
            t0 = datetime(2026, 12, 19, 10, 0, 0, tzinfo=UTC)
            clock = _FakeClock(t0)
            grant_repo = InMemoryGrantRepository()
            repo = InMemoryScheduleRunRepository(grant_repo=grant_repo)
            launcher = _RecordingLauncher()

            grant = await _make_active_grant(grant_repo, clock)
            await repo.create_schedule(
                ScheduleRecord(
                    schedule_id="sch-fail",
                    grant_id=grant.grant_id,
                    interval_seconds=60,
                    approval_window_seconds=5,
                    next_due_at=t0 + timedelta(seconds=60),
                )
            )
            dispatcher = Dispatcher(
                cfg=cfg,
                repo=repo,
                grant_repo=grant_repo,
                clock=clock,
                run_launcher=launcher,
                started_at=t0,
            )

            for outcome in (RunOutcome.FAILED, RunOutcome.FAILED, RunOutcome.EXECUTED):
                clock.advance(60)
                [run_id] = await dispatcher.tick()
                await dispatcher.record_run_finished(run_id, outcome, {"status": outcome.value})

            sched = await repo.get_schedule("sch-fail")
            assert sched is not None
            assert sched.status == ScheduleStatus.ACTIVE
            assert sched.consecutive_failures == 0

            clock.advance(60)
            [bad_report_run_id] = await dispatcher.tick()
            with pytest.raises(ValueError, match="token material"):
                await dispatcher.record_run_finished(
                    bad_report_run_id,
                    RunOutcome.EXECUTED,
                    {"nested": {"access_token": "secret-jwt"}},
                )
            await dispatcher.record_run_finished(
                bad_report_run_id, RunOutcome.FAILED, {"error": "boom"}
            )

            for _ in range(threshold - 1):
                clock.advance(60)
                [run_id] = await dispatcher.tick()
                await dispatcher.record_run_finished(run_id, RunOutcome.FAILED, {"error": "boom"})

            sched_paused = await repo.get_schedule("sch-fail")
            assert sched_paused is not None
            assert sched_paused.status == ScheduleStatus.PAUSED_ERRORS
            assert sched_paused.consecutive_failures == threshold

            clock.advance(60)
            assert await dispatcher.tick() == []

        asyncio.run(_run())


class TestScheduleService:
    def test_create_clamps_window_and_enforces_min_interval_and_owner(self) -> None:
        async def _run() -> None:
            cfg = load_config(profile="test")
            t0 = datetime(2026, 12, 19, 10, 0, 0, tzinfo=UTC)
            clock = _FakeClock(t0)
            grant_repo = InMemoryGrantRepository()
            repo = InMemoryScheduleRunRepository(grant_repo=grant_repo)
            launcher = _RecordingLauncher()
            service = ScheduleService(
                cfg=cfg,
                repository=repo,
                grant_repository=grant_repo,
                clock=clock,
                run_launcher=launcher,
            )

            grant = await _make_active_grant(grant_repo, clock, owner_sub="agent-1")
            other = _principal(sub="agent-2")
            owner = _principal(sub="agent-1")

            with pytest.raises(ForbiddenError):
                await service.create_schedule(
                    principal=other,
                    grant_id=grant.grant_id,
                    interval_seconds=cfg.scheduler.min_interval_seconds,
                )

            with pytest.raises(BadRequestError):
                await service.create_schedule(
                    principal=owner,
                    grant_id=grant.grant_id,
                    interval_seconds=cfg.scheduler.min_interval_seconds - 1,
                )

            s_max = await service.create_schedule(
                principal=owner,
                grant_id=grant.grant_id,
                interval_seconds=cfg.scheduler.min_interval_seconds,
                approval_window_seconds=999999,
            )
            assert s_max.approval_window_seconds == cfg.hitl.unattended_window_seconds.max
            assert s_max.next_due_at == t0 + timedelta(seconds=cfg.scheduler.min_interval_seconds)

            s_min = await service.create_schedule(
                principal=owner,
                grant_id=grant.grant_id,
                interval_seconds=cfg.scheduler.min_interval_seconds,
                approval_window_seconds=1,
            )
            assert s_min.approval_window_seconds == cfg.hitl.unattended_window_seconds.min

            s_def = await service.create_schedule(
                principal=owner,
                grant_id=grant.grant_id,
                interval_seconds=cfg.scheduler.min_interval_seconds,
                approval_window_seconds=None,
            )
            assert s_def.approval_window_seconds == cfg.hitl.unattended_window_seconds.default

        asyncio.run(_run())

    def test_run_now_prevents_overlap_and_sets_manual_metadata(self) -> None:
        async def _run() -> None:
            cfg = load_config(profile="test")
            t0 = datetime(2026, 12, 19, 10, 0, 0, tzinfo=UTC)
            clock = _FakeClock(t0)
            grant_repo = InMemoryGrantRepository()
            repo = InMemoryScheduleRunRepository(grant_repo=grant_repo)
            launcher = _RecordingLauncher()
            service = ScheduleService(
                cfg=cfg,
                repository=repo,
                grant_repository=grant_repo,
                clock=clock,
                run_launcher=launcher,
            )

            grant = await _make_active_grant(grant_repo, clock, owner_sub="agent-1")
            owner = _principal(sub="agent-1")
            schedule = await service.create_schedule(
                principal=owner,
                grant_id=grant.grant_id,
                interval_seconds=cfg.scheduler.min_interval_seconds,
            )

            run = await service.run_now(principal=owner, schedule_id=schedule.schedule_id)
            assert run.run_id.startswith(f"{schedule.schedule_id}:manual:")
            assert len(run.run_id.split(":")[-1]) == 12
            assert run.trigger_type == RunTriggerType.RUN_NOW
            assert run.late is False
            assert run.coalesced == 0
            assert launcher.calls[0]["trigger_type"] == RunTriggerType.RUN_NOW
            assert launcher.calls[0]["late"] is False
            assert launcher.calls[0]["coalesced"] == 0

            with pytest.raises(ConflictError):
                await service.run_now(principal=owner, schedule_id=schedule.schedule_id)

            assert await repo.find_active_runs_for_grant(grant.grant_id) == [run.run_id]

        asyncio.run(_run())


class TestScheduleRoutesAndWiring:
    def _build_client(
        self,
        principal: VerifiedPrincipal,
        *,
        clock: _FakeClock,
        grant_repo: InMemoryGrantRepository,
        sched_repo: InMemoryScheduleRunRepository,
        launcher: _RecordingLauncher,
        cancelled: list[str] | None = None,
    ) -> TestClient:
        cfg = load_config(profile="test")
        provider = DynamicDbCredentialProvider.from_config(
            cfg,
            refresh_fn=lambda: DbLease(
                lease_id="l-1", username="u", password="p", ttl_seconds=180
            ),
        )
        provider.update_lease(
            DbLease(lease_id="l-1", username="u", password="p", ttl_seconds=180)
        )

        async def _cancel(rid: str) -> None:
            if cancelled is not None:
                cancelled.append(rid)

        app = create_app(
            SchedulerDeps(
                cfg=cfg,
                clock=clock,
                credential_provider=provider,
                dbos_factory=lambda dbos_cfg: _FakeDbosRuntime(dbos_cfg),
                grant_repository=grant_repo,
                grant_cipher=InMemoryGrantCipher(),
                oidc_client=_FakeOidcClient(),
                auth_adapter=_FakeAuthAdapter(principal),  # type: ignore[arg-type]
                schedule_repository=sched_repo,
                run_launcher=launcher,
                workflow_canceller=_cancel if cancelled is not None else None,
                internal_auth_key_provider=_test_internal_key_provider,
            )
        )
        return TestClient(app)

    def test_schedule_and_run_routes_lifecycle_and_grant_revoke_wiring(self) -> None:
        t0 = datetime(2026, 12, 19, 10, 0, 0, tzinfo=UTC)
        clock = _FakeClock(t0)
        grant_repo = InMemoryGrantRepository()
        sched_repo = InMemoryScheduleRunRepository(grant_repo=grant_repo)
        launcher = _RecordingLauncher()
        cancelled: list[str] = []

        grant = asyncio.run(_make_active_grant(grant_repo, clock, owner_sub="agent-1"))
        owner = _principal(sub="agent-1")
        headers = {"Authorization": "Bearer fake-token"}

        with self._build_client(
            owner,
            clock=clock,
            grant_repo=grant_repo,
            sched_repo=sched_repo,
            launcher=launcher,
            cancelled=cancelled,
        ) as client:
            resp = client.post(
                "/api/v1/schedules",
                headers=headers,
                json={"grant_id": grant.grant_id, "interval_seconds": 30},
            )
            assert resp.status_code == 201
            sched_id = resp.json()["schedule_id"]

            # Unsigned internal action resolver request fails closed with 401.
            unauth = client.get(
                f"/internal/v1/grants/{grant.grant_id}/action",
                params={"offline_sid": grant.offline_sid, "schedule_id": sched_id},
            )
            assert unauth.status_code == 401

            # Signed internal action resolver endpoint returns grant action without secrets.
            sig = sign_internal_grant_action_request(
                key=_TEST_INTERNAL_KEY,
                grant_id=grant.grant_id,
                offline_sid=str(grant.offline_sid),
                schedule_id=sched_id,
                timestamp=int(clock.now().timestamp()),
            )
            act = client.get(
                f"/internal/v1/grants/{grant.grant_id}/action",
                params={"offline_sid": grant.offline_sid, "schedule_id": sched_id},
                headers={INTERNAL_AUTH_HEADER: sig},
            )
            assert act.status_code == 200
            assert act.json() == {"grant_id": grant.grant_id, "action": "triage_new_open_tickets"}

            listed = client.get("/api/v1/schedules", headers=headers)
            assert listed.status_code == 200
            assert len(listed.json()) == 1

            one = client.get(f"/api/v1/schedules/{sched_id}", headers=headers)
            assert one.status_code == 200
            assert one.json()["status"] == "ACTIVE"

            paused = client.post(f"/api/v1/schedules/{sched_id}/pause", headers=headers)
            assert paused.status_code == 200
            assert paused.json()["status"] == "PAUSED"

            resumed = client.post(f"/api/v1/schedules/{sched_id}/resume", headers=headers)
            assert resumed.status_code == 200
            assert resumed.json()["status"] == "ACTIVE"

            run_resp = client.post(f"/api/v1/schedules/{sched_id}/run-now", headers=headers)
            assert run_resp.status_code == 201
            run_id = run_resp.json()["run_id"]
            assert run_resp.json()["trigger_type"] == "run_now"
            assert run_resp.json()["coalesced"] == 0

            overlap_resp = client.post(f"/api/v1/schedules/{sched_id}/run-now", headers=headers)
            assert overlap_resp.status_code == 409

            runs_list = client.get("/api/v1/runs", headers=headers)
            assert runs_list.status_code == 200
            assert [r["run_id"] for r in runs_list.json()] == [run_id]

            run_get = client.get(f"/api/v1/runs/{run_id}", headers=headers)
            assert run_get.status_code == 200
            assert run_get.json()["run_id"] == run_id

            revoke_resp = client.post(f"/api/v1/grants/{grant.grant_id}/revoke", headers=headers)
            assert revoke_resp.status_code == 200
            assert cancelled == [run_id]

            # Active run is immediately marked CANCELLED and schedule ENDED.
            run_after = client.get(f"/api/v1/runs/{run_id}", headers=headers)
            assert run_after.status_code == 200
            assert run_after.json()["outcome"] == "CANCELLED"

            sched_after = client.get(f"/api/v1/schedules/{sched_id}", headers=headers)
            assert sched_after.status_code == 200
            assert sched_after.json()["status"] == "ENDED"

            # Revoked grant no longer resolves via internal action endpoint.
            sig_after = sign_internal_grant_action_request(
                key=_TEST_INTERNAL_KEY,
                grant_id=grant.grant_id,
                offline_sid=str(grant.offline_sid),
                schedule_id=None,
                timestamp=int(clock.now().timestamp()),
            )
            act_after = client.get(
                f"/internal/v1/grants/{grant.grant_id}/action",
                params={"offline_sid": grant.offline_sid},
                headers={INTERNAL_AUTH_HEADER: sig_after},
            )
            assert act_after.status_code == 404

    def test_routes_reject_wrong_azp_or_missing_permission(self) -> None:
        t0 = datetime(2026, 12, 19, 10, 0, 0, tzinfo=UTC)
        clock = _FakeClock(t0)
        grant_repo = InMemoryGrantRepository()
        sched_repo = InMemoryScheduleRunRepository(grant_repo=grant_repo)
        launcher = _RecordingLauncher()
        headers = {"Authorization": "Bearer fake-token"}

        wrong_azp = _principal(azp="ai-agent")
        with self._build_client(
            wrong_azp,
            clock=clock,
            grant_repo=grant_repo,
            sched_repo=sched_repo,
            launcher=launcher,
        ) as client:
            assert client.get("/api/v1/schedules", headers=headers).status_code == 403
            assert client.get("/api/v1/runs", headers=headers).status_code == 403

        no_perm = _principal(permissions=frozenset())
        with self._build_client(
            no_perm,
            clock=clock,
            grant_repo=grant_repo,
            sched_repo=sched_repo,
            launcher=launcher,
        ) as client:
            assert client.get("/api/v1/schedules", headers=headers).status_code == 403
            assert client.get("/api/v1/runs", headers=headers).status_code == 403
