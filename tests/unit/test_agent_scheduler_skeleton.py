"""Unit tests for T-18c: agent-scheduler config, migrations, dynamic DB engine, and FastAPI skeleton."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from alembic.script import ScriptDirectory
from fastapi.testclient import TestClient

from migrations.runner import MIGRATIONS_DIR, build_alembic_config, build_dbos_migration_url
from src.agent_scheduler.crypto import InMemoryGrantCipher
from src.agent_scheduler.db import (
    DynamicDbCredentialProvider,
    build_dbos_config,
    build_dbos_engine,
    build_sync_openbao_db_refresher,
)
from src.agent_scheduler.main import SchedulerDeps, create_app
from src.agent_scheduler.repository import (
    GrantRecord,
    GrantStatus,
    InMemoryGrantRepository,
)
from src.agent_scheduler.schedule_repository import (
    InMemoryScheduleRunRepository,
    RunTriggerType,
    ScheduleRecord,
)
from src.shared.config import load_config
from src.shared.schemas import DbLease, VerifiedPrincipal


def _lease(username: str, password: str) -> DbLease:
    return DbLease(
        lease_id=f"lease-{username}",
        username=username,
        password=password,
        ttl_seconds=180,
    )


class _FakeDbosRuntime:
    def __init__(self, dbos_cfg: dict[str, Any]) -> None:
        self.dbos_cfg = dbos_cfg
        self.launched = False
        self.destroyed = False

    def launch(self) -> None:
        self.launched = True

    def destroy(self) -> None:
        self.destroyed = True


class _FakeOpenBao:
    def __init__(self, *, healthy: bool = True) -> None:
        self.healthy = healthy


class _FakeOidcClient:
    async def exchange_authorization_code(self, *args: Any, **kwargs: Any) -> Any:
        raise NotImplementedError

    async def refresh_offline_token(self, *args: Any, **kwargs: Any) -> Any:
        raise NotImplementedError

    async def exchange_token_for_audience(self, *args: Any, **kwargs: Any) -> Any:
        raise NotImplementedError

    async def revoke_token(self, token: str) -> None:
        del token
        return None


class _FakeAuthAdapter:
    def __init__(self, principal: VerifiedPrincipal | None = None) -> None:
        self._principal = principal

    async def verify_access_token(
        self, _token: str, *, expected_audience: str
    ) -> VerifiedPrincipal:
        del expected_audience
        assert self._principal is not None
        return self._principal


class _AsyncRecordingLauncher:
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


async def _stub_internal_key() -> bytes:
    return b"test-internal-hmac-key-0123456789"


def _skeleton_app(
    *,
    cfg: Any,
    openbao_client: _FakeOpenBao,
    provider: DynamicDbCredentialProvider,
    engine: sa.Engine,
    factory: Any,
    grant_repo: InMemoryGrantRepository | None = None,
    sched_repo: InMemoryScheduleRunRepository | None = None,
    launcher: _AsyncRecordingLauncher | None = None,
    auth_adapter: _FakeAuthAdapter | None = None,
) -> Any:
    g_repo = grant_repo or InMemoryGrantRepository()
    s_repo = sched_repo or InMemoryScheduleRunRepository(grant_repo=g_repo)
    return create_app(
        SchedulerDeps(
            cfg=cfg,
            openbao_client=openbao_client,  # type: ignore[arg-type]
            credential_provider=provider,
            engine=engine,
            dbos_factory=factory,
            grant_repository=g_repo,
            grant_cipher=InMemoryGrantCipher(),
            oidc_client=_FakeOidcClient(),
            auth_adapter=auth_adapter or _FakeAuthAdapter(),  # type: ignore[arg-type]
            schedule_repository=s_repo,
            run_launcher=launcher,
            internal_auth_key_provider=_stub_internal_key,
        )
    )


class TestSchedulerConfig:
    def test_default_and_test_profile_scheduler_keys(self) -> None:
        default_cfg = load_config(profile="default")
        assert default_cfg.scheduler.min_interval_seconds == 900
        assert default_cfg.scheduler.max_grant_lifetime_seconds == 604800
        assert default_cfg.scheduler.dispatcher_poll_seconds == 15
        assert default_cfg.scheduler.approval_poll_seconds == 30
        assert default_cfg.scheduler.max_tickets_per_run == 25
        assert default_cfg.scheduler.max_tool_calls_per_run == 100
        assert default_cfg.scheduler.failure_pause_threshold == 3
        assert "triage_new_open_tickets" in default_cfg.scheduler.actions
        assert "propose_billing_refunds" in default_cfg.scheduler.actions

        test_cfg = load_config(profile="test")
        assert test_cfg.scheduler.min_interval_seconds == 10
        assert test_cfg.scheduler.max_grant_lifetime_seconds == 600
        assert test_cfg.scheduler.dispatcher_poll_seconds == 1
        assert test_cfg.scheduler.approval_poll_seconds == 1
        assert test_cfg.scheduler.max_tickets_per_run == 25

    def test_scheduler_grant_lifetime_cannot_exceed_offline_session_max(self) -> None:
        import json

        from src.shared.config import DEFAULT_CONFIG_PATH, AppConfig

        raw = json.loads(DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))
        raw["scheduler"]["max_grant_lifetime_seconds"] = (
            raw["oidc"]["offline_session_max_lifespan_seconds"] + 1
        )
        with pytest.raises(ValueError, match="max_grant_lifetime_seconds"):
            AppConfig.model_validate(raw)


class TestSchedulerMigrations:
    def test_scheduler_migration_structure_and_dbos_url(self) -> None:
        cfg = build_alembic_config("scheduler")
        script = ScriptDirectory.from_config(cfg)
        assert script.get_heads() == ["0003_one_inflight_run"]

        mig_0003 = (
            MIGRATIONS_DIR / "scheduler" / "versions" / "0003_one_inflight_run.py"
        ).read_text(encoding="utf-8")
        assert "uq_runs_one_inflight_per_schedule" in mig_0003
        assert "ix_runs_finished_at" in mig_0003

        mig_src = (
            MIGRATIONS_DIR / "scheduler" / "versions" / "0001_initial_scheduler.py"
        ).read_text(encoding="utf-8")
        for needle in (
            'SCHEMA = "scheduler"',
            '"grants"',
            '"schedules"',
            '"runs"',
            "uq_grants_active_owner_action",
            "status = 'ACTIVE'",
            "refresh_token_ciphertext",
            "pkce_verifier_ciphertext",
            "postgresql.JSONB",
            "postgresql.ARRAY",
        ):
            assert needle in mig_src, f"Missing {needle!r} in 0001_initial_scheduler.py"

        app_cfg = load_config(profile="default")
        url = build_dbos_migration_url(app_cfg, "pg-pass-placeholder")
        assert url.startswith("postgresql://postgres:pg-pass-placeholder@")
        assert url.endswith("/scheduler?sslmode=disable")


class TestDynamicCredentialProviderAndDbosConfig:
    def test_refreshes_lease_once_on_operational_error(self) -> None:
        leases = [_lease("v-role-1", "pw-1"), _lease("v-role-2", "pw-2")]
        attempts: list[tuple[str, str]] = []

        def _refresh() -> DbLease:
            return leases.pop(0)

        def _connect(**kwargs: Any) -> str:
            attempts.append((kwargs["user"], kwargs["password"]))
            if kwargs["user"] == "v-role-1":
                raise psycopg.OperationalError("password authentication failed")
            return f"connected:{kwargs['user']}"

        provider = DynamicDbCredentialProvider(
            host="postgres",
            port=5432,
            database="scheduler",
            sslmode="disable",
            connect_timeout_seconds=5,
            refresh_fn=_refresh,
            connect_fn=_connect,
        )
        conn = provider.connect()
        assert conn == "connected:v-role-2"
        assert attempts == [("v-role-1", "pw-1"), ("v-role-2", "pw-2")]
        assert provider.current_lease() is not None
        assert provider.current_lease().username == "v-role-2"

    def test_sync_openbao_refresher_does_not_deadlock_event_loop(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import httpx

        cfg = load_config(profile="test")

        class _TokenBao:
            def current_token_snapshot(self) -> str:
                return "tok-live"

            def current_db_lease(self, _role: str) -> DbLease | None:
                return None

            def register_db_lease(self, _role: str, _lease: DbLease) -> None:
                pass

        class _Resp:
            status_code = 200

            def json(self) -> dict[str, Any]:
                return {
                    "lease_id": "lease-sync-1",
                    "lease_duration": 180,
                    "data": {"username": "v-sync", "password": "pw-sync"},
                }

        monkeypatch.setattr(httpx, "get", lambda *_a, **_kw: _Resp())
        refresher = build_sync_openbao_db_refresher(cfg, _TokenBao(), "scheduler-role")  # type: ignore[arg-type]

        async def _inside_loop() -> DbLease:
            provider = DynamicDbCredentialProvider.from_config(
                cfg,
                refresh_fn=refresher,
                connect_fn=lambda **_kw: "ok",
            )
            assert provider.connect() == "ok"
            lease = provider.current_lease()
            assert lease is not None
            return lease

        lease = asyncio.run(_inside_loop())
        assert lease.username == "v-sync"

    def test_dbos_config_sets_run_migrations_false_and_engine(self) -> None:
        cfg = load_config(profile="test")
        provider = DynamicDbCredentialProvider.from_config(
            cfg,
            refresh_fn=lambda: _lease("v-1", "pw-1"),
        )
        engine = build_dbos_engine(provider, pool_size=2, max_overflow=1)
        try:
            dbos_cfg = build_dbos_config(cfg, engine)
            assert dbos_cfg["run_migrations"] is False
            assert dbos_cfg["dbos_system_schema"] == "dbos"
            assert dbos_cfg["system_database_engine"] is engine
            assert dbos_cfg["scheduler_polling_interval_sec"] == float(
                cfg.scheduler.dispatcher_poll_seconds
            )
        finally:
            engine.dispose()


class TestAgentSchedulerApp:
    def test_health_endpoint_ready_and_shutdown(self) -> None:
        cfg = load_config(profile="test")
        created: list[_FakeDbosRuntime] = []

        def _factory(dbos_cfg: dict[str, Any]) -> _FakeDbosRuntime:
            rt = _FakeDbosRuntime(dbos_cfg)
            created.append(rt)
            return rt

        dummy_engine = sa.create_engine("sqlite:///:memory:")
        provider = DynamicDbCredentialProvider.from_config(
            cfg,
            refresh_fn=lambda: _lease("v-1", "pw-1"),
        )
        try:
            app = _skeleton_app(
                cfg=cfg,
                openbao_client=_FakeOpenBao(healthy=True),
                provider=provider,
                engine=dummy_engine,
                factory=_factory,
            )
            with TestClient(app) as client:
                resp = client.get("/health")
                assert resp.status_code == 200
                assert resp.json() == {
                    "status": "ok",
                    "service": "agent-scheduler",
                    "db_ready": True,
                    "dbos_ready": True,
                }
                assert len(created) == 1
                assert created[0].launched is True
                assert created[0].dbos_cfg["run_migrations"] is False
                assert created[0].dbos_cfg["system_database_engine"] is dummy_engine

            assert created[0].destroyed is True
        finally:
            dummy_engine.dispose()

    def test_health_endpoint_503_when_openbao_unhealthy(self) -> None:
        cfg = load_config(profile="test")
        dummy_engine = sa.create_engine("sqlite:///:memory:")
        provider = DynamicDbCredentialProvider.from_config(
            cfg,
            refresh_fn=lambda: _lease("v-1", "pw-1"),
        )
        try:
            app = _skeleton_app(
                cfg=cfg,
                openbao_client=_FakeOpenBao(healthy=False),
                provider=provider,
                engine=dummy_engine,
                factory=_FakeDbosRuntime,
            )
            with TestClient(app) as client:
                resp = client.get("/health")
                assert resp.status_code == 503
                assert resp.json()["status"] == "unhealthy"
        finally:
            dummy_engine.dispose()

    def test_startup_fails_fast_when_required_collaborators_missing(self) -> None:
        cfg = load_config(profile="test")
        dummy_engine = sa.create_engine("sqlite:///:memory:")
        provider = DynamicDbCredentialProvider.from_config(
            cfg,
            refresh_fn=lambda: _lease("v-1", "pw-1"),
        )
        try:
            app = create_app(
                SchedulerDeps(
                    cfg=cfg,
                    openbao_client=_FakeOpenBao(healthy=True),  # type: ignore[arg-type]
                    credential_provider=provider,
                    engine=dummy_engine,
                    dbos_factory=_FakeDbosRuntime,
                )
            )
            with pytest.raises(RuntimeError, match="missing required collaborators"):
                with TestClient(app):
                    pass
        finally:
            dummy_engine.dispose()

    def test_run_now_with_default_run_launcher_does_not_500(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from src.agent_scheduler import workflow as wf_mod

        started: list[str] = []

        async def _fake_start(
            *,
            run_id: str,
            schedule: ScheduleRecord,
            grant: GrantRecord,
            trigger_type: RunTriggerType,
            slot: datetime | None,
            late: bool,
            coalesced: int,
        ) -> None:
            del schedule, grant, trigger_type, slot, late, coalesced
            started.append(run_id)

        monkeypatch.setattr(wf_mod.DbosRunLauncher, "__call__", lambda _self, **kw: _fake_start(**kw))
        cfg = load_config(profile="test")
        now = datetime.now(UTC)
        grant_repo = InMemoryGrantRepository()
        sched_repo = InMemoryScheduleRunRepository(grant_repo=grant_repo)
        grant = asyncio.run(
            grant_repo.create_grant(
                GrantRecord(
                    grant_id="gr-default-1",
                    owner_sub="agent-1",
                    action="triage_new_open_tickets",
                    scopes=("tickets:read_all", "tickets:triage"),
                    offline_sid="sid-1",
                    refresh_token_ciphertext="enc:rt",
                    status=GrantStatus.ACTIVE,
                    created_at=now,
                    expires_at=now + timedelta(seconds=300),
                )
            )
        )
        principal = VerifiedPrincipal(
            sub="agent-1",
            azp="web-app",
            aud=["agent-scheduler-api"],
            sid="sess-1",
            email="agent-1@support.local",
            email_verified=True,
            roles=frozenset({"support_agent"}),
            scopes=frozenset({"openid", "grants:manage"}),
            effective_permissions=frozenset({"grants:manage"}),
            exp=int((now + timedelta(minutes=10)).timestamp()),
        )
        dummy_engine = sa.create_engine("sqlite:///:memory:")
        provider = DynamicDbCredentialProvider.from_config(
            cfg,
            refresh_fn=lambda: _lease("v-1", "pw-1"),
        )
        try:
            # run_launcher intentionally omitted -> defaults to real DbosRunLauncher
            app = _skeleton_app(
                cfg=cfg,
                openbao_client=_FakeOpenBao(healthy=True),
                provider=provider,
                engine=dummy_engine,
                factory=_FakeDbosRuntime,
                grant_repo=grant_repo,
                sched_repo=sched_repo,
                auth_adapter=_FakeAuthAdapter(principal),
            )
            with TestClient(app) as client:
                s_resp = client.post(
                    "/api/v1/schedules",
                    headers={"Authorization": "Bearer fake"},
                    json={"grant_id": grant.grant_id, "interval_seconds": 60},
                )
                assert s_resp.status_code == 201
                sid = s_resp.json()["schedule_id"]
                r_resp = client.post(
                    f"/api/v1/schedules/{sid}/run-now",
                    headers={"Authorization": "Bearer fake"},
                )
                assert r_resp.status_code == 201
                assert started == [r_resp.json()["run_id"]]
        finally:
            dummy_engine.dispose()
