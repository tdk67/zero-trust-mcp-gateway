"""Unit tests for T-18c: agent-scheduler config, migrations, dynamic DB engine, and FastAPI skeleton."""

from __future__ import annotations

from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from alembic.script import ScriptDirectory
from fastapi.testclient import TestClient

from migrations.runner import MIGRATIONS_DIR, build_alembic_config, build_dbos_migration_url
from src.agent_scheduler.db import (
    DynamicDbCredentialProvider,
    build_dbos_config,
    build_dbos_engine,
)
from src.agent_scheduler.main import create_app
from src.shared.config import load_config
from src.shared.schemas import DbLease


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
        assert script.get_heads() == ["0001_initial_scheduler"]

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
            app = create_app(
                cfg=cfg,
                openbao_client=_FakeOpenBao(healthy=True),  # type: ignore[arg-type]
                credential_provider=provider,
                engine=dummy_engine,
                dbos_factory=_factory,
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
            app = create_app(
                cfg=cfg,
                openbao_client=_FakeOpenBao(healthy=False),  # type: ignore[arg-type]
                credential_provider=provider,
                engine=dummy_engine,
                dbos_factory=_FakeDbosRuntime,
            )
            with TestClient(app) as client:
                resp = client.get("/health")
                assert resp.status_code == 503
                assert resp.json()["status"] == "unhealthy"
        finally:
            dummy_engine.dispose()
