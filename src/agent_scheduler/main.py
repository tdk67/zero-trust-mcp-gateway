"""FastAPI application entrypoint and DBOS/OpenBao lifecycle wiring for agent-scheduler."""

from __future__ import annotations

import asyncio
import logging
import os
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import asynccontextmanager, suppress
from typing import Any, Protocol

import sqlalchemy as sa
from dbos import DBOS, DBOSConfig
from fastapi import FastAPI
from fastapi.responses import JSONResponse

from src.agent_scheduler.adapters import JevDecisionAdapter, build_decision_adapter
from src.agent_scheduler.crypto import GrantCipherPort, OpenBaoGrantCipher
from src.agent_scheduler.db import (
    DynamicDbCredentialProvider,
    build_dbos_config,
    build_dbos_engine,
    build_sync_openbao_db_refresher,
    check_engine_ready,
)
from src.agent_scheduler.dispatcher import Dispatcher, RunLauncher
from src.agent_scheduler.grant_routes import build_grant_router, build_internal_router
from src.agent_scheduler.grant_service import GrantService
from src.agent_scheduler.mcp_tool_caller import SchedulerMcpToolCaller
from src.agent_scheduler.oidc_client import (
    KeycloakOfflineOidcClient,
    OfflineOidcClientPort,
)
from src.agent_scheduler.repository import GrantRepository, PostgresGrantRepository
from src.agent_scheduler.schedule_repository import (
    PostgresScheduleRunRepository,
    RunOutcome,
    ScheduleRunRepository,
)
from src.agent_scheduler.schedule_routes import build_run_router, build_schedule_router
from src.agent_scheduler.schedule_service import ScheduleService
from src.agent_scheduler.workflow import (
    DbosRunLauncher,
    WorkflowRuntime,
    clear_workflow_runtime,
    set_workflow_runtime,
)
from src.ai_agent.mcp_client import GatewayMcpClient
from src.shared.config import AppConfig, load_config
from src.shared.db_pool import HotSwappableAsyncpgPool
from src.shared.jwt_auth import JwtAuthAdapter
from src.shared.openbao_client import OpenBaoClient
from src.shared.ports import ClockPort, DecisionPort, SystemClock
from src.shared.schemas import DbLease
from src.shared.service_runtime import (
    make_openbao_secret_provider,
    register_service_error_handler,
    startup_openbao_from_config,
)

log = logging.getLogger(__name__)


class DbosRuntime(Protocol):
    """Minimal DBOS runtime lifecycle contract for dependency injection in tests."""

    def launch(self) -> None: ...
    def destroy(self) -> None: ...


class _RealDbosRuntime:
    def __init__(self, dbos_cfg: DBOSConfig) -> None:
        self._dbos = DBOS(config=dbos_cfg)

    def launch(self) -> None:
        DBOS.launch()

    def destroy(self) -> None:
        DBOS.destroy()


class _RuntimeState:
    def __init__(
        self,
        *,
        cfg: AppConfig,
        clock: ClockPort,
        openbao_client: OpenBaoClient | None = None,
        credential_provider: DynamicDbCredentialProvider | None = None,
        engine: sa.Engine | None = None,
        scheduler_pool: HotSwappableAsyncpgPool | None = None,
        dbos_factory: Callable[[DBOSConfig], DbosRuntime] | None = None,
        health_check: Callable[[], dict[str, bool]] | None = None,
        grant_repository: GrantRepository | None = None,
        grant_cipher: GrantCipherPort | None = None,
        oidc_client: OfflineOidcClientPort | None = None,
        auth_adapter: JwtAuthAdapter | None = None,
        grant_service: GrantService | None = None,
        active_run_finder: Callable[[str], Awaitable[Sequence[str]]] | None = None,
        workflow_canceller: Callable[[str], Awaitable[None]] | None = None,
        schedule_repository: ScheduleRunRepository | None = None,
        schedule_service: ScheduleService | None = None,
        dispatcher: Dispatcher | None = None,
        run_launcher: RunLauncher | None = None,
        mcp_client: GatewayMcpClient | None = None,
        decision_port: DecisionPort | None = None,
    ) -> None:
        self.cfg = cfg
        self.clock = clock
        self.openbao_client = openbao_client
        self.credential_provider = credential_provider
        self.engine = engine
        self.scheduler_pool = scheduler_pool
        self.dbos_factory = dbos_factory
        self.health_check = health_check
        self.grant_repository = grant_repository
        self.grant_cipher = grant_cipher
        self.oidc_client = oidc_client
        self.auth_adapter = auth_adapter
        self.grant_service = grant_service
        self.active_run_finder = active_run_finder
        self.workflow_canceller = workflow_canceller
        self.schedule_repository = schedule_repository
        self.schedule_service = schedule_service
        self.dispatcher = dispatcher
        self.run_launcher = run_launcher
        self.mcp_client = mcp_client
        self.decision_port = decision_port
        self.tool_caller: SchedulerMcpToolCaller | None = None
        self.dbos_runtime: DbosRuntime | None = None
        self.dispatcher_task: asyncio.Task[None] | None = None
        self.owns_openbao = False
        self.owns_engine = False
        self.owns_pool = False
        self.owns_oidc_client = False
        self.owns_auth_adapter = False
        self.owns_mcp_client = False
        self.owns_decision_port = False
        self.db_ready = False
        self.dbos_ready = False


def create_app(
    *,
    cfg: AppConfig | None = None,
    clock: ClockPort | None = None,
    openbao_client: OpenBaoClient | None = None,
    credential_provider: DynamicDbCredentialProvider | None = None,
    engine: sa.Engine | None = None,
    scheduler_pool: HotSwappableAsyncpgPool | None = None,
    dbos_factory: Callable[[DBOSConfig], DbosRuntime] | None = None,
    health_check: Callable[[], dict[str, bool]] | None = None,
    grant_repository: GrantRepository | None = None,
    grant_cipher: GrantCipherPort | None = None,
    oidc_client: OfflineOidcClientPort | None = None,
    auth_adapter: JwtAuthAdapter | None = None,
    grant_service: GrantService | None = None,
    active_run_finder: Callable[[str], Awaitable[Sequence[str]]] | None = None,
    workflow_canceller: Callable[[str], Awaitable[None]] | None = None,
    schedule_repository: ScheduleRunRepository | None = None,
    schedule_service: ScheduleService | None = None,
    dispatcher: Dispatcher | None = None,
    run_launcher: RunLauncher | None = None,
    mcp_client: GatewayMcpClient | None = None,
    decision_port: DecisionPort | None = None,
) -> FastAPI:
    """Build the agent-scheduler FastAPI app with optional test-double dependencies."""
    resolved_cfg = cfg if cfg is not None else load_config()
    resolved_clock = clock if clock is not None else SystemClock()
    state = _RuntimeState(
        cfg=resolved_cfg,
        clock=resolved_clock,
        openbao_client=openbao_client,
        credential_provider=credential_provider,
        engine=engine,
        scheduler_pool=scheduler_pool,
        dbos_factory=dbos_factory,
        health_check=health_check,
        grant_repository=grant_repository,
        grant_cipher=grant_cipher,
        oidc_client=oidc_client,
        auth_adapter=auth_adapter,
        grant_service=grant_service,
        active_run_finder=active_run_finder,
        workflow_canceller=workflow_canceller,
        schedule_repository=schedule_repository,
        schedule_service=schedule_service,
        dispatcher=dispatcher,
        run_launcher=run_launcher,
        mcp_client=mcp_client,
        decision_port=decision_port,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        scheduler_role = resolved_cfg.openbao.db_roles.scheduler

        if state.openbao_client is None and state.credential_provider is None:
            bao = await startup_openbao_from_config(resolved_cfg, resolved_clock)
            state.openbao_client = bao
            state.owns_openbao = True

        needs_pool = (
            state.scheduler_pool is None
            and (state.grant_repository is None or state.schedule_repository is None)
        )
        if needs_pool and isinstance(state.openbao_client, OpenBaoClient):
            bao_for_pool = state.openbao_client
            state.scheduler_pool = HotSwappableAsyncpgPool.from_config(
                resolved_cfg,
                database=resolved_cfg.services.postgres.databases.scheduler,
                lease_refresher=lambda: bao_for_pool.get_db_credentials(scheduler_role),
            )
            state.owns_pool = True

        if state.credential_provider is None:
            if state.openbao_client is None:
                raise RuntimeError("agent-scheduler startup failed: OpenBao client missing")
            bao_ref = state.openbao_client
            sync_refresh = build_sync_openbao_db_refresher(
                resolved_cfg, bao_ref, scheduler_role
            )
            provider = DynamicDbCredentialProvider.from_config(
                resolved_cfg,
                refresh_fn=sync_refresh,
            )

            async def _on_lease_change(lease: DbLease) -> None:
                provider.update_lease(lease)
                if state.scheduler_pool is not None:
                    await state.scheduler_pool.swap_lease(lease)

            bao_ref.set_db_lease_change_callback(_on_lease_change, role=scheduler_role)
            initial_lease = await bao_ref.get_db_credentials(scheduler_role)
            provider.update_lease(initial_lease)
            if state.scheduler_pool is not None:
                await state.scheduler_pool.swap_lease(initial_lease)
            state.credential_provider = provider
        elif state.scheduler_pool is not None and state.owns_pool:
            initial = state.credential_provider.current_lease()
            if initial is not None:
                await state.scheduler_pool.swap_lease(initial)

        if state.engine is None:
            state.engine = build_dbos_engine(
                state.credential_provider,
                pool_size=resolved_cfg.openbao.db_pool_min_size,
                max_overflow=max(
                    0,
                    resolved_cfg.openbao.db_pool_max_size
                    - resolved_cfg.openbao.db_pool_min_size,
                ),
            )
            state.owns_engine = True

        if state.grant_repository is None and state.scheduler_pool is not None:
            state.grant_repository = PostgresGrantRepository(state.scheduler_pool)
        if state.schedule_repository is None and state.scheduler_pool is not None:
            state.schedule_repository = PostgresScheduleRunRepository(state.scheduler_pool)
        if state.active_run_finder is None and state.schedule_repository is not None:
            state.active_run_finder = state.schedule_repository.find_active_runs_for_grant
        if state.grant_cipher is None and isinstance(state.openbao_client, OpenBaoClient):
            state.grant_cipher = OpenBaoGrantCipher(
                state.openbao_client,
                key_name=resolved_cfg.openbao.delegation_transit_key_name,
            )
        if state.oidc_client is None and isinstance(state.openbao_client, OpenBaoClient):
            state.oidc_client = KeycloakOfflineOidcClient.from_config(
                resolved_cfg,
                client_secret_provider=make_openbao_secret_provider(
                    state.openbao_client,
                    resolved_cfg.oidc.client_ids.agent_scheduler,
                ),
            )
            state.owns_oidc_client = True
        if state.auth_adapter is None and isinstance(state.openbao_client, OpenBaoClient):
            state.auth_adapter = JwtAuthAdapter.from_config(
                resolved_cfg,
                clock=resolved_clock,
            )
            state.owns_auth_adapter = True

        if state.run_launcher is None:
            state.run_launcher = DbosRunLauncher()
        if state.workflow_canceller is None:
            state.workflow_canceller = DBOS.cancel_workflow_async

        if (
            state.grant_service is None
            and state.grant_repository is not None
            and state.grant_cipher is not None
            and state.oidc_client is not None
        ):
            sched_repo_ref = state.schedule_repository

            async def _on_grant_revoked(
                grant_id: str, cancelled_run_ids: Sequence[str]
            ) -> None:
                if sched_repo_ref is None:
                    return
                await sched_repo_ref.end_schedules_for_grant(grant_id)
                now = resolved_clock.now()
                for rid in cancelled_run_ids:
                    existing = await sched_repo_ref.get_run(rid)
                    if existing is not None and existing.finished_at is None:
                        await sched_repo_ref.update_run(
                            rid,
                            outcome=RunOutcome.CANCELLED,
                            finished_at=now,
                            report={"reason": "grant_revoked"},
                        )

            state.grant_service = GrantService(
                cfg=resolved_cfg,
                repository=state.grant_repository,
                cipher=state.grant_cipher,
                oidc_client=state.oidc_client,
                clock=resolved_clock,
                active_run_finder=state.active_run_finder,
                workflow_canceller=state.workflow_canceller,
                on_grant_revoked=_on_grant_revoked,
            )
        if (
            state.schedule_service is None
            and state.schedule_repository is not None
            and state.grant_repository is not None
        ):
            state.schedule_service = ScheduleService(
                cfg=resolved_cfg,
                repository=state.schedule_repository,
                grant_repository=state.grant_repository,
                clock=resolved_clock,
                run_launcher=state.run_launcher,
            )
        if (
            state.dispatcher is None
            and state.schedule_repository is not None
            and state.grant_repository is not None
        ):
            state.dispatcher = Dispatcher(
                cfg=resolved_cfg,
                repo=state.schedule_repository,
                grant_repo=state.grant_repository,
                clock=resolved_clock,
                run_launcher=state.run_launcher,
            )

        if state.mcp_client is None:
            state.mcp_client = GatewayMcpClient(resolved_cfg)
            state.owns_mcp_client = True
        if state.decision_port is None:
            state.decision_port = build_decision_adapter(resolved_cfg, env=os.environ)
            state.owns_decision_port = True

        # Fail fast if any mandatory scheduler collaborator is missing.
        missing: list[str] = []
        if state.grant_service is None:
            missing.append("grant_service")
        if state.schedule_service is None:
            missing.append("schedule_service")
        if state.dispatcher is None:
            missing.append("dispatcher")
        if state.run_launcher is None:
            missing.append("run_launcher")
        if state.workflow_canceller is None:
            missing.append("workflow_canceller")
        if state.grant_repository is None:
            missing.append("grant_repository")
        if state.schedule_repository is None:
            missing.append("schedule_repository")
        if missing:
            raise RuntimeError(
                f"agent-scheduler startup failed: missing required collaborators: {missing}"
            )

        state.tool_caller = SchedulerMcpToolCaller(
            grant_service=state.grant_service,
            gateway_client=state.mcp_client,
        )

        # Register workflow runtime BEFORE DBOS.launch() so crash recovery has dependencies.
        set_workflow_runtime(
            WorkflowRuntime(
                cfg=resolved_cfg,
                grant_repo=state.grant_repository,
                grant_service=state.grant_service,
                schedule_repo=state.schedule_repository,
                dispatcher=state.dispatcher,
                tool_caller=state.tool_caller,
                decision_port=state.decision_port,
            )
        )

        dbos_cfg = build_dbos_config(resolved_cfg, state.engine)
        factory = state.dbos_factory if state.dbos_factory is not None else _RealDbosRuntime
        runtime = factory(dbos_cfg)
        runtime.launch()
        state.dbos_runtime = runtime
        state.dbos_ready = True
        state.db_ready = (
            await asyncio.to_thread(check_engine_ready, state.engine)
            if state.owns_engine
            else True
        )

        dispatcher_ref = state.dispatcher
        poll_interval = float(resolved_cfg.scheduler.dispatcher_poll_seconds)

        async def _dispatcher_loop() -> None:
            while True:
                try:
                    await dispatcher_ref.tick()
                except asyncio.CancelledError:
                    raise
                except Exception:
                    log.exception("agent-scheduler dispatcher tick failed")
                await asyncio.sleep(poll_interval)

        state.dispatcher_task = asyncio.create_task(
            _dispatcher_loop(), name="agent-scheduler-dispatcher-loop"
        )

        try:
            yield
        finally:
            state.dbos_ready = False
            state.db_ready = False
            if state.dispatcher_task is not None:
                state.dispatcher_task.cancel()
                with suppress(asyncio.CancelledError):
                    await state.dispatcher_task
            clear_workflow_runtime()
            if state.owns_mcp_client and state.mcp_client is not None:
                await state.mcp_client.aclose()
            if state.owns_decision_port and isinstance(
                state.decision_port, JevDecisionAdapter
            ):
                await state.decision_port.aclose()
            if state.owns_oidc_client and isinstance(
                state.oidc_client, KeycloakOfflineOidcClient
            ):
                await state.oidc_client.aclose()
            if state.owns_auth_adapter and state.auth_adapter is not None:
                await state.auth_adapter.aclose()
            if state.dbos_runtime is not None:
                state.dbos_runtime.destroy()
            if state.owns_pool and state.scheduler_pool is not None:
                await state.scheduler_pool.close()
            if state.owns_engine and state.engine is not None:
                state.engine.dispose()
            if state.owns_openbao and state.openbao_client is not None:
                await state.openbao_client.aclose()

    app = FastAPI(title="agent-scheduler", lifespan=lifespan)
    register_service_error_handler(app)

    def _get_grant_service() -> GrantService:
        if state.grant_service is None:
            raise RuntimeError("GrantService is not initialized")
        return state.grant_service

    def _get_schedule_service() -> ScheduleService:
        if state.schedule_service is None:
            raise RuntimeError("ScheduleService is not initialized")
        return state.schedule_service

    def _get_auth_adapter() -> JwtAuthAdapter:
        if state.auth_adapter is None:
            raise RuntimeError("JwtAuthAdapter is not initialized")
        return state.auth_adapter

    app.include_router(
        build_grant_router(
            cfg=resolved_cfg,
            get_grant_service=_get_grant_service,
            get_auth_adapter=_get_auth_adapter,
        )
    )
    app.include_router(
        build_internal_router(
            get_grant_service=_get_grant_service,
            get_schedule_service=_get_schedule_service,
        )
    )
    app.include_router(
        build_schedule_router(
            cfg=resolved_cfg,
            get_schedule_service=_get_schedule_service,
            get_auth_adapter=_get_auth_adapter,
        )
    )
    app.include_router(
        build_run_router(
            cfg=resolved_cfg,
            get_schedule_service=_get_schedule_service,
            get_auth_adapter=_get_auth_adapter,
        )
    )

    @app.get("/health")
    async def health() -> JSONResponse:
        if state.health_check is not None:
            checks = state.health_check()
            db_ready = bool(checks.get("db_ready", False))
            dbos_ready = bool(checks.get("dbos_ready", False))
        else:
            db_ready = state.db_ready
            dbos_ready = state.dbos_ready

        bao_healthy = (
            True if state.openbao_client is None else state.openbao_client.healthy
        )
        ok = db_ready and dbos_ready and bao_healthy
        payload: dict[str, Any] = {
            "status": "ok" if ok else "unhealthy",
            "service": "agent-scheduler",
            "db_ready": db_ready,
            "dbos_ready": dbos_ready,
        }
        return JSONResponse(status_code=200 if ok else 503, content=payload)

    return app
