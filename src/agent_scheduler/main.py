"""FastAPI application entrypoint and DBOS/OpenBao lifecycle wiring for agent-scheduler."""

from __future__ import annotations

import asyncio
import logging
import os
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass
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
from src.agent_scheduler.dispatcher import Dispatcher, RunLauncher, WorkflowStatusReader
from src.agent_scheduler.grant_routes import build_grant_router, build_internal_router
from src.agent_scheduler.grant_service import GrantService
from src.agent_scheduler.mcp_tool_caller import SchedulerMcpToolCaller
from src.agent_scheduler.oidc_client import (
    KeycloakOfflineOidcClient,
    OfflineOidcClientPort,
)
from src.agent_scheduler.repository import GrantRepository, PostgresGrantRepository
from src.agent_scheduler.run_finalizer import RunFinalizer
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
    dbos_workflow_status_reader,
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
    LazyKeyProvider,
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


@dataclass(slots=True)
class SchedulerDeps:
    """Optional dependency overrides for `create_app` (production leaves all fields None)."""

    cfg: AppConfig | None = None
    clock: ClockPort | None = None
    openbao_client: OpenBaoClient | None = None
    credential_provider: DynamicDbCredentialProvider | None = None
    engine: sa.Engine | None = None
    scheduler_pool: HotSwappableAsyncpgPool | None = None
    dbos_factory: Callable[[DBOSConfig], DbosRuntime] | None = None
    health_check: Callable[[], dict[str, bool]] | None = None
    grant_repository: GrantRepository | None = None
    grant_cipher: GrantCipherPort | None = None
    oidc_client: OfflineOidcClientPort | None = None
    auth_adapter: JwtAuthAdapter | None = None
    grant_service: GrantService | None = None
    active_run_finder: Callable[[str], Awaitable[Sequence[str]]] | None = None
    workflow_canceller: Callable[[str], Awaitable[None]] | None = None
    workflow_status_reader: WorkflowStatusReader | None = None
    schedule_repository: ScheduleRunRepository | None = None
    schedule_service: ScheduleService | None = None
    dispatcher: Dispatcher | None = None
    run_launcher: RunLauncher | None = None
    mcp_client: GatewayMcpClient | None = None
    decision_port: DecisionPort | None = None
    internal_auth_key_provider: Callable[[], Awaitable[bytes]] | None = None


def create_app(deps: SchedulerDeps | None = None) -> FastAPI:
    """Build the agent-scheduler FastAPI app with optional test-double dependencies."""
    d = deps if deps is not None else SchedulerDeps()
    resolved_cfg = d.cfg if d.cfg is not None else load_config()
    resolved_clock = d.clock if d.clock is not None else SystemClock()
    db_ready = False
    dbos_ready = False
    is_real_dbos = d.dbos_factory is None

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        nonlocal db_ready, dbos_ready
        cleanups: list[Callable[[], Awaitable[None]]] = []
        scheduler_role = resolved_cfg.openbao.db_roles.scheduler
        owns_engine = False
        owns_pool = False

        try:
            if d.openbao_client is None and d.credential_provider is None:
                bao = await startup_openbao_from_config(resolved_cfg, resolved_clock)
                d.openbao_client = bao
                cleanups.append(bao.aclose)

            needs_pool = d.scheduler_pool is None and (
                d.grant_repository is None or d.schedule_repository is None
            )
            if needs_pool and isinstance(d.openbao_client, OpenBaoClient):
                bao_for_pool = d.openbao_client
                pool = HotSwappableAsyncpgPool.from_config(
                    resolved_cfg,
                    database=resolved_cfg.services.postgres.databases.scheduler,
                    lease_refresher=lambda: bao_for_pool.get_db_credentials(scheduler_role),
                )
                d.scheduler_pool = pool
                owns_pool = True
                cleanups.append(pool.close)

            if d.credential_provider is None:
                if d.openbao_client is None:
                    raise RuntimeError("agent-scheduler startup failed: OpenBao client missing")
                bao_ref = d.openbao_client
                running_loop = asyncio.get_running_loop()
                provider_holder: dict[str, DynamicDbCredentialProvider] = {}

                async def _on_lease_change(lease: DbLease) -> None:
                    holder = provider_holder.get("provider")
                    if holder is not None:
                        holder.update_lease(lease)
                    if d.scheduler_pool is not None:
                        await d.scheduler_pool.swap_lease(lease)

                sync_refresh = build_sync_openbao_db_refresher(
                    resolved_cfg,
                    bao_ref,
                    scheduler_role,
                    loop=running_loop,
                    on_lease_refreshed=_on_lease_change,
                )
                provider = DynamicDbCredentialProvider.from_config(
                    resolved_cfg,
                    refresh_fn=sync_refresh,
                )
                provider_holder["provider"] = provider
                bao_ref.set_db_lease_change_callback(_on_lease_change, role=scheduler_role)
                initial_lease = await bao_ref.get_db_credentials(scheduler_role)
                provider.update_lease(initial_lease)
                if d.scheduler_pool is not None:
                    await d.scheduler_pool.swap_lease(initial_lease)
                d.credential_provider = provider
            elif d.scheduler_pool is not None and owns_pool:
                initial = d.credential_provider.current_lease()
                if initial is not None:
                    await d.scheduler_pool.swap_lease(initial)

            if d.engine is None:
                engine = build_dbos_engine(
                    d.credential_provider,
                    pool_size=resolved_cfg.openbao.db_pool_min_size,
                    max_overflow=max(
                        0,
                        resolved_cfg.openbao.db_pool_max_size
                        - resolved_cfg.openbao.db_pool_min_size,
                    ),
                )
                d.engine = engine
                owns_engine = True

                async def _dispose_engine() -> None:
                    engine.dispose()

                cleanups.append(_dispose_engine)

            if d.grant_repository is None and d.scheduler_pool is not None:
                d.grant_repository = PostgresGrantRepository(d.scheduler_pool)
            if d.schedule_repository is None and d.scheduler_pool is not None:
                d.schedule_repository = PostgresScheduleRunRepository(d.scheduler_pool)
            if d.active_run_finder is None and d.schedule_repository is not None:
                d.active_run_finder = d.schedule_repository.find_active_runs_for_grant
            if d.grant_cipher is None and isinstance(d.openbao_client, OpenBaoClient):
                d.grant_cipher = OpenBaoGrantCipher(
                    d.openbao_client,
                    key_name=resolved_cfg.openbao.delegation_transit_key_name,
                )
            if d.internal_auth_key_provider is None and isinstance(
                d.openbao_client, OpenBaoClient
            ):
                bao_auth = d.openbao_client
                d.internal_auth_key_provider = LazyKeyProvider(
                    bao_auth.get_scheduler_internal_auth_key
                )
            if d.oidc_client is None and isinstance(d.openbao_client, OpenBaoClient):
                oidc = KeycloakOfflineOidcClient.from_config(
                    resolved_cfg,
                    client_secret_provider=make_openbao_secret_provider(
                        d.openbao_client,
                        resolved_cfg.oidc.client_ids.agent_scheduler,
                    ),
                )
                d.oidc_client = oidc
                cleanups.append(oidc.aclose)
            if d.auth_adapter is None and isinstance(d.openbao_client, OpenBaoClient):
                auth_adapter = JwtAuthAdapter.from_config(
                    resolved_cfg,
                    clock=resolved_clock,
                )
                d.auth_adapter = auth_adapter
                cleanups.append(auth_adapter.aclose)

            if d.run_launcher is None:
                d.run_launcher = DbosRunLauncher()
            if d.workflow_canceller is None:
                d.workflow_canceller = DBOS.cancel_workflow_async
            if d.workflow_status_reader is None and is_real_dbos:
                d.workflow_status_reader = dbos_workflow_status_reader

            if (
                d.grant_service is None
                and d.grant_repository is not None
                and d.grant_cipher is not None
                and d.oidc_client is not None
            ):
                sched_repo_ref = d.schedule_repository

                async def _on_grant_revoked(
                    grant_id: str, cancelled_run_ids: Sequence[str]
                ) -> None:
                    if sched_repo_ref is None:
                        return
                    await sched_repo_ref.end_schedules_for_grant(grant_id)
                    now = resolved_clock.now()
                    for rid in cancelled_run_ids:
                        await sched_repo_ref.finish_run_if_unfinished(
                            rid,
                            outcome=RunOutcome.CANCELLED,
                            finished_at=now,
                            report={"reason": "grant_revoked"},
                        )

                d.grant_service = GrantService(
                    cfg=resolved_cfg,
                    repository=d.grant_repository,
                    cipher=d.grant_cipher,
                    oidc_client=d.oidc_client,
                    clock=resolved_clock,
                    active_run_finder=d.active_run_finder,
                    workflow_canceller=d.workflow_canceller,
                    on_grant_revoked=_on_grant_revoked,
                )
            shared_finalizer: RunFinalizer | None = None
            if d.schedule_repository is not None:
                shared_finalizer = RunFinalizer(
                    cfg=resolved_cfg,
                    repo=d.schedule_repository,
                    clock=resolved_clock,
                    workflow_status_reader=d.workflow_status_reader,
                )
            if (
                d.schedule_service is None
                and d.schedule_repository is not None
                and d.grant_repository is not None
            ):
                d.schedule_service = ScheduleService(
                    cfg=resolved_cfg,
                    repository=d.schedule_repository,
                    grant_repository=d.grant_repository,
                    clock=resolved_clock,
                    run_launcher=d.run_launcher,
                    run_finalizer=shared_finalizer,
                )
            if (
                d.dispatcher is None
                and d.schedule_repository is not None
                and d.grant_repository is not None
            ):
                d.dispatcher = Dispatcher(
                    cfg=resolved_cfg,
                    repo=d.schedule_repository,
                    grant_repo=d.grant_repository,
                    clock=resolved_clock,
                    run_launcher=d.run_launcher,
                    workflow_status_reader=d.workflow_status_reader,
                    run_finalizer=shared_finalizer,
                )

            if d.mcp_client is None:
                mcp_client = GatewayMcpClient(resolved_cfg)
                d.mcp_client = mcp_client
                cleanups.append(mcp_client.aclose)
            if d.decision_port is None:
                decision_port = build_decision_adapter(resolved_cfg, env=os.environ)
                d.decision_port = decision_port
                if isinstance(decision_port, JevDecisionAdapter):
                    cleanups.append(decision_port.aclose)

            # Fail fast if any mandatory scheduler collaborator is missing.
            missing: list[str] = []
            for name, obj in (
                ("grant_service", d.grant_service),
                ("schedule_service", d.schedule_service),
                ("dispatcher", d.dispatcher),
                ("run_launcher", d.run_launcher),
                ("workflow_canceller", d.workflow_canceller),
                ("grant_repository", d.grant_repository),
                ("schedule_repository", d.schedule_repository),
                ("internal_auth_key_provider", d.internal_auth_key_provider),
            ):
                if obj is None:
                    missing.append(name)
            if missing:
                raise RuntimeError(
                    f"agent-scheduler startup failed: missing required collaborators: {missing}"
                )

            assert d.grant_service is not None
            assert d.grant_repository is not None
            assert d.schedule_repository is not None
            assert d.dispatcher is not None
            assert d.mcp_client is not None
            assert d.decision_port is not None

            tool_caller = SchedulerMcpToolCaller(
                grant_service=d.grant_service,
                gateway_client=d.mcp_client,
            )

            # Register workflow runtime BEFORE DBOS.launch() so crash recovery has dependencies.
            set_workflow_runtime(
                WorkflowRuntime(
                    cfg=resolved_cfg,
                    grant_repo=d.grant_repository,
                    grant_service=d.grant_service,
                    schedule_repo=d.schedule_repository,
                    dispatcher=d.dispatcher,
                    tool_caller=tool_caller,
                    decision_port=d.decision_port,
                )
            )

            async def _clear_runtime() -> None:
                clear_workflow_runtime()

            cleanups.append(_clear_runtime)

            dbos_cfg = build_dbos_config(resolved_cfg, d.engine)
            factory = d.dbos_factory if d.dbos_factory is not None else _RealDbosRuntime
            runtime = factory(dbos_cfg)
            runtime.launch()

            async def _destroy_dbos() -> None:
                runtime.destroy()

            cleanups.append(_destroy_dbos)
            dbos_ready = True
            db_ready = (
                await asyncio.to_thread(check_engine_ready, d.engine)
                if owns_engine
                else True
            )

            dispatcher_ref = d.dispatcher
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

            dispatcher_task = asyncio.create_task(
                _dispatcher_loop(), name="agent-scheduler-dispatcher-loop"
            )

            async def _cancel_dispatcher() -> None:
                dispatcher_task.cancel()
                with suppress(asyncio.CancelledError):
                    await dispatcher_task

            cleanups.append(_cancel_dispatcher)

            if owns_pool:
                sched_repo_prune = d.schedule_repository
                prune_interval = float(resolved_cfg.scheduler.run_prune_interval_seconds)
                run_retention = resolved_cfg.scheduler.run_retention_seconds

                async def _run_prune_loop() -> None:
                    while True:
                        await asyncio.sleep(prune_interval)
                        try:
                            deleted = await sched_repo_prune.prune_old_runs(
                                now=resolved_clock.now(),
                                retention_seconds=run_retention,
                            )
                            if deleted > 0:
                                log.info("Pruned %d expired scheduler run(s)", deleted)
                        except asyncio.CancelledError:
                            raise
                        except Exception:
                            log.exception("Failed pruning expired scheduler runs")

                prune_task = asyncio.create_task(
                    _run_prune_loop(), name="agent-scheduler-run-prune-loop"
                )

                async def _cancel_prune() -> None:
                    prune_task.cancel()
                    with suppress(asyncio.CancelledError):
                        await prune_task

                cleanups.append(_cancel_prune)

            yield
        finally:
            dbos_ready = False
            db_ready = False
            for cleanup in reversed(cleanups):
                try:
                    await cleanup()
                except Exception:
                    log.exception("agent-scheduler shutdown cleanup failed")

    app = FastAPI(title="agent-scheduler", lifespan=lifespan)
    register_service_error_handler(app)

    def _get_grant_service() -> GrantService:
        if d.grant_service is None:
            raise RuntimeError("GrantService is not initialized")
        return d.grant_service

    def _get_schedule_service() -> ScheduleService:
        if d.schedule_service is None:
            raise RuntimeError("ScheduleService is not initialized")
        return d.schedule_service

    def _get_auth_adapter() -> JwtAuthAdapter:
        if d.auth_adapter is None:
            raise RuntimeError("JwtAuthAdapter is not initialized")
        return d.auth_adapter

    async def _get_internal_auth_key() -> bytes:
        if d.internal_auth_key_provider is None:
            raise RuntimeError("Internal auth key provider is not initialized")
        return await d.internal_auth_key_provider()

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
            get_internal_auth_key=_get_internal_auth_key,
            clock=resolved_clock,
            max_skew_seconds=resolved_cfg.scheduler.internal_auth_max_skew_seconds,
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
        if d.health_check is not None:
            checks = d.health_check()
            eff_db_ready = bool(checks.get("db_ready", False))
            eff_dbos_ready = bool(checks.get("dbos_ready", False))
        else:
            eff_db_ready = db_ready
            eff_dbos_ready = dbos_ready

        bao_healthy = True if d.openbao_client is None else d.openbao_client.healthy
        ok = eff_db_ready and eff_dbos_ready and bao_healthy
        payload: dict[str, Any] = {
            "status": "ok" if ok else "unhealthy",
            "service": "agent-scheduler",
            "db_ready": eff_db_ready,
            "dbos_ready": eff_dbos_ready,
        }
        return JSONResponse(status_code=200 if ok else 503, content=payload)

    return app
