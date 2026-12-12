"""T-03b Live Integration Tests: Alembic table ownership, PostgreSQL privileges, and AuditClient."""

from __future__ import annotations

import asyncio
from pathlib import Path

import asyncpg
import pytest

from src.shared.audit_client import (
    AsyncpgAuditPool,
    AuditClient,
    build_audit_event,
    build_token_summary,
)
from src.shared.config import AppConfig
from src.shared.openbao_client import OpenBaoClient
from src.shared.ports import SystemClock
from src.shared.schemas import AuditDecision, VerifiedPrincipal

pytestmark = pytest.mark.integration


def test_alembic_table_ownership_and_least_privilege_grants(
    app_cfg: AppConfig,
) -> None:
    """Verify pg_tables.tableowner == '<db>_owner' and role privileges on all 3 migrated DBs."""
    approle_path = Path(app_cfg.openbao.secrets_dir) / "approle.json"
    pg = app_cfg.services.postgres

    expected_tables = {
        "tickets": (
            "tickets_owner",
            "tickets_app",
            app_cfg.openbao.db_roles.tickets_api,
            ("tickets", "consumed_hitl_jtis"),
        ),
        "gateway": (
            "gateway_owner",
            "gateway_app",
            app_cfg.openbao.db_roles.gateway,
            ("mcp_servers", "tool_pins", "hitl_approvals", "rate_limit_counters"),
        ),
        "audit": (
            "audit_owner",
            "audit_reader",
            app_cfg.openbao.db_roles.audit_reader_inspector,
            ("audit_events", "lab_epochs"),
        ),
    }

    async def _run() -> None:
        async with OpenBaoClient.from_config(app_cfg) as bao:
            await bao.startup_from_file(approle_path, start_background_tasks=False)

            for db_key, (owner_role, app_group, bao_role, tables) in expected_tables.items():
                db_name = getattr(pg.databases, db_key)
                lease = await bao.get_db_credentials(bao_role)
                conn = await asyncpg.connect(
                    host=pg.host,
                    port=pg.port,
                    user=lease.username,
                    password=lease.password,
                    database=db_name,
                )
                try:
                    rows = await conn.fetch(
                        "SELECT tablename, tableowner FROM pg_tables "
                        "WHERE schemaname = 'public' ORDER BY tablename"
                    )
                    owners = {r["tablename"]: r["tableowner"] for r in rows}
                    for tbl in (*tables, "alembic_version"):
                        assert owners.get(tbl) == owner_role, (
                            f"{db_name}.{tbl} owner={owners.get(tbl)!r}, expected {owner_role!r}"
                        )

                    # Runtime roles must have zero access to alembic_version
                    for priv in ("SELECT", "INSERT", "UPDATE", "DELETE"):
                        has_priv = await conn.fetchval(
                            "SELECT has_table_privilege($1, 'public.alembic_version', $2)",
                            app_group,
                            priv,
                        )
                        assert has_priv is False, (
                            f"{app_group} unexpectedly has {priv} on {db_name}.alembic_version"
                        )

                    if db_key == "audit":
                        # information_schema.role_table_grants shows grants for roles the
                        # current session belongs to, so check audit_reader on this conn
                        # and audit_writer on a dedicated audit-writer-gateway-role conn.
                        reader_grant_rows = await conn.fetch(
                            "SELECT table_name, privilege_type "
                            "FROM information_schema.role_table_grants "
                            "WHERE table_schema = 'public' AND grantee = 'audit_reader'"
                        )
                        reader_grants: dict[str, set[str]] = {}
                        for gr in reader_grant_rows:
                            reader_grants.setdefault(gr["table_name"], set()).add(
                                gr["privilege_type"]
                            )
                        assert reader_grants["audit_events"] == {"SELECT"}
                        assert reader_grants["lab_epochs"] == {"SELECT"}

                        for priv, expected in (
                            ("INSERT", True),
                            ("SELECT", False),
                            ("UPDATE", False),
                            ("DELETE", False),
                            ("TRUNCATE", False),
                        ):
                            assert (
                                await conn.fetchval(
                                    "SELECT has_table_privilege('audit_writer', 'public.audit_events', $1)",
                                    priv,
                                )
                                is expected
                            )
                        for priv, expected in (
                            ("SELECT", True),
                            ("INSERT", False),
                            ("UPDATE", False),
                            ("DELETE", False),
                            ("TRUNCATE", False),
                        ):
                            assert (
                                await conn.fetchval(
                                    "SELECT has_table_privilege('audit_reader', 'public.audit_events', $1)",
                                    priv,
                                )
                                is expected
                            )
                finally:
                    await conn.close()
                    await bao.revoke_lease(lease.lease_id)

            # Verify audit_writer grants via information_schema.role_table_grants as audit_writer
            writer_lease = await bao.get_db_credentials(
                app_cfg.openbao.db_roles.audit_writer_gateway
            )
            writer_conn = await asyncpg.connect(
                host=pg.host,
                port=pg.port,
                user=writer_lease.username,
                password=writer_lease.password,
                database=pg.databases.audit,
            )
            try:
                writer_grant_rows = await writer_conn.fetch(
                    "SELECT table_name, privilege_type "
                    "FROM information_schema.role_table_grants "
                    "WHERE table_schema = 'public' AND grantee = 'audit_writer'"
                )
                writer_grants: dict[str, set[str]] = {}
                for gr in writer_grant_rows:
                    writer_grants.setdefault(gr["table_name"], set()).add(gr["privilege_type"])
                assert writer_grants["audit_events"] == {"INSERT"}
                assert writer_grants["lab_epochs"] == {"INSERT", "SELECT"}
                for priv in ("SELECT", "INSERT", "UPDATE", "DELETE"):
                    assert (
                        await writer_conn.fetchval(
                            "SELECT has_table_privilege('audit_writer', 'public.alembic_version', $1)",
                            priv,
                        )
                        is False
                    )
            finally:
                await writer_conn.close()
                await bao.revoke_lease(writer_lease.lease_id)

    asyncio.run(_run())


def test_live_audit_client_roundtrip_privilege_denials_and_pool_hotswap(
    app_cfg: AppConfig,
) -> None:
    """Verify AuditClient append/query/epoch/HMAC/hot-swap and live InsufficientPrivilegeError."""
    approle_path = Path(app_cfg.openbao.secrets_dir) / "approle.json"
    pg = app_cfg.services.postgres

    async def _run() -> None:
        async with OpenBaoClient.from_config(app_cfg) as bao:
            await bao.startup_from_file(approle_path, start_background_tasks=False)
            hmac_key = await bao.get_audit_hmac_key()
            assert len(hmac_key) == 32

            writer_lease1 = await bao.get_db_credentials(
                app_cfg.openbao.db_roles.audit_writer_gateway
            )
            reader_lease1 = await bao.get_db_credentials(
                app_cfg.openbao.db_roles.audit_reader_inspector
            )
            reader_lease2 = None
            reader_lease1_revoked = False

            writer_pool = AsyncpgAuditPool.from_config(app_cfg, database=pg.databases.audit)
            reader_pool = AsyncpgAuditPool.from_config(app_cfg, database=pg.databases.audit)
            await writer_pool.swap_lease(writer_lease1)
            await reader_pool.swap_lease(reader_lease1)

            try:
                # Negative runtime enforcement: audit_writer cannot SELECT/UPDATE/DELETE/TRUNCATE
                for forbidden_sql in (
                    "SELECT count(*) FROM audit_events",
                    "UPDATE audit_events SET reason_code = 'X'",
                    "DELETE FROM audit_events",
                    "TRUNCATE TABLE audit_events",
                ):
                    with pytest.raises(asyncpg.InsufficientPrivilegeError):
                        await writer_pool.execute(forbidden_sql)

                # Negative runtime enforcement: audit_reader cannot INSERT
                with pytest.raises(asyncpg.InsufficientPrivilegeError):
                    await reader_pool.execute(
                        "INSERT INTO audit_events (event_id, lab_run_id, correlation_id, timestamp_utc, "
                        "human_sub, agent_client_id, source_layer, server_id, tool_or_route, "
                        "args_hmac_sha256, token_summary, decision, reason_code) "
                        "VALUES ('bad', 1, 'corr', NOW(), 'a', 'ag', 'gw', NULL, 'r', 'hmac:0', NULL, 'ALLOW', 'OK')"
                    )

                audit = AuditClient(writer_pool=writer_pool, reader_pool=reader_pool)
                clock = SystemClock()
                epoch_before = await audit.current_lab_run_id()
                assert epoch_before >= 1

                principal = VerifiedPrincipal(
                    sub="alice-live-t03b",
                    azp="mcp-gateway",
                    aud=["tickets-mcp-server"],
                    sid="sid-live-1",
                    email="alice@support.local",
                    email_verified=True,
                    roles=frozenset({"customer"}),
                    scopes=frozenset({"tickets:read_own"}),
                    effective_permissions=frozenset({"tickets:read_own"}),
                    exp=1797035923,
                )
                corr_id = f"corr-t03b-{epoch_before}"
                ev = build_audit_event(
                    lab_run_id=epoch_before,
                    correlation_id=corr_id,
                    clock=clock,
                    human_sub=principal.sub,
                    agent_client_id="ai-agent",
                    source_layer="mcp-gateway",
                    server_id="tickets-mcp-server",
                    tool_or_route="tickets-mcp-server.list_my_tickets",
                    arguments={"ticket_id": "T-001"},
                    hmac_key=hmac_key,
                    decision=AuditDecision.ALLOW,
                    reason_code="POLICY_ALLOW",
                    latency_ms=11,
                    principal=principal,
                    injection_flags=["PROMPT_MARKER_T003"],
                    pii_redacted_count=1,
                )
                await audit.append_event(ev)

                found = await audit.query_events(
                    epoch_before,
                    correlation_id=corr_id,
                    human_sub=principal.sub,
                )
                assert len(found) == 1
                assert found[0].event_id == ev.event_id
                assert found[0].args_hmac_sha256 == ev.args_hmac_sha256
                assert found[0].token_summary == build_token_summary(principal)
                assert found[0].injection_flags == ["PROMPT_MARKER_T003"]

                # Hot-swap reader pool to a fresh lease and advance lab_run_id epoch
                reader_lease2 = await bao.get_db_credentials(
                    app_cfg.openbao.db_roles.audit_reader_inspector
                )
                await reader_pool.swap_lease(reader_lease2)
                await bao.revoke_lease(reader_lease1.lease_id)
                reader_lease1_revoked = True

                epoch_after = await audit.advance_lab_run_id()
                assert epoch_after == epoch_before + 1
                assert await audit.current_lab_run_id() == epoch_after
                assert await audit.query_events(epoch_after, correlation_id=corr_id) == []
                assert len(await audit.query_events(epoch_before, correlation_id=corr_id)) == 1
            finally:
                await writer_pool.close()
                await reader_pool.close()
                await bao.revoke_lease(writer_lease1.lease_id)
                if not reader_lease1_revoked:
                    await bao.revoke_lease(reader_lease1.lease_id)
                if reader_lease2 is not None:
                    await bao.revoke_lease(reader_lease2.lease_id)

    asyncio.run(_run())
