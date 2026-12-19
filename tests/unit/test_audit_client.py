"""Unit tests for T-03b: AuditClient (fail-closed 503, HMAC, token_summary, lab_run_id) & Alembic configs."""

from __future__ import annotations

import asyncio
import inspect
import json
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from alembic.script import ScriptDirectory

from migrations.base_env import (
    MIGRATION_TARGETS,
    build_async_migration_url,
    build_asyncpg_connect_args,
)
from migrations.runner import MIGRATIONS_DIR, build_alembic_config
from src.shared.audit_client import (
    AuditClient,
    AuditDbPoolPort,
    build_audit_event,
    build_token_summary,
    compute_args_hmac_sha256,
    sanitize_correlation_id,
)
from src.shared.config import ROOT_DIR, load_config
from src.shared.errors import AuditUnavailable, service_error_to_http
from src.shared.ports import AuditRepositoryPort
from src.shared.schemas import AuditDecision, VerifiedPrincipal
from tests.support.clocks import FrozenClock


class FakeAuditStore:
    """Shared in-memory audit backing store simulating separate writer and reader pools."""

    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []
        self.epochs: list[int] = [1]
        self.writer_error: Exception | None = None
        self.reader_error: Exception | None = None


class FakeAuditPool:
    """In-memory AuditDbPoolPort double supporting writer-only and reader-only roles."""

    def __init__(self, store: FakeAuditStore, *, mode: str) -> None:
        assert mode in ("writer", "reader")
        self._store = store
        self._mode = mode

    def _check_error(self) -> None:
        err = self._store.writer_error if self._mode == "writer" else self._store.reader_error
        if err is not None:
            raise err

    async def execute(self, query: str, *args: Any) -> str:
        self._check_error()
        assert self._mode == "writer", "Reader role cannot execute INSERT"
        assert "RETURNING" not in query.upper(), "audit_writer must not use RETURNING on audit_events"
        assert "INSERT INTO audit_events" in query
        row = {
            "event_id": args[0],
            "lab_run_id": args[1],
            "correlation_id": args[2],
            "timestamp_utc": args[3],
            "human_sub": args[4],
            "agent_client_id": args[5],
            "source_layer": args[6],
            "server_id": args[7],
            "tool_or_route": args[8],
            "args_hmac_sha256": args[9],
            "token_summary": args[10],
            "decision": args[11],
            "reason_code": args[12],
            "injection_flags": args[13],
            "pii_redacted_count": args[14],
            "latency_ms": args[15],
            "trigger_type": args[16],
            "grant_id": args[17],
            "schedule_id": args[18],
            "run_id": args[19],
        }
        self._store.events.append(row)
        return "INSERT 0 1"

    async def fetch(
        self, query: str, *args: Any, idempotent: bool = False
    ) -> list[Mapping[str, Any]]:
        del idempotent
        self._check_error()
        assert self._mode == "reader", "Writer role cannot query audit_events"
        lab_run_id = args[0]
        corr_id: str | None = None
        human_sub: str | None = None
        arg_idx = 1
        if "correlation_id = " in query:
            corr_id = args[arg_idx]
            arg_idx += 1
        if "human_sub = " in query:
            human_sub = args[arg_idx]

        matched = [
            r
            for r in self._store.events
            if r["lab_run_id"] == lab_run_id
            and (corr_id is None or r["correlation_id"] == corr_id)
            and (human_sub is None or r["human_sub"] == human_sub)
        ]
        matched.sort(key=lambda r: (r["timestamp_utc"], r["event_id"]))
        return matched

    async def fetchval(
        self, query: str, *args: Any, idempotent: bool = False
    ) -> Any:
        del idempotent
        assert args == ()
        self._check_error()
        if "INSERT INTO lab_epochs" in query:
            assert self._mode == "writer"
            next_id = max(self._store.epochs) + 1
            self._store.epochs.append(next_id)
            return next_id
        if "FROM lab_epochs" in query:
            return max(self._store.epochs)
        raise AssertionError(f"Unexpected fetchval query: {query}")

    async def close(self) -> None:
        return None


def _sample_principal() -> VerifiedPrincipal:
    return VerifiedPrincipal(
        sub="u-bob-1",
        azp="mcp-gateway",
        aud=["tickets-mcp-server"],
        sid="sid-1",
        email="bob@support.local",
        email_verified=True,
        roles=frozenset({"support_manager"}),
        scopes=frozenset({"tickets:refund", "lab-claims"}),
        effective_permissions=frozenset({"tickets:refund"}),
        exp=1797035923,
    )


class TestAuditHelpers:
    def test_sanitize_correlation_id(self) -> None:
        assert sanitize_correlation_id("corr-abc-123") == "corr-abc-123"
        for bad in (None, "", "bad space", "bad\r\ninjection", "x" * 129, "corr/slash"):
            generated = sanitize_correlation_id(bad)
            assert generated.startswith("corr-")
            assert len(generated) <= 128

    def test_compute_args_hmac_sha256_canonical_and_fail_fast(self) -> None:
        key = b"\x01" * 32
        d1 = compute_args_hmac_sha256({"b": 2, "a": 1}, key)
        d2 = compute_args_hmac_sha256({"a": 1, "b": 2}, key)
        assert d1 == d2
        assert d1.startswith("hmac:")
        assert len(d1) == 5 + 64

        d_other = compute_args_hmac_sha256({"a": 1, "b": 2}, b"\x02" * 32)
        assert d_other != d1

        with pytest.raises(ValueError, match="hmac_key"):
            compute_args_hmac_sha256({"a": 1}, b"")

    def test_build_token_summary_contains_zero_secrets(self) -> None:
        summary = build_token_summary(_sample_principal())
        assert summary.azp == "mcp-gateway"
        assert summary.aud == ["tickets-mcp-server"]
        assert summary.scope == "lab-claims tickets:refund"
        assert summary.exp == 1797035923
        dumped = summary.model_dump()
        assert set(dumped.keys()) == {"azp", "aud", "scope", "exp"}


class TestAuditClient:
    def test_implements_audit_repository_port(self) -> None:
        store = FakeAuditStore()
        writer = FakeAuditPool(store, mode="writer")
        reader = FakeAuditPool(store, mode="reader")
        assert isinstance(writer, AuditDbPoolPort)
        client = AuditClient(writer_pool=writer, reader_pool=reader)
        assert isinstance(client, AuditRepositoryPort)
        for fn in (
            client.append_event,
            client.query_events,
            client.current_lab_run_id,
            client.advance_lab_run_id,
        ):
            assert inspect.iscoroutinefunction(fn)

        with pytest.raises(ValueError, match="At least one"):
            AuditClient()

    def test_append_query_filters_and_epoch_isolation(self) -> None:
        store = FakeAuditStore()
        client = AuditClient(
            writer_pool=FakeAuditPool(store, mode="writer"),
            reader_pool=FakeAuditPool(store, mode="reader"),
        )
        clock = FrozenClock(datetime(2026, 12, 12, 10, 0, 0, tzinfo=UTC))
        hmac_key = b"k" * 32
        principal = _sample_principal()

        async def _run() -> None:
            epoch1 = await client.current_lab_run_id()
            assert epoch1 == 1

            ev1 = build_audit_event(
                lab_run_id=epoch1,
                correlation_id="corr-run1-alice",
                clock=clock,
                human_sub="alice",
                agent_client_id="ai-agent",
                source_layer="mcp-gateway",
                server_id="tickets-mcp-server",
                tool_or_route="tickets-mcp-server.list_my_tickets",
                arguments={"ticket_id": "T-001"},
                hmac_key=hmac_key,
                decision=AuditDecision.ALLOW,
                reason_code="POLICY_ALLOW",
                latency_ms=14,
                principal=principal,
                injection_flags=["PROMPT_MARKER_T003"],
                pii_redacted_count=2,
            )
            clock.advance(1)
            ev2 = build_audit_event(
                lab_run_id=epoch1,
                correlation_id="corr-run1-bob",
                clock=clock,
                human_sub="bob",
                agent_client_id="ai-agent",
                source_layer="mcp-gateway",
                server_id="tickets-mcp-server",
                tool_or_route="tickets-mcp-server.issue_refund",
                arguments={"ticket_id": "T-002", "amount_cents": 4000},
                hmac_key=hmac_key,
                decision=AuditDecision.HITL_APPROVED,
                reason_code="STEP_UP_EXECUTED",
                latency_ms=22,
                principal=principal,
            )
            await client.append_event(ev1)
            await client.append_event(ev2)

            all_e1 = await client.query_events(epoch1)
            assert [e.event_id for e in all_e1] == [ev1.event_id, ev2.event_id]
            assert all_e1[0].injection_flags == ["PROMPT_MARKER_T003"]
            assert all_e1[0].pii_redacted_count == 2
            assert all_e1[0].token_summary == build_token_summary(principal)

            alice_only = await client.query_events(epoch1, human_sub="alice")
            assert [e.event_id for e in alice_only] == [ev1.event_id]

            bob_corr = await client.query_events(epoch1, correlation_id="corr-run1-bob")
            assert [e.event_id for e in bob_corr] == [ev2.event_id]

            epoch2 = await client.advance_lab_run_id()
            assert epoch2 == 2
            assert await client.current_lab_run_id() == 2
            assert await client.query_events(epoch2) == []
            # Original epoch events remain intact on disk
            assert len(await client.query_events(epoch1)) == 2

            # Empty lab_epochs fails closed with AuditUnavailable rather than defaulting to 1
            store.epochs.clear()
            store.epochs.append(0)  # placeholder replaced below
            orig_fetchval = client._reader_pool.fetchval  # type: ignore[union-attr]

            async def _none_fetchval(_q: str, *_a: Any, **_kw: Any) -> Any:
                return None

            client._reader_pool.fetchval = _none_fetchval  # type: ignore[method-assign,union-attr]
            with pytest.raises(AuditUnavailable, match="uninitialized"):
                await client.current_lab_run_id()
            client._reader_pool.fetchval = orig_fetchval  # type: ignore[method-assign,union-attr]

        asyncio.run(_run())

    def test_fail_closed_503_and_redacted_error_envelope(self) -> None:
        store = FakeAuditStore()
        client = AuditClient(
            writer_pool=FakeAuditPool(store, mode="writer"),
            reader_pool=FakeAuditPool(store, mode="reader"),
        )
        clock = FrozenClock(datetime(2026, 12, 12, 10, 0, 0, tzinfo=UTC))
        ev = build_audit_event(
            lab_run_id=1,
            correlation_id="corr-fail-1",
            clock=clock,
            human_sub="alice",
            agent_client_id="ai-agent",
            source_layer="mcp-gateway",
            server_id=None,
            tool_or_route="POST /mcp",
            arguments={},
            hmac_key=b"k" * 32,
            decision=AuditDecision.ALLOW,
            reason_code="OK",
            latency_ms=1,
        )

        async def _run() -> None:
            store.writer_error = RuntimeError("psycopg/asyncpg host=postgres:5432 role=audit_writer")
            with pytest.raises(AuditUnavailable) as exc_w:
                await client.append_event(ev)
            assert exc_w.value.http_status == 503
            assert exc_w.value.code == "AUDIT_UNAVAILABLE"
            status, body = service_error_to_http(exc_w.value, "corr-fail-1")
            assert status == 503
            serialized = json.dumps(body)
            assert "postgres:5432" not in serialized
            assert "audit_writer" not in serialized

            with pytest.raises(AuditUnavailable):
                await client.advance_lab_run_id()

            store.writer_error = None
            store.reader_error = RuntimeError("connection reset on audit DB")
            with pytest.raises(AuditUnavailable) as exc_r:
                await client.query_events(1)
            assert exc_r.value.http_status == 503
            with pytest.raises(AuditUnavailable):
                await client.current_lab_run_id()

        asyncio.run(_run())

    def test_writer_and_reader_role_separation(self) -> None:
        store = FakeAuditStore()
        writer_only = AuditClient(writer_pool=FakeAuditPool(store, mode="writer"))
        reader_only = AuditClient(reader_pool=FakeAuditPool(store, mode="reader"))
        clock = FrozenClock(datetime(2026, 12, 12, 10, 0, 0, tzinfo=UTC))
        ev = build_audit_event(
            lab_run_id=1,
            correlation_id="corr-sep-1",
            clock=clock,
            human_sub="alice",
            agent_client_id="ai-agent",
            source_layer="tickets-api",
            server_id=None,
            tool_or_route="GET /api/v1/tickets/mine",
            arguments={},
            hmac_key=b"k" * 32,
            decision=AuditDecision.ALLOW,
            reason_code="OK",
            latency_ms=3,
        )

        async def _run() -> None:
            assert await writer_only.current_lab_run_id() == 1
            with pytest.raises(AuditUnavailable, match="reader"):
                await writer_only.query_events(1)
            with pytest.raises(AuditUnavailable, match="writer"):
                await reader_only.append_event(ev)
            with pytest.raises(AuditUnavailable, match="writer"):
                await reader_only.advance_lab_run_id()

        asyncio.run(_run())


class TestAlembicMigrationStructure:
    @pytest.mark.parametrize("db_key", ["tickets", "gateway", "audit", "scheduler"])
    def test_alembic_configs_and_revisions_load_cleanly(self, db_key: str) -> None:
        cfg = build_alembic_config(db_key)
        ini_text = (MIGRATIONS_DIR / db_key / "alembic.ini").read_text(encoding="utf-8")
        assert "sqlalchemy.url" not in ini_text
        assert "PASSWORD" not in ini_text.upper()
        script = ScriptDirectory.from_config(cfg)
        heads = script.get_heads()
        bases = script.get_bases()
        assert len(heads) == 1
        assert len(bases) == 1
        assert bases[0].startswith("0001_initial_")

    def test_migration_url_sslmode_and_role_targets(self) -> None:
        app_cfg = load_config(profile="default")
        assert set(MIGRATION_TARGETS.keys()) == {"tickets", "gateway", "audit", "scheduler"}
        for db_key, target in MIGRATION_TARGETS.items():
            url = build_async_migration_url(app_cfg, db_key, "pg-pass-placeholder")
            assert url.drivername == "postgresql+asyncpg"
            assert url.username == app_cfg.services.postgres.bootstrap_user
            assert url.database == getattr(app_cfg.services.postgres.databases, db_key)
            assert "sslmode" not in url.query
            env_py = (MIGRATIONS_DIR / db_key / "env.py").read_text(encoding="utf-8")
            assert f'run_migrations_for_db("{db_key}")' in env_py
            assert target.owner_role == f"{db_key}_owner"

        assert build_asyncpg_connect_args("disable") == {"ssl": False}
        assert build_asyncpg_connect_args("require") == {"ssl": "require"}
        with pytest.raises(ValueError, match="sslmode"):
            build_asyncpg_connect_args("invalid-mode")

        base_env_src = (ROOT_DIR / "migrations" / "base_env.py").read_text(encoding="utf-8")
        assert "SET ROLE" in base_env_src
        assert "REVOKE ALL ON TABLE alembic_version" in base_env_src

        audit_mig_src = (
            MIGRATIONS_DIR / "audit" / "versions" / "0001_initial_audit.py"
        ).read_text(encoding="utf-8")
        assert "GRANT SELECT ON TABLE lab_epochs TO audit_writer" in audit_mig_src
        audit_mig2_src = (
            MIGRATIONS_DIR / "audit" / "versions" / "0002_milestone_d_audit_columns.py"
        ).read_text(encoding="utf-8")
        for col in ("trigger_type", "grant_id", "schedule_id", "run_id"):
            assert col in audit_mig2_src
        assert "ck_audit_events_trigger_type" in audit_mig2_src
        assert "audit_writer" not in audit_mig2_src
        assert "consumed_hitl_jtis" in (
            MIGRATIONS_DIR / "tickets" / "versions" / "0001_initial_tickets.py"
        ).read_text(encoding="utf-8")
        assert timedelta(seconds=1).total_seconds() == 1
