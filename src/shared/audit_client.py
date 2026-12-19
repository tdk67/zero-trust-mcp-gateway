"""Shared fail-closed PostgreSQL AuditClient (AuditRepositoryPort) and HMAC/telemetry helpers."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from datetime import datetime
from typing import Any, Protocol, runtime_checkable

from src.shared.config import AppConfig
from src.shared.db_pool import HotSwappableAsyncpgPool
from src.shared.errors import AuditUnavailable
from src.shared.jcs import jcs_canonical_json
from src.shared.ports import ClockPort
from src.shared.schemas import (
    AuditDecision,
    AuditEventRecord,
    DbLease,
    TokenSummary,
    TriggerType,
    VerifiedPrincipal,
)

log = logging.getLogger(__name__)

CORRELATION_ID_RE = re.compile(r"^[A-Za-z0-9-]{1,128}$")
META_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def sanitize_meta_id(raw: Any) -> str | None:
    """Validate optional _meta identifiers (idempotency_key, grant_id, schedule_id, run_id)."""
    if isinstance(raw, str) and META_ID_RE.fullmatch(raw):
        return raw
    return None


def sanitize_correlation_id(raw: str | None) -> str:
    """Validate X-Correlation-Id against `^[A-Za-z0-9-]{1,128}$` or mint a fresh `corr-...` ID."""
    if isinstance(raw, str) and CORRELATION_ID_RE.fullmatch(raw):
        return raw
    return f"corr-{uuid.uuid4()}"


def compute_args_hmac_sha256(args: Mapping[str, Any] | None, hmac_key: bytes) -> str:
    """Compute canonical RFC-8785-style JSON HMAC-SHA256 digest (`hmac:<hex>`)."""
    if not hmac_key:
        raise ValueError("hmac_key must be non-empty bytes")
    canonical = jcs_canonical_json(dict(args) if args is not None else {}).encode("utf-8")
    digest = hmac.new(hmac_key, canonical, hashlib.sha256).hexdigest()
    return f"hmac:{digest}"


def build_token_summary(principal: VerifiedPrincipal) -> TokenSummary:
    """Extract strictly non-secret JWT metadata for audit telemetry."""
    return TokenSummary(
        azp=principal.azp,
        aud=list(principal.aud),
        scope=" ".join(sorted(principal.scopes)),
        exp=principal.exp,
    )


def build_audit_event(
    *,
    lab_run_id: int,
    correlation_id: str | None,
    clock: ClockPort,
    human_sub: str,
    agent_client_id: str,
    source_layer: str,
    server_id: str | None,
    tool_or_route: str,
    arguments: Mapping[str, Any] | None,
    hmac_key: bytes,
    decision: AuditDecision,
    reason_code: str,
    latency_ms: int,
    principal: VerifiedPrincipal | None = None,
    injection_flags: Sequence[str] = (),
    pii_redacted_count: int = 0,
    trigger_type: TriggerType = TriggerType.INTERACTIVE,
    grant_id: str | None = None,
    schedule_id: str | None = None,
    run_id: str | None = None,
) -> AuditEventRecord:
    """Construct a validated AuditEventRecord with sanitized correlation_id and HMAC digest."""
    return AuditEventRecord(
        event_id=f"evt-{uuid.uuid4().hex}",
        lab_run_id=lab_run_id,
        correlation_id=sanitize_correlation_id(correlation_id),
        timestamp_utc=clock.now(),
        human_sub=human_sub,
        agent_client_id=agent_client_id,
        source_layer=source_layer,
        server_id=server_id,
        tool_or_route=tool_or_route,
        args_hmac_sha256=compute_args_hmac_sha256(arguments, hmac_key),
        token_summary=build_token_summary(principal) if principal is not None else None,
        decision=decision,
        reason_code=reason_code,
        injection_flags=list(injection_flags),
        pii_redacted_count=pii_redacted_count,
        latency_ms=latency_ms,
        trigger_type=trigger_type,
        grant_id=grant_id,
        schedule_id=schedule_id,
        run_id=run_id,
    )


@runtime_checkable
class AuditDbPoolPort(Protocol):
    """Async DB pool boundary for audit persistence and queries."""

    async def execute(self, query: str, *args: Any) -> str: ...

    async def fetch(self, query: str, *args: Any) -> list[Mapping[str, Any]]: ...

    async def fetchval(self, query: str, *args: Any) -> Any: ...

    async def close(self) -> None: ...


class AsyncpgAuditPool(HotSwappableAsyncpgPool):
    """Hot-swappable asyncpg connection pool adapter implementing AuditDbPoolPort."""

    def __init__(
        self,
        *,
        host: str,
        port: int,
        database: str,
        sslmode: str,
        max_inactive_connection_lifetime: float,
        min_size: int = 1,
        max_size: int = 5,
        close_timeout_seconds: float = 5.0,
        lease_refresher: Callable[[], Awaitable[DbLease]] | None = None,
    ) -> None:
        super().__init__(
            host=host,
            port=port,
            database=database,
            sslmode=sslmode,
            max_inactive_connection_lifetime=max_inactive_connection_lifetime,
            min_size=min_size,
            max_size=max_size,
            close_timeout_seconds=close_timeout_seconds,
            lease_refresher=lease_refresher,
            unavailable_error_cls=AuditUnavailable,
        )

    @classmethod
    def from_config(
        cls,
        cfg: AppConfig,
        *,
        database: str | None = None,
        min_size: int | None = None,
        max_size: int | None = None,
        for_audit: bool = True,
        lease_refresher: Callable[[], Awaitable[DbLease]] | None = None,
    ) -> AsyncpgAuditPool:
        """Construct AsyncpgAuditPool strictly from validated AppConfig."""
        pg = cfg.services.postgres
        return cls(
            host=pg.host,
            port=pg.port,
            database=database if database is not None else pg.databases.audit,
            sslmode=pg.sslmode,
            max_inactive_connection_lifetime=float(cfg.openbao.db_pool_max_lifetime_seconds),
            min_size=cfg.openbao.db_pool_min_size if min_size is None else min_size,
            max_size=(
                (cfg.openbao.db_pool_audit_max_size if for_audit else cfg.openbao.db_pool_max_size)
                if max_size is None
                else max_size
            ),
            close_timeout_seconds=cfg.openbao.db_pool_close_timeout_seconds,
            lease_refresher=lease_refresher,
        )

    async def execute(self, query: str, *args: Any, idempotent: bool = False) -> str:
        # Audit INSERTs include deterministic event_id PK; recover on pre-send or drop via lease_refresher.
        return await super().execute(query, *args, idempotent=idempotent)


def _parse_json_field(raw: Any) -> Any:
    if isinstance(raw, str):
        return json.loads(raw)
    return raw


def _row_to_audit_event(row: Mapping[str, Any]) -> AuditEventRecord:
    raw_summary = _parse_json_field(row["token_summary"])
    token_summary = TokenSummary.model_validate(raw_summary) if raw_summary is not None else None
    raw_flags = _parse_json_field(row["injection_flags"])
    if raw_flags is None:
        flags: list[str] = []
    elif isinstance(raw_flags, list):
        flags = [str(f) for f in raw_flags]
    else:
        raise ValueError("Unexpected injection_flags shape in audit_events row")

    ts = row["timestamp_utc"]
    if not isinstance(ts, datetime):
        raise ValueError("Unexpected timestamp_utc type in audit_events row")

    return AuditEventRecord(
        event_id=str(row["event_id"]),
        lab_run_id=int(row["lab_run_id"]),
        correlation_id=str(row["correlation_id"]),
        timestamp_utc=ts,
        human_sub=str(row["human_sub"]),
        agent_client_id=str(row["agent_client_id"]),
        source_layer=str(row["source_layer"]),
        server_id=str(row["server_id"]) if row["server_id"] is not None else None,
        tool_or_route=str(row["tool_or_route"]),
        args_hmac_sha256=str(row["args_hmac_sha256"]),
        token_summary=token_summary,
        decision=AuditDecision(str(row["decision"])),
        reason_code=str(row["reason_code"]),
        injection_flags=flags,
        pii_redacted_count=int(row["pii_redacted_count"]),
        latency_ms=int(row["latency_ms"]),
        trigger_type=TriggerType(str(row["trigger_type"])),
        grant_id=str(row["grant_id"]) if row["grant_id"] is not None else None,
        schedule_id=str(row["schedule_id"]) if row["schedule_id"] is not None else None,
        run_id=str(row["run_id"]) if row["run_id"] is not None else None,
    )


class AuditClient:
    """Fail-closed AuditRepositoryPort adapter enforcing writer/reader separation."""

    def __init__(
        self,
        *,
        writer_pool: AuditDbPoolPort | None = None,
        reader_pool: AuditDbPoolPort | None = None,
    ) -> None:
        if writer_pool is None and reader_pool is None:
            raise ValueError("At least one of writer_pool or reader_pool must be provided")
        self._writer_pool = writer_pool
        self._reader_pool = reader_pool

    async def append_event(self, event: AuditEventRecord) -> None:
        """Append one immutable audit event; fails closed with AuditUnavailable (503) on any error."""
        if self._writer_pool is None:
            raise AuditUnavailable(
                "Audit writer pool is not configured",
                log_context={"operation": "append_event"},
            )
        token_summary_json = (
            json.dumps(event.token_summary.model_dump(mode="json"))
            if event.token_summary is not None
            else None
        )
        injection_flags_json = json.dumps(list(event.injection_flags))
        query = (
            "INSERT INTO audit_events ("
            "event_id, lab_run_id, correlation_id, timestamp_utc, human_sub, "
            "agent_client_id, source_layer, server_id, tool_or_route, "
            "args_hmac_sha256, token_summary, decision, reason_code, "
            "injection_flags, pii_redacted_count, latency_ms, "
            "trigger_type, grant_id, schedule_id, run_id"
            ") VALUES ("
            "$1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb, $12, $13, $14::jsonb, $15, $16, "
            "$17, $18, $19, $20"
            ")"
        )
        try:
            await self._writer_pool.execute(
                query,
                event.event_id,
                event.lab_run_id,
                event.correlation_id,
                event.timestamp_utc,
                event.human_sub,
                event.agent_client_id,
                event.source_layer,
                event.server_id,
                event.tool_or_route,
                event.args_hmac_sha256,
                token_summary_json,
                event.decision.value,
                event.reason_code,
                injection_flags_json,
                event.pii_redacted_count,
                event.latency_ms,
                event.trigger_type.value,
                event.grant_id,
                event.schedule_id,
                event.run_id,
            )
        except AuditUnavailable:
            raise
        except Exception as exc:
            log.error("Audit append failed (%s)", type(exc).__name__)
            raise AuditUnavailable(
                "Failed to persist audit event",
                log_context={"operation": "append_event", "event_id": event.event_id, "error": str(exc)},
            ) from exc

    async def query_events(
        self,
        lab_run_id: int,
        correlation_id: str | None = None,
        human_sub: str | None = None,
    ) -> list[AuditEventRecord]:
        """Query audit events strictly via the read-only pool."""
        if self._reader_pool is None:
            raise AuditUnavailable(
                "Audit reader pool is not configured",
                log_context={"operation": "query_events"},
            )
        clauses = ["lab_run_id = $1"]
        params: list[Any] = [lab_run_id]
        if correlation_id is not None:
            params.append(correlation_id)
            clauses.append(f"correlation_id = ${len(params)}")
        if human_sub is not None:
            params.append(human_sub)
            clauses.append(f"human_sub = ${len(params)}")

        query = (
            "SELECT event_id, lab_run_id, correlation_id, timestamp_utc, human_sub, "
            "agent_client_id, source_layer, server_id, tool_or_route, args_hmac_sha256, "
            "token_summary, decision, reason_code, injection_flags, pii_redacted_count, latency_ms, "
            "trigger_type, grant_id, schedule_id, run_id "
            f"FROM audit_events WHERE {' AND '.join(clauses)} "
            "ORDER BY timestamp_utc ASC, event_id ASC"
        )
        try:
            rows = await self._reader_pool.fetch(query, *params, idempotent=True)
            return [_row_to_audit_event(r) for r in rows]
        except AuditUnavailable:
            raise
        except Exception as exc:
            log.error("Audit query failed (%s)", type(exc).__name__)
            raise AuditUnavailable(
                "Failed to query audit events",
                log_context={"operation": "query_events", "error": str(exc)},
            ) from exc

    async def current_lab_run_id(self) -> int:
        """Return the active lab epoch ID (`lab_epochs`), failing closed if uninitialized."""
        pool = self._reader_pool or self._writer_pool
        if pool is None:
            raise AuditUnavailable(
                "Audit database pool is not configured",
                log_context={"operation": "current_lab_run_id"},
            )
        try:
            val = await pool.fetchval("SELECT MAX(lab_run_id) FROM lab_epochs", idempotent=True)
            if val is None:
                raise AuditUnavailable(
                    "Audit lab_epochs table is uninitialized",
                    log_context={"operation": "current_lab_run_id"},
                )
            return int(val)
        except AuditUnavailable:
            raise
        except Exception as exc:
            log.error("Failed reading current lab_run_id (%s)", type(exc).__name__)
            raise AuditUnavailable(
                "Failed to read current lab_run_id",
                log_context={"operation": "current_lab_run_id", "error": str(exc)},
            ) from exc

    async def advance_lab_run_id(self) -> int:
        """Increment the logical lab epoch (`NFR-6`) without mutating `audit_events`."""
        if self._writer_pool is None:
            raise AuditUnavailable(
                "Audit writer pool is not configured",
                log_context={"operation": "advance_lab_run_id"},
            )
        try:
            val = await self._writer_pool.fetchval(
                "INSERT INTO lab_epochs DEFAULT VALUES RETURNING lab_run_id"
            )
            return int(val)
        except AuditUnavailable:
            raise
        except Exception as exc:
            log.error("Failed advancing lab_run_id (%s)", type(exc).__name__)
            raise AuditUnavailable(
                "Failed to advance lab_run_id",
                log_context={"operation": "advance_lab_run_id", "error": str(exc)},
            ) from exc
