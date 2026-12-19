"""Shared in-memory fixtures for tickets-api unit tests."""

from __future__ import annotations

import asyncio
import secrets
from collections.abc import Awaitable, Callable
from contextvars import ContextVar
from datetime import UTC, datetime, timedelta
from typing import Any

from src.shared.config import AppConfig, load_config
from src.shared.errors import AuditUnavailable, ConflictError
from src.shared.jwt_auth import OidcTransportPort
from src.shared.schemas import (
    AuditEventRecord,
    DbLease,
    ExchangedToken,
    HitlAssertionClaims,
    IdempotencyRecord,
    IdempotencyStatus,
    RequestedTokenType,
    TicketCategory,
    TicketRecord,
    TicketStatus,
    VerifiedPrincipal,
)
from src.tickets_api.main import create_app
from src.tickets_api.seed import build_seed_tickets
from tests.support.clocks import FrozenClock


class InMemoryIdempotencyMixin:
    """Atomic in-memory Idempotency-Key state matching PostgresTicketRepository."""

    _idempotency: dict[tuple[str, str, str], IdempotencyRecord]
    _idempotency_lock: asyncio.Lock | None
    _tx_created_tickets: ContextVar[list[str] | None] = ContextVar(
        "_in_mem_tx_created_tickets", default=None
    )

    def _get_idem_lock(self) -> asyncio.Lock:
        lock = getattr(self, "_idempotency_lock", None)
        if lock is None:
            lock = asyncio.Lock()
            self._idempotency_lock = lock
        return lock

    async def reserve_idempotency_key(
        self,
        *,
        key: str,
        principal_sub: str,
        azp: str,
        request_sha256: str,
        reservation_id: str,
        now: datetime,
        retention_seconds: int,
        in_progress_timeout_seconds: int,
    ) -> tuple[bool, IdempotencyRecord | None]:
        cutoff = now - timedelta(seconds=retention_seconds)
        in_progress_cutoff = now - timedelta(seconds=in_progress_timeout_seconds)
        async with self._get_idem_lock():
            composite = (key, principal_sub, azp)
            existing = self._idempotency.get(composite)
            if existing is not None:
                is_expired = existing.created_at < cutoff
                is_stale_in_progress = (
                    existing.status == IdempotencyStatus.IN_PROGRESS
                    and existing.created_at < in_progress_cutoff
                )
                if is_expired or is_stale_in_progress:
                    del self._idempotency[composite]
                else:
                    return False, existing
            self._idempotency[composite] = IdempotencyRecord(
                key=key,
                principal_sub=principal_sub,
                azp=azp,
                request_sha256=request_sha256,
                status=IdempotencyStatus.IN_PROGRESS,
                status_code=None,
                response_body=None,
                reservation_id=reservation_id,
                created_at=now,
            )
            return True, None

    async def release_idempotency_key(
        self,
        *,
        key: str,
        principal_sub: str,
        azp: str,
        reservation_id: str,
    ) -> None:
        async with self._get_idem_lock():
            composite = (key, principal_sub, azp)
            existing = self._idempotency.get(composite)
            if (
                existing is not None
                and existing.status == IdempotencyStatus.IN_PROGRESS
                and existing.reservation_id == reservation_id
            ):
                del self._idempotency[composite]

    async def run_in_idempotent_transaction(
        self,
        *,
        key: str,
        principal_sub: str,
        azp: str,
        request_sha256: str,
        reservation_id: str,
        now: datetime,
        statement_timeout_seconds: int,
        allow_missing_reservation: bool = False,
        action: Callable[[], Awaitable[tuple[int, dict[str, Any] | None]]],
    ) -> tuple[int, dict[str, Any] | None]:
        if statement_timeout_seconds < 1:
            raise ValueError("statement_timeout_seconds must be >= 1")
        tickets_dict = getattr(self, "_tickets", None)
        created_in_tx: list[str] = []
        ctx_token = self._tx_created_tickets.set(created_in_tx)
        try:
            status_code, response_body = await action()
        finally:
            self._tx_created_tickets.reset(ctx_token)
        async with self._get_idem_lock():
            composite = (key, principal_sub, azp)
            existing = self._idempotency.get(composite)
            if (
                existing is not None
                and existing.status == IdempotencyStatus.IN_PROGRESS
                and existing.reservation_id == reservation_id
            ):
                self._idempotency[composite] = existing.model_copy(
                    update={
                        "status": IdempotencyStatus.COMPLETED,
                        "status_code": status_code,
                        "response_body": response_body,
                    }
                )
            elif allow_missing_reservation and existing is None:
                self._idempotency[composite] = IdempotencyRecord(
                    key=key,
                    principal_sub=principal_sub,
                    azp=azp,
                    request_sha256=request_sha256,
                    status=IdempotencyStatus.COMPLETED,
                    status_code=status_code,
                    response_body=response_body,
                    reservation_id=reservation_id,
                    created_at=now,
                )
            else:
                if isinstance(tickets_dict, dict):
                    for tid in created_in_tx:
                        tickets_dict.pop(tid, None)
                raise ConflictError(
                    "Idempotency reservation was lost or reclaimed; rolling back mutation",
                    code="IDEMPOTENCY_RESERVATION_LOST",
                    public_message="Request reservation expired before completion; please retry.",
                )
        return status_code, response_body

    async def prune_expired_idempotency_keys(
        self,
        *,
        now: datetime,
        retention_seconds: int,
        in_progress_timeout_seconds: int | None = None,
    ) -> int:
        cutoff = now - timedelta(seconds=retention_seconds)
        in_progress_cutoff = (
            now - timedelta(seconds=in_progress_timeout_seconds)
            if in_progress_timeout_seconds is not None
            else None
        )
        async with self._get_idem_lock():
            expired = [
                k
                for k, v in self._idempotency.items()
                if v.created_at < cutoff
                or (
                    in_progress_cutoff is not None
                    and v.status == IdempotencyStatus.IN_PROGRESS
                    and v.created_at < in_progress_cutoff
                )
            ]
            for k in expired:
                del self._idempotency[k]
            return len(expired)


class _FakeOidcTransport(OidcTransportPort):
    def __init__(self, jwks: dict[str, Any]) -> None:
        self._jwks = jwks

    async def get_jwks(self, _jwks_uri: str) -> dict[str, Any]:
        return self._jwks

    async def post_token_exchange(
        self, _token_endpoint: str, _form_data: dict[str, str]
    ) -> tuple[int, dict[str, Any]]:
        raise AssertionError("Not used in tickets-api verify-only unit tests")

    async def aclose(self) -> None:
        return None


class _InMemoryTicketRepo(InMemoryIdempotencyMixin):
    def __init__(self, cfg: AppConfig, clock: FrozenClock) -> None:
        self._cfg = cfg
        self._clock = clock
        self._tickets: dict[str, TicketRecord] = {
            t.ticket_id: t for t in build_seed_tickets(cfg)
        }
        self._consumed_jtis: set[str] = set()
        self._idempotency: dict[tuple[str, str, str], IdempotencyRecord] = {}
        self._idempotency_lock = None
        self._seq = 100

    async def list_by_owner(
        self, owner_sub: str, *, limit: int | None = None, offset: int = 0
    ) -> list[TicketRecord]:
        items = sorted(
            [t for t in self._tickets.values() if t.owner_sub == owner_sub],
            key=lambda t: t.created_at,
            reverse=True,
        )[offset:]
        return items[:limit] if limit is not None else items

    async def list_all(
        self, status: str | None = None, *, limit: int | None = None, offset: int = 0
    ) -> list[TicketRecord]:
        items = list(self._tickets.values())
        if status is not None:
            items = [t for t in items if t.status.value == status]
        sliced = sorted(items, key=lambda t: t.created_at, reverse=True)[offset:]
        return sliced[:limit] if limit is not None else sliced

    async def get_by_id(self, ticket_id: str) -> TicketRecord | None:
        return self._tickets.get(ticket_id)

    async def create_ticket(
        self, owner_sub: str, owner_email: str, subject: str, body: str
    ) -> TicketRecord:
        self._seq += 1
        rec = TicketRecord(
            ticket_id=f"T-{self._seq:03d}",
            owner_sub=owner_sub,
            owner_email=owner_email,
            subject=subject,
            body=body,
            status=TicketStatus.OPEN,
            created_at=self._clock.now(),
        )
        self._tickets[rec.ticket_id] = rec
        tx_log = self._tx_created_tickets.get()
        if tx_log is not None:
            tx_log.append(rec.ticket_id)
        return rec

    async def triage_ticket(
        self,
        ticket_id: str,
        category: TicketCategory,
        internal_note: str,
        draft_reply: str,
    ) -> TicketRecord | None:
        cur = self._tickets.get(ticket_id)
        if cur is None:
            return None
        upd = cur.model_copy(
            update={
                "status": TicketStatus.TRIAGED,
                "category": category,
                "internal_note": internal_note,
                "draft_reply": draft_reply,
            }
        )
        self._tickets[ticket_id] = upd
        return upd

    async def refund_manual(
        self,
        ticket_id: str,
        amount_cents: int,
        refunded_by_sub: str,
        now: datetime,
    ) -> TicketRecord:
        from src.shared.errors import ConflictError, NotFoundError, UnprocessableEntityError

        cur = self._tickets.get(ticket_id)
        if cur is None:
            raise NotFoundError("Not found", code="TICKET_NOT_FOUND")
        if cur.status == TicketStatus.REFUNDED:
            raise ConflictError("Already refunded", code="ALREADY_REFUNDED")
        if amount_cents > cur.charge_amount_cents:
            raise UnprocessableEntityError(
                "Refund exceeds charge",
                code="REFUND_EXCEEDS_CHARGE",
                details={
                    "amount_cents": amount_cents,
                    "charge_amount_cents": cur.charge_amount_cents,
                },
            )
        upd = cur.model_copy(
            update={
                "status": TicketStatus.REFUNDED,
                "refund_amount_cents": amount_cents,
                "refunded_by_sub": refunded_by_sub,
                "refunded_at": now,
            }
        )
        self._tickets[ticket_id] = upd
        return upd

    async def refund_with_assertion(
        self,
        ticket_id: str,
        amount_cents: int,
        refunded_by_sub: str,
        now: datetime,
        consumed_jti: str,
    ) -> TicketRecord:
        from src.shared.errors import ForbiddenError

        if consumed_jti in self._consumed_jtis:
            raise ForbiddenError("Replayed", code="HITL_ASSERTION_REPLAYED")
        res = await self.refund_manual(ticket_id, amount_cents, refunded_by_sub, now)
        self._consumed_jtis.add(consumed_jti)
        return res

    async def delete_ticket(self, ticket_id: str) -> bool:
        return self._tickets.pop(ticket_id, None) is not None

    async def reset_fixtures(self) -> None:
        self._idempotency.clear()
        self._consumed_jtis.clear()
        self._tickets = {t.ticket_id: t for t in build_seed_tickets(self._cfg)}


class _InMemoryAuditRepo:
    def __init__(self) -> None:
        self.events: list[AuditEventRecord] = []
        self.epoch = 1
        self.fail_writes = False
        self.epoch_reads = 0

    async def append_event(self, event: AuditEventRecord) -> None:
        if self.fail_writes:
            raise AuditUnavailable("Simulated Audit DB outage")
        self.events.append(event)

    async def query_events(
        self,
        lab_run_id: int,
        correlation_id: str | None = None,
        human_sub: str | None = None,
    ) -> list[AuditEventRecord]:
        return [
            e
            for e in self.events
            if e.lab_run_id == lab_run_id
            and (correlation_id is None or e.correlation_id == correlation_id)
            and (human_sub is None or e.human_sub == human_sub)
        ]

    async def current_lab_run_id(self) -> int:
        if self.fail_writes:
            raise AuditUnavailable("Simulated Audit DB outage")
        self.epoch_reads += 1
        return self.epoch

    async def advance_lab_run_id(self) -> int:
        self.epoch += 1
        return self.epoch


class _StubSecrets:
    def __init__(self, pem: str = "") -> None:
        self._pem = pem

    async def get_client_secret(self, _client_id: str) -> str:
        return "unused"

    async def get_db_credentials(self, _role: str) -> DbLease:
        return DbLease(
            username="u", password=secrets.token_urlsafe(8), lease_id="l", ttl_seconds=180
        )

    async def sign_hitl_jws(self, _claims: HitlAssertionClaims) -> str:
        raise AssertionError("Not used")

    async def get_transit_public_key_pem(self, _key_name: str) -> str:
        return self._pem

    async def get_transit_public_keys(self, _key_name: str) -> dict[int, str]:
        return {1: self._pem} if self._pem else {}

    async def get_audit_hmac_key(self) -> bytes:
        return b"k" * 32


class _StubIdp:
    def __init__(self, tokens: dict[str, VerifiedPrincipal]) -> None:
        self._tokens = tokens

    async def verify_access_token(
        self, token: str, expected_audience: str
    ) -> VerifiedPrincipal:
        principal = self._tokens.get(token)
        if principal is None:
            from src.shared.errors import TokenInvalid

            raise TokenInvalid("Unknown test token")
        if principal.aud != [expected_audience]:
            from src.shared.errors import AudienceMismatch

            raise AudienceMismatch("Bad audience")
        return principal

    async def exchange_token(
        self,
        _subject_token: str,
        _audience: str,
        _scope: str,
        _requested_token_type: RequestedTokenType,
    ) -> ExchangedToken:
        raise AssertionError("Not used")


def _make_ticket_harness() -> (
    tuple[Any, _InMemoryTicketRepo, _InMemoryAuditRepo, FrozenClock, dict[str, str]]
):
    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    alice_sub = cfg.oidc.seed_users["alice"].sub
    charlie_sub = cfg.oidc.seed_users["charlie"].sub
    diana_sub = cfg.oidc.seed_users["diana"].sub
    bob_sub = cfg.oidc.seed_users["bob"].sub
    admin_sub = cfg.oidc.seed_users["lab-admin"].sub
    exp_ts = int((clock.now() + timedelta(minutes=5)).timestamp())

    tokens = {
        "alice-tok": VerifiedPrincipal(
            sub=alice_sub,
            azp="web-app",
            aud=["tickets-api"],
            email="alice@support.local",
            email_verified=True,
            roles=frozenset({"customer"}),
            scopes=frozenset({"tickets:read_own", "tickets:create"}),
            effective_permissions=frozenset({"tickets:read_own", "tickets:create"}),
            exp=exp_ts,
        ),
        "alice-no-email": VerifiedPrincipal(
            sub=alice_sub,
            azp="web-app",
            aud=["tickets-api"],
            email=None,
            email_verified=True,
            roles=frozenset({"customer"}),
            scopes=frozenset({"tickets:read_own", "tickets:create"}),
            effective_permissions=frozenset({"tickets:read_own", "tickets:create"}),
            exp=exp_ts,
        ),
        "diana-tok": VerifiedPrincipal(
            sub=diana_sub,
            azp="web-app",
            aud=["tickets-api"],
            email="diana@support.local",
            email_verified=True,
            roles=frozenset({"support_agent"}),
            scopes=frozenset(
                {"tickets:read_own", "tickets:create", "tickets:read_all", "tickets:triage"}
            ),
            effective_permissions=frozenset(
                {"tickets:read_own", "tickets:create", "tickets:read_all", "tickets:triage"}
            ),
            exp=exp_ts,
        ),
        "bob-tok": VerifiedPrincipal(
            sub=bob_sub,
            azp="web-app",
            aud=["tickets-api"],
            email="bob@support.local",
            email_verified=True,
            roles=frozenset({"support_manager"}),
            scopes=frozenset(
                {
                    "tickets:read_own",
                    "tickets:create",
                    "tickets:read_all",
                    "tickets:triage",
                    "tickets:refund",
                    "tickets:delete",
                }
            ),
            effective_permissions=frozenset(
                {
                    "tickets:read_own",
                    "tickets:create",
                    "tickets:read_all",
                    "tickets:triage",
                    "tickets:refund",
                    "tickets:delete",
                }
            ),
            exp=exp_ts,
        ),
        "admin-tok": VerifiedPrincipal(
            sub=admin_sub,
            azp="lab-admin",
            aud=["tickets-api"],
            email="lab-admin@support.local",
            email_verified=True,
            roles=frozenset({"lab_admin"}),
            scopes=frozenset({"tickets:admin_reset"}),
            effective_permissions=frozenset({"tickets:admin_reset"}),
            exp=exp_ts,
        ),
    }

    repo = _InMemoryTicketRepo(cfg, clock)
    audit = _InMemoryAuditRepo()
    app = create_app(
        cfg=cfg,
        clock=clock,
        idp=_StubIdp(tokens),
        secrets=_StubSecrets(),
        repo=repo,
        audit=audit,
        hmac_key_provider=lambda: asyncio.sleep(0, result=b"h" * 32),
    )
    subs = {"alice": alice_sub, "charlie": charlie_sub}
    return app, repo, audit, clock, subs
