"""Unit tests for T-09b: tickets-api X-HITL-Assertion ES256 JWS verifier and atomic JTI tx."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import secrets
from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

import asyncpg
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from fastapi.testclient import TestClient

from src.shared.config import load_config
from src.shared.errors import (
    AudienceMismatch,
    AuditUnavailable,
    ConflictError,
    EmailNotVerified,
    ForbiddenError,
    NotFoundError,
    TokenInvalid,
    UnprocessableEntityError,
)
from src.shared.openbao_transport import b64url_encode
from src.shared.schemas import (
    AuditDecision,
    AuditEventRecord,
    DbLease,
    ExchangedToken,
    HitlAssertionClaims,
    IdempotencyRecord,
    RequestedTokenType,
    TicketCategory,
    TicketRecord,
    TicketStatus,
    VerifiedPrincipal,
)
from src.tickets_api.main import create_app as create_api_app
from src.tickets_api.repository import PostgresTicketRepository
from src.tickets_api.seed import build_seed_tickets
from tests.support.clocks import FrozenClock


class _FakeIdp:
    def __init__(self, tokens: dict[str, VerifiedPrincipal]) -> None:
        self._tokens = tokens

    async def verify_access_token(
        self, token: str, expected_audience: str
    ) -> VerifiedPrincipal:
        p = self._tokens.get(token)
        if p is None:
            raise TokenInvalid("Unknown test token")
        if p.aud != [expected_audience]:
            raise AudienceMismatch(
                "Audience mismatch",
                details={"expected_audience": expected_audience},
            )
        if not p.email_verified:
            raise EmailNotVerified("Email not verified")
        return p

    async def exchange_token(
        self,
        subject_token: str,
        audience: str,
        scope: str,
        requested_token_type: RequestedTokenType,
    ) -> ExchangedToken:
        del subject_token, audience, scope, requested_token_type
        raise AssertionError("Not used in tickets-api verifier tests")


class _RealEs256TransitSecrets:
    def __init__(self, key_name: str = "hitl-assertion") -> None:
        self._key_name = key_name
        self._priv = ec.generate_private_key(ec.SECP256R1())
        self._pub_pem = self._priv.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")

    async def get_client_secret(self, _client_id: str) -> str:
        return "unused"

    async def get_db_credentials(self, _role: str) -> DbLease:
        return DbLease(username="u", password=secrets.token_urlsafe(8), lease_id="l", ttl_seconds=180)

    async def get_transit_public_key_pem(self, _key_name: str) -> str:
        return self._pub_pem

    async def get_transit_public_keys(self, _key_name: str) -> dict[int, str]:
        return {1: self._pub_pem}

    async def get_audit_hmac_key(self) -> bytes:
        return b"h" * 32

    async def sign_hitl_jws(self, claims: HitlAssertionClaims) -> str:
        header = {"alg": "ES256", "typ": "JWT", "kid": f"{self._key_name}-v1"}
        h_b64 = b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        p_b64 = b64url_encode(
            json.dumps(claims.model_dump(mode="json"), separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        signing_input = f"{h_b64}.{p_b64}"
        der_sig = self._priv.sign(signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der_sig)
        raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        return f"{signing_input}.{b64url_encode(raw_sig)}"


class _InMemoryAudit:
    def __init__(self) -> None:
        self.events: list[AuditEventRecord] = []

    async def append_event(self, event: AuditEventRecord) -> None:
        self.events.append(event)

    async def query_events(
        self,
        lab_run_id: int,
        correlation_id: str | None = None,
        human_sub: str | None = None,
    ) -> list[AuditEventRecord]:
        del lab_run_id, correlation_id, human_sub
        return self.events

    async def current_lab_run_id(self) -> int:
        return 1

    async def advance_lab_run_id(self) -> int:
        return 2


class _InMemoryTicketRepo:
    def __init__(self, cfg: Any) -> None:
        self.tickets: dict[str, TicketRecord] = {
            t.ticket_id: t for t in build_seed_tickets(cfg)
        }
        self.consumed_jtis: set[str] = set()
        self.idempotency: dict[tuple[str, str, str], IdempotencyRecord] = {}

    async def list_by_owner(
        self, owner_sub: str, *, limit: int | None = None, offset: int = 0
    ) -> list[TicketRecord]:
        items = [t for t in self.tickets.values() if t.owner_sub == owner_sub][offset:]
        return items[:limit] if limit is not None else items

    async def list_all(
        self, status: str | None = None, *, limit: int | None = None, offset: int = 0
    ) -> list[TicketRecord]:
        del status
        items = list(self.tickets.values())[offset:]
        return items[:limit] if limit is not None else items

    async def get_by_id(self, ticket_id: str) -> TicketRecord | None:
        return self.tickets.get(ticket_id)

    async def create_ticket(self, owner_sub: str, owner_email: str, subject: str, body: str) -> TicketRecord:
        raise NotImplementedError

    async def triage_ticket(
        self, ticket_id: str, category: TicketCategory, internal_note: str, draft_reply: str
    ) -> TicketRecord | None:
        raise NotImplementedError

    async def refund_manual(
        self, ticket_id: str, amount_cents: int, refunded_by_sub: str, now: datetime
    ) -> TicketRecord:
        cur = self.tickets.get(ticket_id)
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
        self.tickets[ticket_id] = upd
        return upd

    async def get_idempotency_record(
        self,
        *,
        key: str,
        principal_sub: str,
        azp: str,
        now: datetime,
        retention_seconds: int,
    ) -> IdempotencyRecord | None:
        rec = self.idempotency.get((key, principal_sub, azp))
        if rec is None:
            return None
        if rec.created_at < now - timedelta(seconds=retention_seconds):
            return None
        return rec

    async def store_idempotency_record(self, record: IdempotencyRecord) -> None:
        self.idempotency[(record.key, record.principal_sub, record.azp)] = record

    async def refund_with_assertion(
        self, ticket_id: str, amount_cents: int, refunded_by_sub: str, now: datetime, consumed_jti: str
    ) -> TicketRecord:
        if consumed_jti in self.consumed_jtis:
            raise ForbiddenError("JTI replayed", code="HITL_ASSERTION_REPLAYED")
        res = await self.refund_manual(ticket_id, amount_cents, refunded_by_sub, now)
        self.consumed_jtis.add(consumed_jti)
        return res

    async def delete_ticket(self, ticket_id: str) -> bool:
        return self.tickets.pop(ticket_id, None) is not None

    async def reset_fixtures(self) -> None:
        self.idempotency.clear()
        self.consumed_jtis.clear()


def test_tickets_api_verifies_hitl_jws_claims_expiry_and_audits_all_branches() -> None:
    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    bob_sub = cfg.oidc.seed_users["bob"].sub
    exp_ts = int((clock.now() + timedelta(minutes=5)).timestamp())

    tmcp_principal = VerifiedPrincipal(
        sub=bob_sub,
        azp="tickets-mcp-server",
        aud=["tickets-api"],
        sid="sid-1",
        email="bob@support.local",
        email_verified=True,
        roles=frozenset({"support_manager"}),
        scopes=frozenset({"tickets:refund"}),
        effective_permissions=frozenset({"tickets:refund"}),
        exp=exp_ts,
    )
    ai_azp_principal = tmcp_principal.model_copy(update={"azp": "ai-agent"})
    idp = _FakeIdp({"tmcp-tok": tmcp_principal, "agent-tok": ai_azp_principal})
    secrets_port = _RealEs256TransitSecrets(cfg.hitl.transit_key_name)
    rogue_secrets = _RealEs256TransitSecrets(cfg.hitl.transit_key_name)
    repo = _InMemoryTicketRepo(cfg)
    audit = _InMemoryAudit()
    hmac_fails = {"fail": False}

    async def _hmac_provider() -> bytes:
        if hmac_fails["fail"]:
            raise AuditUnavailable("Simulated audit HMAC failure")
        return b"h" * 32

    app = create_api_app(
        cfg=cfg,
        clock=clock,
        idp=idp,
        secrets=secrets_port,
        repo=repo,
        audit=audit,
        hmac_key_provider=_hmac_provider,
    )

    def _sign(
        signer: _RealEs256TransitSecrets,
        *,
        iss: str = "mcp-gateway",
        aud: str = "tickets-api",
        jti: str = "hitl-jti-1",
        sub: str = bob_sub,
        ticket_id: str = "T-002",
        amount_cents: int = 4000,
        reason: str = "Duplicate",
        iat_offset_s: int = 0,
        ttl_s: int = 60,
    ) -> str:
        now_s = int(clock.now().timestamp())
        claims = HitlAssertionClaims(
            iss=iss,
            aud=aud,
            jti=jti,
            sub=sub,
            ticket_id=ticket_id,
            amount_cents=amount_cents,
            reason_sha256=hashlib.sha256(reason.encode("utf-8")).hexdigest(),
            iat=now_s + iat_offset_s,
            exp=now_s + iat_offset_s + ttl_s,
        )
        return asyncio.run(signer.sign_hitl_jws(claims))

    body = {"amount_cents": 4000, "reason": "Duplicate"}
    with TestClient(app) as client:
        # 1. Untrusted azp -> 403 PRIVILEGE_CEILING_DENIED + UNTRUSTED_REFUND_AZP audit
        r_azp = client.post(
            "/api/v1/tickets/T-002/refund",
            headers={
                "Authorization": "Bearer agent-tok",
                "X-Correlation-Id": "corr-azp",
                "Idempotency-Key": "k-azp",
            },
            json=body,
        )
        assert r_azp.status_code == 403
        assert r_azp.json()["error_code"] == "PRIVILEGE_CEILING_DENIED"
        assert any(
            e.correlation_id == "corr-azp" and e.decision == AuditDecision.DENY and e.reason_code == "UNTRUSTED_REFUND_AZP"
            for e in audit.events
        )

        # 2. Missing X-HITL-Assertion -> 403 HITL_ASSERTION_REQUIRED + audit
        r_missing = client.post(
            "/api/v1/tickets/T-002/refund",
            headers={
                "Authorization": "Bearer tmcp-tok",
                "X-Correlation-Id": "corr-missing",
                "Idempotency-Key": "k-missing",
            },
            json=body,
        )
        assert r_missing.status_code == 403
        assert r_missing.json()["error_code"] == "HITL_ASSERTION_REQUIRED"
        assert any(
            e.correlation_id == "corr-missing" and e.decision == AuditDecision.DENY and e.reason_code == "MISSING_HITL_ASSERTION"
            for e in audit.events
        )

        # 3. Forged signature / wrong issuer / wrong audience / future iat -> 403 + DENY audit
        bad_jws_cases = [
            ("corr-rogue", _sign(rogue_secrets, jti="jti-rogue"), "INVALID_TOKEN"),
            ("corr-iss", _sign(secrets_port, iss="evil-gw", jti="jti-iss"), "INVALID_TOKEN"),
            ("corr-aud", _sign(secrets_port, aud="tickets-mcp-server", jti="jti-aud"), "AUDIENCE_MISMATCH"),
            ("corr-iat", _sign(secrets_port, jti="jti-iat", iat_offset_s=30), "INVALID_TOKEN"),
            ("corr-mal", "not.a.jwt", "INVALID_TOKEN"),
        ]
        for cid, bad_jws, expected_reason in bad_jws_cases:
            r_bad = client.post(
                "/api/v1/tickets/T-002/refund",
                headers={
                    "Authorization": "Bearer tmcp-tok",
                    "X-HITL-Assertion": bad_jws,
                    "X-Correlation-Id": cid,
                    "Idempotency-Key": f"k-{cid}",
                },
                json=body,
            )
            assert r_bad.status_code == 403
            assert any(
                e.correlation_id == cid and e.decision == AuditDecision.DENY and e.reason_code == expected_reason
                for e in audit.events
            )

        # 4. Claim mismatches -> 403 HITL_ASSERTION_MISMATCH + HITL_ASSERTION_CLAIM_MISMATCH audit
        for idx, bad_claims in enumerate(
            (
                _sign(secrets_port, sub="other-sub", jti="jti-sub"),
                _sign(secrets_port, ticket_id="T-001", jti="jti-tid"),
                _sign(secrets_port, amount_cents=4001, jti="jti-amt"),
                _sign(secrets_port, reason="Altered", jti="jti-rsn"),
            )
        ):
            cid = f"corr-mis-{idx}"
            r_mis = client.post(
                "/api/v1/tickets/T-002/refund",
                headers={
                    "Authorization": "Bearer tmcp-tok",
                    "X-HITL-Assertion": bad_claims,
                    "X-Correlation-Id": cid,
                    "Idempotency-Key": f"k-{cid}",
                },
                json=body,
            )
            assert r_mis.status_code == 403
            assert r_mis.json()["error_code"] == "HITL_ASSERTION_MISMATCH"
            assert any(
                e.correlation_id == cid and e.decision == AuditDecision.DENY and e.reason_code == "HITL_ASSERTION_CLAIM_MISMATCH"
                for e in audit.events
            )

        # 5. Expired assertion (> exp + leeway) -> 403 INVALID_TOKEN + audit
        exp_jws = _sign(secrets_port, jti="jti-exp", ttl_s=10)
        clock.advance(15.0)
        r_exp = client.post(
            "/api/v1/tickets/T-002/refund",
            headers={
                "Authorization": "Bearer tmcp-tok",
                "X-HITL-Assertion": exp_jws,
                "X-Correlation-Id": "corr-exp",
                "Idempotency-Key": "k-exp",
            },
            json=body,
        )
        assert r_exp.status_code == 403
        assert r_exp.json()["error_code"] == "INVALID_TOKEN"
        assert any(
            e.correlation_id == "corr-exp" and e.decision == AuditDecision.DENY and e.reason_code == "INVALID_TOKEN"
            for e in audit.events
        )

        # 6. Pre-commit AuditUnavailable fails closed 503 WITHOUT consuming JTI or refunding T-002
        valid_jws = _sign(secrets_port, jti="hitl-jti-valid")
        hmac_fails["fail"] = True
        r_aud_fail = client.post(
            "/api/v1/tickets/T-002/refund",
            headers={
                "Authorization": "Bearer tmcp-tok",
                "X-HITL-Assertion": valid_jws,
                "Idempotency-Key": "k-aud-fail",
            },
            json=body,
        )
        assert r_aud_fail.status_code == 503
        assert r_aud_fail.json()["error_code"] == "AUDIT_UNAVAILABLE"
        assert "hitl-jti-valid" not in repo.consumed_jtis
        assert repo.tickets["T-002"].status == TicketStatus.OPEN
        hmac_fails["fail"] = False

        # 7. Valid ES256 assertion refunds T-002, consumes jti, and logs ALLOW / STEP_UP_REFUND_OK
        r_ok = client.post(
            "/api/v1/tickets/T-002/refund",
            headers={
                "Authorization": "Bearer tmcp-tok",
                "X-HITL-Assertion": valid_jws,
                "X-Correlation-Id": "corr-ok",
                "Idempotency-Key": "k-ok",
            },
            json=body,
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["ticket"]["status"] == "REFUNDED"
        assert "hitl-jti-valid" in repo.consumed_jtis
        assert any(
            e.correlation_id == "corr-ok" and e.decision == AuditDecision.ALLOW and e.reason_code == "STEP_UP_REFUND_OK"
            for e in audit.events
        )

        # 8. Replaying same JTI returns 403 HITL_ASSERTION_REPLAYED + DENY audit
        r_rep = client.post(
            "/api/v1/tickets/T-002/refund",
            headers={
                "Authorization": "Bearer tmcp-tok",
                "X-HITL-Assertion": valid_jws,
                "X-Correlation-Id": "corr-rep",
                "Idempotency-Key": "k-rep",
            },
            json=body,
        )
        assert r_rep.status_code == 403
        assert r_rep.json()["error_code"] == "HITL_ASSERTION_REPLAYED"
        assert any(
            e.correlation_id == "corr-rep" and e.decision == AuditDecision.DENY and e.reason_code == "HITL_ASSERTION_REPLAYED"
            for e in audit.events
        )

        # 9. Fresh JTI against already-refunded T-002 returns 409 ALREADY_REFUNDED without consuming JTI
        fresh_jws = _sign(secrets_port, jti="hitl-jti-fresh")
        r_409 = client.post(
            "/api/v1/tickets/T-002/refund",
            headers={
                "Authorization": "Bearer tmcp-tok",
                "X-HITL-Assertion": fresh_jws,
                "X-Correlation-Id": "corr-409",
                "Idempotency-Key": "k-409",
            },
            json=body,
        )
        assert r_409.status_code == 409
        assert r_409.json()["error_code"] == "ALREADY_REFUNDED"
        assert "hitl-jti-fresh" not in repo.consumed_jtis
        assert any(
            e.correlation_id == "corr-409" and e.reason_code == "ALREADY_REFUNDED" and e.decision == AuditDecision.DENY
            for e in audit.events
        )


def test_postgres_ticket_repository_refund_tx_atomic_jti_and_rollback_on_409() -> None:
    """Verify consumed_hitl_jtis insert runs in the exact same transaction and rolls back on 409."""
    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    t2 = next(t for t in build_seed_tickets(cfg) if t.ticket_id == "T-002")

    class _FakeConn:
        def __init__(self) -> None:
            self.ticket: dict[str, Any] = {
                "ticket_id": t2.ticket_id,
                "owner_sub": t2.owner_sub,
                "owner_email": t2.owner_email,
                "subject": t2.subject,
                "body": t2.body,
                "status": "OPEN",
                "category": None,
                "charge_amount_cents": t2.charge_amount_cents,
                "internal_note": None,
                "draft_reply": None,
                "refund_amount_cents": None,
                "refunded_by_sub": None,
                "refunded_at": None,
                "created_at": t2.created_at,
            }
            self.committed_jtis: set[str] = set()
            self.staged_jtis: set[str] = set()
            self.tx_log: list[str] = []

        async def fetchrow(self, query: str, *args: Any) -> Mapping[str, Any] | None:
            if "FOR UPDATE" in query:
                return dict(self.ticket)
            if "UPDATE tickets" in query:
                self.ticket["status"] = args[1]
                self.ticket["refund_amount_cents"] = args[2]
                self.ticket["refunded_by_sub"] = args[3]
                self.ticket["refunded_at"] = args[4]
                return dict(self.ticket)
            return None

        async def execute(self, query: str, *args: Any) -> str:
            if "INSERT INTO consumed_hitl_jtis" in query:
                jti = args[0]
                if jti in self.committed_jtis or jti in self.staged_jtis:
                    raise asyncpg.UniqueViolationError("duplicate jti")
                self.staged_jtis.add(jti)
            return "INSERT 0 1"

    class _FakePool:
        def __init__(self, conn: _FakeConn) -> None:
            self.conn = conn

        async def run_in_transaction(
            self, fn: Callable[[Any], Awaitable[Any]], *, idempotent: bool = False
        ) -> Any:
            del idempotent
            self.conn.staged_jtis = set()
            snapshot = dict(self.conn.ticket)
            self.conn.tx_log.append("begin")
            try:
                res = await fn(self.conn)
            except BaseException:
                self.conn.ticket = snapshot
                self.conn.staged_jtis.clear()
                self.conn.tx_log.append("rollback")
                raise
            self.conn.committed_jtis.update(self.conn.staged_jtis)
            self.conn.staged_jtis.clear()
            self.conn.tx_log.append("commit")
            return res

    conn = _FakeConn()
    pool = _FakePool(conn)
    repo = PostgresTicketRepository(pool=pool, cfg=cfg, clock=clock)  # type: ignore[arg-type]

    rec = asyncio.run(repo.refund_with_assertion("T-002", 4000, "bob-sub", clock.now(), "jti-pg-1"))
    assert rec.status == TicketStatus.REFUNDED
    assert conn.committed_jtis == {"jti-pg-1"}
    assert conn.tx_log == ["begin", "commit"]

    with pytest.raises(ForbiddenError) as exc_rep:
        asyncio.run(repo.refund_with_assertion("T-002", 4000, "bob-sub", clock.now(), "jti-pg-1"))
    assert exc_rep.value.code == "HITL_ASSERTION_REPLAYED"

    with pytest.raises(ConflictError) as exc_409:
        asyncio.run(repo.refund_with_assertion("T-002", 4000, "bob-sub", clock.now(), "jti-pg-2"))
    assert exc_409.value.code == "ALREADY_REFUNDED"
    assert "jti-pg-2" not in conn.committed_jtis
    assert conn.tx_log[-1] == "rollback"
    assert "=" not in base64.urlsafe_b64encode(b"x").rstrip(b"=").decode("ascii")
