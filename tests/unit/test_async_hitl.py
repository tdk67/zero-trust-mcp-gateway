"""Unit tests for T-18b: async HITL for unattended agent actions (ADR-13)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from fastapi.testclient import TestClient
from pydantic import ValidationError

from src.mcp_gateway.hitl_executor import build_hitl_assertion_claims
from src.mcp_gateway.hitl_service import HitlService
from src.mcp_gateway.repository import InMemoryHitlRepository
from src.mcp_gateway.rules.hitl import HitlRule
from src.mcp_gateway.upstream_client import extract_safe_mcp_meta
from src.shared.config import DEFAULT_CONFIG_PATH, AppConfig, load_config
from src.shared.errors import AudienceMismatch, ConflictError, EmailNotVerified, ForbiddenError, NotFoundError, TokenInvalid, UnprocessableEntityError
from src.shared.jcs import compute_hitl_params_hash
from src.shared.mcp_session import mcp_tool_to_descriptor
from src.shared.openbao_transport import b64url_encode, verify_hitl_jws
from src.shared.ports import PolicyContext
from src.shared.schemas import (
    AuditDecision,
    AuditEventRecord,
    DbLease,
    ExchangedToken,
    HitlApprovalRecord,
    HitlAssertionClaims,
    HitlStatus,
    IdempotencyRecord,
    RequestedTokenType,
    TicketCategory,
    TicketRecord,
    TicketStatus,
    TriggerType,
    VerifiedPrincipal,
)
from src.tickets_api.main import create_app as create_api_app
from src.tickets_api.seed import build_seed_tickets
from src.tickets_mcp_server.tools import TicketToolRegistry
from tests.support.clocks import FrozenClock


def _raw_default_config() -> dict[str, Any]:
    return json.loads(DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))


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
        raise AssertionError("Not used in async HITL unit tests")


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


class _InMemoryTicketRepo:
    def __init__(self, cfg: AppConfig) -> None:
        self.tickets: dict[str, TicketRecord] = {
            t.ticket_id: t for t in build_seed_tickets(cfg)
        }
        # Ensure T-002 has enough charge to test > $100 unattended cap rejection cleanly.
        self.tickets["T-002"] = self.tickets["T-002"].model_copy(
            update={"charge_amount_cents": 25000}
        )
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
            raise UnprocessableEntityError("Refund exceeds charge", code="REFUND_EXCEEDS_CHARGE")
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

    async def refund_with_assertion(
        self, ticket_id: str, amount_cents: int, refunded_by_sub: str, now: datetime, consumed_jti: str
    ) -> TicketRecord:
        if consumed_jti in self.consumed_jtis:
            raise ForbiddenError("JTI replayed", code="HITL_ASSERTION_REPLAYED")
        res = await self.refund_manual(ticket_id, amount_cents, refunded_by_sub, now)
        self.consumed_jtis.add(consumed_jti)
        return res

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
        if rec is None or rec.created_at < now - timedelta(seconds=retention_seconds):
            return None
        return rec

    async def store_idempotency_record(self, record: IdempotencyRecord) -> None:
        self.idempotency[(record.key, record.principal_sub, record.azp)] = record

    async def delete_ticket(self, ticket_id: str) -> bool:
        return self.tickets.pop(ticket_id, None) is not None

    async def reset_fixtures(self) -> None:
        self.idempotency.clear()
        self.consumed_jtis.clear()


def _refund_descriptor(cfg: AppConfig) -> Any:
    registry = TicketToolRegistry(cfg, mode="standard")
    tool = next(t for t in registry.list_tools() if t.name == "issue_refund")
    return mcp_tool_to_descriptor("tickets-mcp-server", tool)


def _principal(
    *,
    sub: str,
    azp: str,
    aud: str = "mcp-gateway",
    role: str = "support_manager",
    sid: str = "sid-offline-1",
    scopes: frozenset[str] = frozenset({"tickets:read_all", "tickets:triage"}),
    exp_ts: int = 2_000_000_000,
) -> VerifiedPrincipal:
    return VerifiedPrincipal(
        sub=sub,
        azp=azp,
        aud=[aud],
        sid=sid,
        email=f"{sub}@support.local",
        email_verified=True,
        roles=frozenset({role}),
        scopes=scopes,
        effective_permissions=scopes,
        exp=exp_ts,
    )


def _seed_pending(
    repo: InMemoryHitlRepository,
    clock: FrozenClock,
    *,
    sub: str,
    sid: str,
    agent_client_id: str,
    ticket_id: str = "T-002",
    amount_cents: int = 4000,
    reason: str = "Duplicate charge",
    ttl_seconds: int = 60,
) -> HitlApprovalRecord:
    phash = compute_hitl_params_hash(
        human_sub=sub,
        sid=sid,
        agent_client_id=agent_client_id,
        ticket_id=ticket_id,
        amount_cents=amount_cents,
        reason=reason,
    )
    return asyncio.run(
        repo.create_or_get_pending(
            human_sub=sub,
            sid=sid,
            agent_client_id=agent_client_id,
            ticket_id=ticket_id,
            amount_cents=amount_cents,
            reason=reason,
            params_hash=phash,
            expires_at=clock.now() + timedelta(seconds=ttl_seconds),
        )
    )


def test_async_hitl_config_defaults_and_invariants(tmp_path: Path) -> None:
    default_cfg = load_config(profile="default")
    assert default_cfg.hitl.unattended_window_seconds.min == 900
    assert default_cfg.hitl.unattended_window_seconds.default == 86400
    assert default_cfg.hitl.unattended_window_seconds.max == 604800
    assert default_cfg.hitl.expiry_warning_seconds == 3600
    assert default_cfg.refunds.unattended_cap_cents == 10000

    test_cfg = load_config(profile="test")
    assert test_cfg.hitl.unattended_window_seconds.min == 2
    assert test_cfg.hitl.unattended_window_seconds.default == 5
    assert test_cfg.hitl.unattended_window_seconds.max == 10
    assert test_cfg.hitl.expiry_warning_seconds == 2
    assert test_cfg.refunds.unattended_cap_cents == 10000

    # Window ordering invariant: min <= default <= max
    bad_win = _raw_default_config()
    bad_win["hitl"]["unattended_window_seconds"] = {"min": 1000, "default": 500, "max": 2000}
    p_win = tmp_path / "bad_win.json"
    p_win.write_text(json.dumps(bad_win), encoding="utf-8")
    with pytest.raises(ValidationError, match="min <= default <= max"):
        load_config(config_path=p_win)

    # Cap invariant: refunds.unattended_cap_cents <= hitl.max_refund_amount_cents
    bad_cap = _raw_default_config()
    bad_cap["refunds"]["unattended_cap_cents"] = bad_cap["hitl"]["max_refund_amount_cents"] + 1
    p_cap = tmp_path / "bad_cap.json"
    p_cap.write_text(json.dumps(bad_cap), encoding="utf-8")
    with pytest.raises(ValidationError, match="unattended_cap_cents"):
        load_config(config_path=p_cap)

    # Missing required keys fail fast
    for drop_fn in (
        lambda d: d.pop("refunds"),
        lambda d: d["hitl"].pop("unattended_window_seconds"),
        lambda d: d["hitl"].pop("expiry_warning_seconds"),
    ):
        raw = _raw_default_config()
        drop_fn(raw)
        p_miss = tmp_path / "miss.json"
        p_miss.write_text(json.dumps(raw), encoding="utf-8")
        with pytest.raises(ValidationError):
            load_config(config_path=p_miss)


def test_extract_safe_mcp_meta_filters_async_hitl_keys() -> None:
    iso = "2026-12-20T12:00:00Z"
    assert extract_safe_mcp_meta(
        {
            "trigger_type": "scheduled",
            "approval_window_seconds": 1800,
            "grant_expires_at": iso,
            "extra_unsafe": "drop-me",
        }
    ) == {
        "trigger_type": "scheduled",
        "approval_window_seconds": 1800,
        "grant_expires_at": iso,
    }
    assert extract_safe_mcp_meta({"grant_expires_at": 1797768000}) == {
        "grant_expires_at": 1797768000
    }
    # Invalid types must never leak through
    assert (
        extract_safe_mcp_meta(
            {
                "approval_window_seconds": True,
                "grant_expires_at": False,
            }
        )
        == {}
    )
    assert (
        extract_safe_mcp_meta(
            {
                "approval_window_seconds": "1800",
                "grant_expires_at": "not-an-iso-date",
            }
        )
        == {}
    )
    assert (
        extract_safe_mcp_meta(
            {
                "approval_window_seconds": 1800.5,
                "grant_expires_at": "2026-12-20T12:00:00",  # naive (no tz)
            }
        )
        == {}
    )


def test_hitl_service_forces_distinct_approver_for_unattended_only() -> None:
    cfg = load_config(profile="test")
    assert cfg.hitl.require_distinct_approver is False
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    exp_ts = int((clock.now() + timedelta(minutes=5)).timestamp())
    bob_sub = cfg.oidc.seed_users["bob"].sub
    erin_sub = cfg.oidc.seed_users["erin"].sub

    repo = InMemoryHitlRepository(clock=clock)
    audit = _InMemoryAudit()
    idp = _FakeIdp(
        {
            "bob-hitl": _principal(
                sub=bob_sub,
                azp="web-app",
                aud="mcp-gateway-hitl",
                scopes=frozenset({"hitl:decide"}),
                exp_ts=exp_ts,
            ),
            "erin-hitl": _principal(
                sub=erin_sub,
                azp="web-app",
                aud="mcp-gateway-hitl",
                scopes=frozenset({"hitl:decide"}),
                exp_ts=exp_ts,
            ),
        }
    )

    async def _hmac() -> bytes:
        return b"h" * 32

    async def _sync_epoch() -> int:
        return 1

    svc = HitlService(
        cfg=cfg,
        clock=clock,
        idp=idp,
        repo=repo,
        audit=audit,
        hmac_key_provider=_hmac,
        sync_lab_epoch=_sync_epoch,
    )

    # Interactive request: self-approval still allowed when config require_distinct_approver=False
    inter_p = _seed_pending(
        repo, clock, sub=bob_sub, sid="sid-bob-1", agent_client_id="ai-agent", ticket_id="T-001"
    )
    inter_approved = asyncio.run(
        svc.approve(bearer_token="bob-hitl", approval_id=inter_p.approval_id, correlation_id="c-int")
    )
    assert inter_approved.status == HitlStatus.APPROVED
    assert inter_approved.approver_sub == bob_sub

    # Unattended request: self-approval FORCED DENIED even with require_distinct_approver=False
    sched_p = _seed_pending(
        repo,
        clock,
        sub=bob_sub,
        sid="sid-offline-1",
        agent_client_id="agent-scheduler",
        ticket_id="T-002",
    )
    with pytest.raises(ForbiddenError) as exc_self:
        asyncio.run(
            svc.approve(
                bearer_token="bob-hitl", approval_id=sched_p.approval_id, correlation_id="c-self"
            )
        )
    assert exc_self.value.code == "HITL_DISTINCT_APPROVER_REQUIRED"
    assert repo.get_snapshot(sched_p.approval_id).status == HitlStatus.PENDING  # type: ignore[union-attr]
    assert any(
        e.correlation_id == "c-self"
        and e.decision == AuditDecision.DENY
        and e.reason_code == "HITL_DISTINCT_APPROVER_REQUIRED"
        for e in audit.events
    )

    # Distinct manager (Erin) can approve the unattended request
    erin_approved = asyncio.run(
        svc.approve(
            bearer_token="erin-hitl", approval_id=sched_p.approval_id, correlation_id="c-erin"
        )
    )
    assert erin_approved.status == HitlStatus.APPROVED
    assert erin_approved.approver_sub == erin_sub


def test_hitl_rule_window_clamping_early_cap_and_awaiting_decision() -> None:
    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    bob_sub = cfg.oidc.seed_users["bob"].sub
    repo = InMemoryHitlRepository(clock=clock)
    rule = HitlRule(cfg=cfg, hitl_repo=repo, clock=clock)
    desc = _refund_descriptor(cfg)
    sched_principal = _principal(sub=bob_sub, azp="agent-scheduler", sid="sid-offline-1")
    inter_principal = _principal(sub=bob_sub, azp="ai-agent", sid="sid-web-1")

    def _eval(
        principal: VerifiedPrincipal,
        args: dict[str, Any],
        mcp_meta: dict[str, Any] | None = None,
    ) -> Any:
        return asyncio.run(
            rule.evaluate(
                PolicyContext(
                    correlation_id="c-rule",
                    method="tools/call",
                    server_id="tickets-mcp-server",
                    tool_name="issue_refund",
                    arguments=args,
                    principal=principal,
                    descriptor=desc,
                    metadata={"mcp_meta": mcp_meta} if mcp_meta is not None else {},
                )
            )
        )

    # 1. Early unattended cap check: over cap rejected with no PENDING row created
    over = _eval(
        sched_principal,
        {"ticket_id": "T-002", "amount_cents": 10001, "reason": "Over cap"},
    )
    assert over.allowed is False
    assert over.decision == AuditDecision.DENY
    assert over.reason_code == "REFUND_EXCEEDS_UNATTENDED_CAP"
    assert asyncio.run(repo.list_pending(bob_sub, clock.now())) == []

    # 2. Default unattended window (test profile default=5s)
    d_def = _eval(
        sched_principal,
        {"ticket_id": "T-002", "amount_cents": 10000, "reason": "Exact cap default"},
    )
    assert d_def.reason_code == "HITL_REQUIRED"
    assert d_def.details["expires_at"] == (clock.now() + timedelta(seconds=5)).isoformat()

    # 3. Clamp below min (1s -> min=2s)
    d_min = _eval(
        sched_principal,
        {"ticket_id": "T-002", "amount_cents": 5000, "reason": "Below min"},
        mcp_meta={"approval_window_seconds": 1},
    )
    assert d_min.details["expires_at"] == (clock.now() + timedelta(seconds=2)).isoformat()

    # 4. Clamp above max (999s -> max=10s)
    d_max = _eval(
        sched_principal,
        {"ticket_id": "T-002", "amount_cents": 5000, "reason": "Above max"},
        mcp_meta={"approval_window_seconds": 999},
    )
    assert d_max.details["expires_at"] == (clock.now() + timedelta(seconds=10)).isoformat()

    # 5. Clamp to grant_expires_at (ISO-8601 string) when earlier than clamped window
    grant_exp_iso = (clock.now() + timedelta(seconds=3)).isoformat()
    d_grant_iso = _eval(
        sched_principal,
        {"ticket_id": "T-002", "amount_cents": 5000, "reason": "Grant iso cap"},
        mcp_meta={"approval_window_seconds": 10, "grant_expires_at": grant_exp_iso},
    )
    assert d_grant_iso.details["expires_at"] == grant_exp_iso

    # 6. Clamp to grant_expires_at (epoch int) when earlier
    grant_exp_dt = clock.now() + timedelta(seconds=4)
    d_grant_int = _eval(
        sched_principal,
        {"ticket_id": "T-002", "amount_cents": 5000, "reason": "Grant int cap"},
        mcp_meta={
            "approval_window_seconds": 10,
            "grant_expires_at": int(grant_exp_dt.timestamp()),
        },
    )
    assert d_grant_int.details["expires_at"] == grant_exp_dt.isoformat()

    # 7. Interactive call ignores approval_window_seconds and uses approval_ttl_seconds=3s
    d_inter = _eval(
        inter_principal,
        {"ticket_id": "T-002", "amount_cents": 15000, "reason": "Interactive over unattended cap"},
        mcp_meta={"approval_window_seconds": 999},
    )
    assert d_inter.reason_code == "HITL_REQUIRED"
    assert d_inter.details["expires_at"] == (clock.now() + timedelta(seconds=3)).isoformat()

    # 8. HITL_AWAITING_DECISION when resuming PENDING (not expired), with no state change
    aid_pending = d_max.details["approval_id"]
    d_wait = _eval(sched_principal, {"approval_id": aid_pending})
    assert d_wait.allowed is False
    assert d_wait.decision == AuditDecision.DENY
    assert d_wait.reason_code == "HITL_AWAITING_DECISION"
    assert repo.get_snapshot(aid_pending).status == HitlStatus.PENDING  # type: ignore[union-attr]

    # 9. Expired PENDING still returns HITL_EXPIRED
    clock.advance(11.0)
    d_exp = _eval(sched_principal, {"approval_id": aid_pending})
    assert d_exp.reason_code == "HITL_EXPIRED"
    assert repo.get_snapshot(aid_pending).status == HitlStatus.EXPIRED  # type: ignore[union-attr]

    # 10. Rejected row still returns HITL_INVALID_STATE
    aid_rej = _seed_pending(
        repo,
        clock,
        sub=bob_sub,
        sid="sid-offline-1",
        agent_client_id="agent-scheduler",
        ticket_id="T-003",
    ).approval_id
    asyncio.run(repo.reject(aid_rej, cfg.oidc.seed_users["erin"].sub, clock.now(), True))
    d_rej = _eval(sched_principal, {"approval_id": aid_rej})
    assert d_rej.reason_code == "HITL_INVALID_STATE"


def test_hitl_assertion_claims_include_trigger_type_and_grant_sid() -> None:
    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    bob_sub = cfg.oidc.seed_users["bob"].sub
    secrets_port = _RealEs256TransitSecrets(cfg.hitl.transit_key_name)
    repo = InMemoryHitlRepository(clock=clock)

    inter_rec = _seed_pending(
        repo, clock, sub=bob_sub, sid="sid-web-1", agent_client_id="ai-agent"
    )
    inter_claims = build_hitl_assertion_claims(
        cfg=cfg,
        clock=clock,
        principal=_principal(sub=bob_sub, azp="ai-agent", sid="sid-web-1"),
        claimed=inter_rec,
        trigger_type=TriggerType.INTERACTIVE,
    )
    assert inter_claims.trigger_type == TriggerType.INTERACTIVE
    assert inter_claims.grant_sid is None

    sched_rec = _seed_pending(
        repo, clock, sub=bob_sub, sid="sid-offline-99", agent_client_id="agent-scheduler"
    )
    for ttype in (TriggerType.SCHEDULED, TriggerType.RUN_NOW):
        claims = build_hitl_assertion_claims(
            cfg=cfg,
            clock=clock,
            principal=_principal(sub=bob_sub, azp="agent-scheduler", sid="sid-offline-99"),
            claimed=sched_rec,
            trigger_type=ttype,
        )
        assert claims.trigger_type == ttype
        assert claims.grant_sid == "sid-offline-99"
        jws = asyncio.run(secrets_port.sign_hitl_jws(claims))
        verified = verify_hitl_jws(
            jws,
            asyncio.run(secrets_port.get_transit_public_keys(cfg.hitl.transit_key_name)),
            expected_issuer=cfg.hitl.assertion_issuer,
            expected_audience=cfg.apisix.audience_client_id,
            clock=clock,
            leeway_seconds=cfg.oidc.jwt_leeway_seconds,
        )
        assert verified.trigger_type == ttype
        assert verified.grant_sid == "sid-offline-99"


def test_tickets_api_enforces_unattended_refund_cap_even_with_valid_jws() -> None:
    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    bob_sub = cfg.oidc.seed_users["bob"].sub
    exp_ts = int((clock.now() + timedelta(minutes=5)).timestamp())
    tmcp = _principal(
        sub=bob_sub,
        azp="tickets-mcp-server",
        aud="tickets-api",
        scopes=frozenset({"tickets:refund"}),
        exp_ts=exp_ts,
    )
    secrets_port = _RealEs256TransitSecrets(cfg.hitl.transit_key_name)
    repo = _InMemoryTicketRepo(cfg)
    audit = _InMemoryAudit()
    app = create_api_app(
        cfg=cfg,
        clock=clock,
        idp=_FakeIdp({"tmcp-tok": tmcp}),
        secrets=secrets_port,
        repo=repo,
        audit=audit,
        hmac_key_provider=lambda: asyncio.sleep(0, result=b"h" * 32),
    )

    def _sign(
        *,
        jti: str,
        amount_cents: int,
        trigger_type: TriggerType,
        grant_sid: str | None = None,
    ) -> str:
        now_s = int(clock.now().timestamp())
        claims = HitlAssertionClaims(
            iss="mcp-gateway",
            aud="tickets-api",
            jti=jti,
            sub=bob_sub,
            ticket_id="T-002",
            amount_cents=amount_cents,
            reason_sha256=hashlib.sha256(b"Billing fix").hexdigest(),
            iat=now_s,
            exp=now_s + 60,
            trigger_type=trigger_type,
            grant_sid=grant_sid,
        )
        return asyncio.run(secrets_port.sign_hitl_jws(claims))

    with TestClient(app) as client:
        # 1. Validly signed scheduled JWS over $100 -> 422 REFUND_EXCEEDS_UNATTENDED_CAP, JTI unconsumed
        for idx, ttype in enumerate((TriggerType.SCHEDULED, TriggerType.RUN_NOW)):
            jti = f"jti-over-{idx}"
            corr = f"corr-over-{idx}"
            r = client.post(
                "/api/v1/tickets/T-002/refund",
                headers={
                    "Authorization": "Bearer tmcp-tok",
                    "X-HITL-Assertion": _sign(
                        jti=jti,
                        amount_cents=10001,
                        trigger_type=ttype,
                        grant_sid="sid-offline-1",
                    ),
                    "X-Correlation-Id": corr,
                    "Idempotency-Key": f"k-over-{idx}",
                },
                json={"amount_cents": 10001, "reason": "Billing fix"},
            )
            assert r.status_code == 422
            assert r.json()["error_code"] == "REFUND_EXCEEDS_UNATTENDED_CAP"
            assert jti not in repo.consumed_jtis
            assert repo.tickets["T-002"].status == TicketStatus.OPEN
            assert any(
                e.correlation_id == corr
                and e.decision == AuditDecision.DENY
                and e.reason_code == "REFUND_EXCEEDS_UNATTENDED_CAP"
                for e in audit.events
            )

        # 2. Validly signed interactive JWS over $100 -> 200 OK
        r_inter = client.post(
            "/api/v1/tickets/T-002/refund",
            headers={
                "Authorization": "Bearer tmcp-tok",
                "X-HITL-Assertion": _sign(
                    jti="jti-inter-ok", amount_cents=10001, trigger_type=TriggerType.INTERACTIVE
                ),
                "X-Correlation-Id": "corr-inter-ok",
                "Idempotency-Key": "k-inter-ok",
            },
            json={"amount_cents": 10001, "reason": "Billing fix"},
        )
        assert r_inter.status_code == 200
        assert r_inter.json()["ticket"]["status"] == "REFUNDED"
        assert "jti-inter-ok" in repo.consumed_jtis

        # 3. Reset T-002 and verify scheduled JWS at exact $100 cap -> 200 OK
        repo.tickets["T-002"] = repo.tickets["T-002"].model_copy(
            update={
                "status": TicketStatus.OPEN,
                "refund_amount_cents": None,
                "refunded_by_sub": None,
                "refunded_at": None,
            }
        )
        r_cap = client.post(
            "/api/v1/tickets/T-002/refund",
            headers={
                "Authorization": "Bearer tmcp-tok",
                "X-HITL-Assertion": _sign(
                    jti="jti-exact-cap",
                    amount_cents=10000,
                    trigger_type=TriggerType.SCHEDULED,
                    grant_sid="sid-offline-1",
                ),
                "X-Correlation-Id": "corr-exact-cap",
                "Idempotency-Key": "k-exact-cap",
            },
            json={"amount_cents": 10000, "reason": "Billing fix"},
        )
        assert r_cap.status_code == 200
        assert r_cap.json()["ticket"]["refund_amount_cents"] == 10000
        assert "jti-exact-cap" in repo.consumed_jtis
