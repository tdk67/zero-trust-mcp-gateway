"""Unit tests for T-09a: HITL state machine, ClockPort lazy expiry, JCS binding, and /api/v1/hitl/*."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient

from src.mcp_gateway.main import create_app
from src.mcp_gateway.pin_repository import InMemoryToolPinRepository, build_authoritative_tool_pins
from src.mcp_gateway.repository import InMemoryHitlRepository
from src.shared.config import AppConfig, load_config
from src.shared.errors import (
    AudienceMismatch,
    ConflictError,
    EmailNotVerified,
    ForbiddenError,
    SecretsUnavailable,
    TokenInvalid,
)
from src.shared.jcs import compute_hitl_params_hash
from src.shared.schemas import (
    AuditDecision,
    AuditEventRecord,
    ExchangedToken,
    HitlApprovalRecord,
    HitlStatus,
    RequestedTokenType,
    ToolDescriptor,
    VerifiedPrincipal,
)
from tests.support.rate_limiters import UnlimitedRateLimiter
from tests.support.clocks import FrozenClock
from tests.support.fake_jwt import make_unsigned_jwt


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
        del subject_token, requested_token_type
        return ExchangedToken(
            access_token=make_unsigned_jwt(
                {"azp": "mcp-gateway", "aud": audience, "scope": scope, "exp": 1900000000}
            ),
            expires_at=datetime(2026, 12, 12, 12, 5, 0, tzinfo=UTC),
            scope=scope,
        )


class _DummyUpstream:
    async def list_tools(self, server_id: str, _bearer_token: str) -> list[ToolDescriptor]:
        del server_id
        return []

    async def call_tool(
        self,
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        bearer_token: str,
        correlation_id: str,
        hitl_assertion: str | None = None,
    ) -> dict[str, Any]:
        del server_id, tool_name, arguments, bearer_token, correlation_id, hitl_assertion
        return {"content": [], "structuredContent": {}, "isError": False}


class _InMemoryAudit:
    def __init__(self) -> None:
        self.events: list[AuditEventRecord] = []
        self.epoch_calls = 0
        self.epoch = 1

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
        self.epoch_calls += 1
        return self.epoch

    async def advance_lab_run_id(self) -> int:
        self.epoch += 1
        return self.epoch


def _principal(
    *,
    sub: str,
    role: str,
    azp: str = "web-app",
    aud: str = "mcp-gateway-hitl",
    email_verified: bool = True,
    scopes: set[str] | None = None,
    sid: str = "sid-bob-1",
    exp_ts: int = 2_000_000_000,
) -> VerifiedPrincipal:
    sc = scopes if scopes is not None else {"hitl:decide"}
    return VerifiedPrincipal(
        sub=sub,
        azp=azp,
        aud=[aud],
        sid=sid,
        email=f"{sub}@support.local",
        email_verified=email_verified,
        roles=frozenset({role}),
        scopes=frozenset(sc),
        effective_permissions=frozenset(sc),
        exp=exp_ts,
    )


def _create_pending(
    repo: InMemoryHitlRepository,
    clock: FrozenClock,
    *,
    sub: str = "bob-sub",
    sid: str = "sid-bob-1",
    agent_client_id: str = "ai-agent",
    ticket_id: str = "T-002",
    amount_cents: int = 4000,
    reason: str = "Duplicate charge",
    ttl_seconds: int = 3,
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


def test_hitl_routes_enforce_auth_pre_epoch_guard_audit_and_correlation_id() -> None:
    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    exp_ts = int((clock.now() + timedelta(minutes=5)).timestamp())
    repo = InMemoryHitlRepository(clock=clock)
    pending = _create_pending(repo, clock, sub="bob-sub", ttl_seconds=cfg.hitl.approval_ttl_seconds)

    tokens = {
        "bob-hitl": _principal(sub="bob-sub", role="support_manager", exp_ts=exp_ts),
        "bob2-hitl": _principal(sub="bob2-sub", role="support_manager", exp_ts=exp_ts),
        "wrong-aud": _principal(
            sub="bob-sub", role="support_manager", aud="mcp-gateway", exp_ts=exp_ts
        ),
        "unverified": _principal(
            sub="bob-sub", role="support_manager", email_verified=False, exp_ts=exp_ts
        ),
        "agent-azp": _principal(
            sub="bob-sub", role="support_manager", azp="ai-agent", exp_ts=exp_ts
        ),
        "diana-agent": _principal(sub="diana-sub", role="support_agent", exp_ts=exp_ts),
        "alice-cust": _principal(sub="alice-sub", role="customer", exp_ts=exp_ts),
        "bob-no-scope": _principal(
            sub="bob-sub", role="support_manager", scopes=set(), exp_ts=exp_ts
        ),
    }
    audit = _InMemoryAudit()
    resets: list[str] = []

    async def _reset_cb() -> None:
        resets.append("reset")

    app = create_app(
        rate_limiter=UnlimitedRateLimiter(),
        unattended_rate_limiter=UnlimitedRateLimiter(),
        cfg=cfg,
        clock=clock,
        idp=_FakeIdp(tokens),
        upstream=_DummyUpstream(),
        audit=audit,
        hmac_key_provider=lambda: asyncio.sleep(0, result=b"h" * 32),
        gateway_reset_cb=_reset_cb,
        hitl_repo=repo,
        tool_pin_repo=InMemoryToolPinRepository(initial_pins=build_authoritative_tool_pins(cfg)),
    )

    with TestClient(app) as client:
        # Unauthenticated / invalid / unverified tokens must fail BEFORE sync_lab_epoch or reset_cb
        audit.epoch = 2
        for method, path in (
            ("GET", "/api/v1/hitl/pending"),
            ("POST", f"/api/v1/hitl/{pending.approval_id}/approve"),
            ("POST", f"/api/v1/hitl/{pending.approval_id}/reject"),
        ):
            assert client.request(method, path).status_code == 401
            assert client.request(method, path, headers={"Authorization": "Bearer bogus"}).status_code == 401
            r_aud = client.request(method, path, headers={"Authorization": "Bearer wrong-aud"})
            assert r_aud.status_code == 403 and r_aud.json()["error_code"] == "AUDIENCE_MISMATCH"
            r_unv = client.request(method, path, headers={"Authorization": "Bearer unverified"})
            assert r_unv.status_code == 403 and r_unv.json()["error_code"] == "EMAIL_NOT_VERIFIED"

        assert audit.epoch_calls == 0
        assert resets == []

        # Non-web-app azp & non-manager roles fail across all 3 endpoints AND record DENY audit
        # with matching minted correlation_id when X-Correlation-Id is absent/invalid
        for method, path in (
            ("GET", "/api/v1/hitl/pending"),
            ("POST", f"/api/v1/hitl/{pending.approval_id}/approve"),
            ("POST", f"/api/v1/hitl/{pending.approval_id}/reject"),
        ):
            r_azp = client.request(
                method,
                path,
                headers={"Authorization": "Bearer agent-azp", "X-Correlation-Id": "bad corr!"},
            )
            assert r_azp.status_code == 403
            assert r_azp.json()["error_code"] == "HITL_CHANNEL_FORBIDDEN"
            minted_corr = r_azp.json()["correlation_id"]
            assert r_azp.headers["X-Correlation-Id"] == minted_corr
            assert any(
                e.correlation_id == minted_corr
                and e.decision == AuditDecision.DENY
                and e.reason_code == "HITL_CHANNEL_FORBIDDEN"
                for e in audit.events
            )

            for bad_tok in ("diana-agent", "alice-cust", "bob-no-scope"):
                r_role = client.request(
                    method, path, headers={"Authorization": f"Bearer {bad_tok}"}
                )
                assert r_role.status_code == 403
                assert r_role.json()["error_code"] == "INSUFFICIENT_SCOPE"
                assert any(
                    e.correlation_id == r_role.json()["correlation_id"]
                    and e.decision == AuditDecision.DENY
                    and e.reason_code == "INSUFFICIENT_SCOPE"
                    for e in audit.events
                )

        # Non-owner manager cannot approve when require_distinct_approver=False
        r_owner = client.post(
            f"/api/v1/hitl/{pending.approval_id}/approve",
            headers={"Authorization": "Bearer bob2-hitl"},
        )
        assert r_owner.status_code == 403
        assert r_owner.json()["error_code"] == "HITL_OWNER_MISMATCH"
        assert r_owner.headers["X-Correlation-Id"] == r_owner.json()["correlation_id"]
        assert any(
            e.correlation_id == r_owner.json()["correlation_id"]
            and e.decision == AuditDecision.DENY
            and e.reason_code == "HITL_OWNER_MISMATCH"
            for e in audit.events
        )

        # Missing approval -> 404 HITL_NOT_FOUND
        r_nf = client.post(
            "/api/v1/hitl/hitl-does-not-exist/approve",
            headers={"Authorization": "Bearer bob-hitl"},
        )
        assert r_nf.status_code == 404
        assert r_nf.json()["error_code"] == "HITL_NOT_FOUND"

        # Authorized manager lists pending and approves cleanly
        r_list = client.get(
            "/api/v1/hitl/pending",
            headers={"Authorization": "Bearer bob-hitl", "X-Correlation-Id": "corr-list-1"},
        )
        assert r_list.status_code == 200
        assert r_list.headers["X-Correlation-Id"] == "corr-list-1"
        assert [a["approval_id"] for a in r_list.json()["approvals"]] == [pending.approval_id]
        assert any(
            e.correlation_id == "corr-list-1"
            and e.decision == AuditDecision.ALLOW
            and e.reason_code == "HITL_LIST_PENDING_OK"
            for e in audit.events
        )

        r_ok = client.post(
            f"/api/v1/hitl/{pending.approval_id}/approve",
            headers={"Authorization": "Bearer bob-hitl", "X-Correlation-Id": "corr-hitl-1"},
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["approval"]["status"] == "APPROVED"
        assert r_ok.json()["approval"]["approver_sub"] == "bob-sub"
        assert any(
            e.correlation_id == "corr-hitl-1"
            and e.decision == AuditDecision.ALLOW
            and e.reason_code == "HITL_APPROVAL_GRANTED"
            for e in audit.events
        )


def test_pending_dedup_boundary_reject_and_lazy_expiry_via_clockport() -> None:
    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    exp_ts = int((clock.now() + timedelta(minutes=5)).timestamp())
    repo = InMemoryHitlRepository(clock=clock)

    p1 = _create_pending(repo, clock, ttl_seconds=3)
    p2 = _create_pending(repo, clock, ttl_seconds=3)
    assert p1.approval_id == p2.approval_id

    audit = _InMemoryAudit()
    bob_tok = _principal(sub="bob-sub", role="support_manager", exp_ts=exp_ts)
    app = create_app(
        rate_limiter=UnlimitedRateLimiter(),
        unattended_rate_limiter=UnlimitedRateLimiter(),
        cfg=cfg,
        clock=clock,
        idp=_FakeIdp({"bob-hitl": bob_tok}),
        upstream=_DummyUpstream(),
        audit=audit,
        hmac_key_provider=lambda: asyncio.sleep(0, result=b"h" * 32),
        hitl_repo=repo,
        tool_pin_repo=InMemoryToolPinRepository(initial_pins=build_authoritative_tool_pins(cfg)),
    )
    with TestClient(app) as client:
        # At exact boundary now == expires_at, list_pending still returns p1 consistently
        clock.advance(3.0)
        assert [
            a["approval_id"]
            for a in client.get("/api/v1/hitl/pending", headers={"Authorization": "Bearer bob-hitl"}).json()[
                "approvals"
            ]
        ] == [p1.approval_id]

        # Past expires_at -> list_pending hides it and /approve persists EXPIRED -> 403 HITL_EXPIRED
        clock.advance(1.0)
        assert (
            client.get("/api/v1/hitl/pending", headers={"Authorization": "Bearer bob-hitl"}).json()[
                "approvals"
            ]
            == []
        )
        r_exp = client.post(
            f"/api/v1/hitl/{p1.approval_id}/approve",
            headers={"Authorization": "Bearer bob-hitl"},
        )
        assert r_exp.status_code == 403
        assert r_exp.json()["error_code"] == "HITL_EXPIRED"
        snap = repo.get_snapshot(p1.approval_id)
        assert snap is not None and snap.status == HitlStatus.EXPIRED

        # Lazy expiry on /reject also transitions PENDING -> EXPIRED (403 HITL_EXPIRED)
        p_rej_exp = _create_pending(repo, clock, ticket_id="T-003", ttl_seconds=2)
        clock.advance(3.0)
        r_rej_exp = client.post(
            f"/api/v1/hitl/{p_rej_exp.approval_id}/reject",
            headers={"Authorization": "Bearer bob-hitl"},
        )
        assert r_rej_exp.status_code == 403
        assert r_rej_exp.json()["error_code"] == "HITL_EXPIRED"
        snap_re = repo.get_snapshot(p_rej_exp.approval_id)
        assert snap_re is not None and snap_re.status == HitlStatus.EXPIRED

        # Fresh active row rejects cleanly and cannot be re-approved or re-rejected
        p3 = _create_pending(repo, clock, ttl_seconds=3)
        assert p3.approval_id != p1.approval_id
        r_rej = client.post(
            f"/api/v1/hitl/{p3.approval_id}/reject",
            headers={"Authorization": "Bearer bob-hitl", "X-Correlation-Id": "corr-rej-1"},
        )
        assert r_rej.status_code == 200
        assert r_rej.json()["approval"]["status"] == "REJECTED"
        assert any(
            e.correlation_id == "corr-rej-1"
            and e.decision == AuditDecision.HITL_REJECTED
            and e.reason_code == "HITL_REJECTED"
            for e in audit.events
        )
        assert (
            client.post(
                f"/api/v1/hitl/{p3.approval_id}/approve",
                headers={"Authorization": "Bearer bob-hitl"},
            ).status_code
            == 409
        )


def test_fail_closed_audit_and_dependency_unavailable_propagation() -> None:
    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    exp_ts = int((clock.now() + timedelta(minutes=5)).timestamp())
    bob_tok = _principal(sub="bob-sub", role="support_manager", exp_ts=exp_ts)

    # 1. Missing hmac_key_provider / audit fails closed with 503 AUDIT_UNAVAILABLE BEFORE mutating DB
    repo_no_audit = InMemoryHitlRepository(clock=clock)
    pending_no_audit = _create_pending(repo_no_audit, clock, sub="bob-sub", ttl_seconds=10)
    app_no_audit = create_app(
        rate_limiter=UnlimitedRateLimiter(),
        unattended_rate_limiter=UnlimitedRateLimiter(),
        cfg=cfg,
        clock=clock,
        idp=_FakeIdp({"bob-hitl": bob_tok}),
        upstream=_DummyUpstream(),
        audit=_InMemoryAudit(),
        hmac_key_provider=None,
        hitl_repo=repo_no_audit,
        tool_pin_repo=InMemoryToolPinRepository(initial_pins=build_authoritative_tool_pins(cfg)),
    )
    with TestClient(app_no_audit) as client:
        r = client.get("/api/v1/hitl/pending", headers={"Authorization": "Bearer bob-hitl"})
        assert r.status_code == 503
        assert r.json()["error_code"] == "AUDIT_UNAVAILABLE"

        for action in ("approve", "reject"):
            r_mut = client.post(
                f"/api/v1/hitl/{pending_no_audit.approval_id}/{action}",
                headers={"Authorization": "Bearer bob-hitl"},
            )
            assert r_mut.status_code == 503
            assert r_mut.json()["error_code"] == "AUDIT_UNAVAILABLE"
            snap = repo_no_audit.get_snapshot(pending_no_audit.approval_id)
            assert snap is not None and snap.status == HitlStatus.PENDING

    # 2. SecretsUnavailable / DependencyUnavailable during approve propagates 503 without spurious DENY
    class _FailingRepo(InMemoryHitlRepository):
        async def approve(
            self, approval_id: str, approver_sub: str, now: datetime, require_distinct: bool
        ) -> HitlApprovalRecord:
            del approval_id, approver_sub, now, require_distinct
            raise SecretsUnavailable("OpenBao lease expired")

    audit = _InMemoryAudit()
    app_fail_repo = create_app(
        rate_limiter=UnlimitedRateLimiter(),
        unattended_rate_limiter=UnlimitedRateLimiter(),
        cfg=cfg,
        clock=clock,
        idp=_FakeIdp({"bob-hitl": bob_tok}),
        upstream=_DummyUpstream(),
        audit=audit,
        hmac_key_provider=lambda: asyncio.sleep(0, result=b"h" * 32),
        hitl_repo=_FailingRepo(clock=clock),
        tool_pin_repo=InMemoryToolPinRepository(initial_pins=build_authoritative_tool_pins(cfg)),
    )
    with TestClient(app_fail_repo) as client:
        r = client.post(
            "/api/v1/hitl/hitl-1/approve", headers={"Authorization": "Bearer bob-hitl"}
        )
        assert r.status_code == 503
        assert r.json()["error_code"] == "SECRETS_UNAVAILABLE"
        assert audit.events == []


def test_require_distinct_approver_and_execution_lifecycle_concurrency() -> None:
    raw = load_config(profile="test").model_dump()
    raw["hitl"]["require_distinct_approver"] = True
    cfg = AppConfig.model_validate(raw)
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    exp_ts = int((clock.now() + timedelta(minutes=5)).timestamp())
    repo = InMemoryHitlRepository(clock=clock)
    pending = _create_pending(repo, clock, sub="bob-sub", ttl_seconds=10)

    tokens = {
        "bob-hitl": _principal(sub="bob-sub", role="support_manager", exp_ts=exp_ts),
        "bob2-hitl": _principal(sub="bob2-sub", role="support_manager", exp_ts=exp_ts),
    }
    app = create_app(
        rate_limiter=UnlimitedRateLimiter(),
        unattended_rate_limiter=UnlimitedRateLimiter(),
        cfg=cfg,
        clock=clock,
        idp=_FakeIdp(tokens),
        upstream=_DummyUpstream(),
        audit=_InMemoryAudit(),
        hmac_key_provider=lambda: asyncio.sleep(0, result=b"h" * 32),
        hitl_repo=repo,
        tool_pin_repo=InMemoryToolPinRepository(initial_pins=build_authoritative_tool_pins(cfg)),
    )
    with TestClient(app) as client:
        assert (
            client.get("/api/v1/hitl/pending", headers={"Authorization": "Bearer bob-hitl"}).json()[
                "approvals"
            ]
            == []
        )
        bob2_list = client.get(
            "/api/v1/hitl/pending", headers={"Authorization": "Bearer bob2-hitl"}
        ).json()["approvals"]
        assert [a["approval_id"] for a in bob2_list] == [pending.approval_id]

        # Self-approve & self-reject both fail 403 HITL_DISTINCT_APPROVER_REQUIRED
        for action in ("approve", "reject"):
            self_r = client.post(
                f"/api/v1/hitl/{pending.approval_id}/{action}",
                headers={"Authorization": "Bearer bob-hitl"},
            )
            assert self_r.status_code == 403
            assert self_r.json()["error_code"] == "HITL_DISTINCT_APPROVER_REQUIRED"

        # Distinct manager approves
        ok_r = client.post(
            f"/api/v1/hitl/{pending.approval_id}/approve",
            headers={"Authorization": "Bearer bob2-hitl"},
        )
        assert ok_r.status_code == 200
        assert ok_r.json()["approval"]["approver_sub"] == "bob2-sub"

        # Approved row cannot be re-approved or rejected
        for action in ("approve", "reject"):
            r_dup = client.post(
                f"/api/v1/hitl/{pending.approval_id}/{action}",
                headers={"Authorization": "Bearer bob2-hitl"},
            )
            assert r_dup.status_code == 409
            assert r_dup.json()["error_code"] == "HITL_INVALID_STATE"

    # Concurrent claim race (N=5): exactly 1 transitions APPROVED -> EXECUTING, 4 get ConflictError
    async def _race() -> list[str]:
        async def _attempt() -> str:
            try:
                claimed = await repo.claim_for_execution(
                    pending.approval_id,
                    "bob-sub",
                    "sid-bob-1",
                    "ai-agent",
                    clock.now(),
                )
                return f"OK:{claimed.status.value}"
            except ConflictError as exc:
                return f"ERR:{exc.code}"

        return await asyncio.gather(*[_attempt() for _ in range(5)])

    outcomes = asyncio.run(_race())
    assert outcomes.count("OK:EXECUTING") == 1
    assert outcomes.count("ERR:HITL_INVALID_STATE") == 4

    asyncio.run(repo.mark_executed(pending.approval_id, clock.now()))
    snap_exec = repo.get_snapshot(pending.approval_id)
    assert snap_exec is not None and snap_exec.status == HitlStatus.EXECUTED

    # Non-APPROVED states (PENDING, REJECTED, EXECUTED, FAILED) fail claim_for_execution with HITL_INVALID_STATE
    p_pend = _create_pending(repo, clock, sub="bob-sub", ticket_id="T-009", ttl_seconds=10)
    with pytest.raises(ConflictError) as exc_pend:
        asyncio.run(repo.claim_for_execution(p_pend.approval_id, "bob-sub", "sid-bob-1", "ai-agent", clock.now()))
    assert exc_pend.value.code == "HITL_INVALID_STATE"

    p_fail = _create_pending(repo, clock, sub="bob-sub", ticket_id="T-003", ttl_seconds=10)
    asyncio.run(repo.approve(p_fail.approval_id, "bob2-sub", clock.now(), True))
    asyncio.run(repo.claim_for_execution(p_fail.approval_id, "bob-sub", "sid-bob-1", "ai-agent", clock.now()))
    asyncio.run(repo.mark_failed(p_fail.approval_id, clock.now()))
    snap_fail = repo.get_snapshot(p_fail.approval_id)
    assert snap_fail is not None and snap_fail.status == HitlStatus.FAILED

    for bad_id in (pending.approval_id, p_fail.approval_id):
        with pytest.raises(ConflictError) as exc_term:
            asyncio.run(repo.claim_for_execution(bad_id, "bob-sub", "sid-bob-1", "ai-agent", clock.now()))
        assert exc_term.value.code == "HITL_INVALID_STATE"

    # Binding mismatch across human_sub, sid, agent_client_id
    p_bind = _create_pending(repo, clock, sub="bob-sub", ticket_id="T-004", ttl_seconds=5)
    asyncio.run(repo.approve(p_bind.approval_id, "bob2-sub", clock.now(), True))
    for bad_sub, bad_sid, bad_ag in (
        ("other-sub", "sid-bob-1", "ai-agent"),
        ("bob-sub", "wrong-sid", "ai-agent"),
        ("bob-sub", "sid-bob-1", "other-agent"),
    ):
        with pytest.raises(ForbiddenError) as exc_bind:
            asyncio.run(repo.claim_for_execution(p_bind.approval_id, bad_sub, bad_sid, bad_ag, clock.now()))
        assert exc_bind.value.code == "HITL_OWNER_OR_SESSION_MISMATCH"

    # Expiry on claim_for_execution
    clock.advance(6.0)
    with pytest.raises(ForbiddenError) as exc_exp:
        asyncio.run(repo.claim_for_execution(p_bind.approval_id, "bob-sub", "sid-bob-1", "ai-agent", clock.now()))
    assert exc_exp.value.code == "HITL_EXPIRED"
    snap_exp = repo.get_snapshot(p_bind.approval_id)
    assert snap_exp is not None and snap_exp.status == HitlStatus.EXPIRED


def test_in_memory_hitl_repo_stale_executing_reap() -> None:
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    repo = InMemoryHitlRepository(clock=clock, executing_timeout_seconds=10)
    pending = _create_pending(repo, clock, sub="bob-sub", ticket_id="T-009", ttl_seconds=60)
    asyncio.run(repo.approve(pending.approval_id, "bob2-sub", clock.now(), True))
    asyncio.run(repo.claim_for_execution(pending.approval_id, "bob-sub", "sid-bob-1", "ai-agent", clock.now()))

    clock.advance(11.0)
    with pytest.raises(ConflictError) as exc_stale:
        asyncio.run(
            repo.claim_for_execution(pending.approval_id, "bob-sub", "sid-bob-1", "ai-agent", clock.now())
        )
    assert exc_stale.value.code == "HITL_INVALID_STATE"
    assert exc_stale.value.details == {"status": "FAILED"}
    snap = repo.get_snapshot(pending.approval_id)
    assert snap is not None and snap.status == HitlStatus.FAILED
