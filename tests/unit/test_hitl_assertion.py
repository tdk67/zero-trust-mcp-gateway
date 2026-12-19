"""Unit tests for T-09b: Gateway HitlRule ordering, tamper rejection, and ES256 step-up execution."""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt as pyjwt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from fastapi.testclient import TestClient

from src.mcp_gateway.main import create_app as create_gateway_app
from src.mcp_gateway.pin_repository import InMemoryToolPinRepository, build_authoritative_tool_pins
from src.mcp_gateway.repository import InMemoryHitlRepository
from src.mcp_gateway.rules.hitl import HitlRule
from src.shared.config import load_config
from src.shared.errors import (
    AudienceMismatch,
    AuditUnavailable,
    DependencyUnavailable,
    EmailNotVerified,
    SecretsUnavailable,
    TokenExchangeError,
    TokenInvalid,
)
from src.shared.mcp_session import mcp_tool_to_descriptor
from src.shared.openbao_transport import b64url_encode, verify_hitl_jws
from src.shared.ports import PolicyContext
from src.shared.schemas import (
    AuditDecision,
    AuditEventRecord,
    DbLease,
    ExchangedToken,
    HitlAssertionClaims,
    HitlStatus,
    RequestedTokenType,
    ToolDescriptor,
    VerifiedPrincipal,
)
from src.tickets_mcp_server.tools import TicketToolRegistry
from tests.support.rate_limiters import UnlimitedRateLimiter
from tests.support.clocks import FrozenClock
from tests.support.fake_jwt import make_unsigned_jwt


class _FakeIdp:
    def __init__(self, tokens: dict[str, VerifiedPrincipal]) -> None:
        self._tokens = tokens
        self.exchange_calls: list[dict[str, Any]] = []
        self.fail_exchange = False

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
        if self.fail_exchange:
            raise TokenExchangeError("Simulated Hop 2 exchange denial")
        self.exchange_calls.append(
            {
                "subject_token": subject_token,
                "audience": audience,
                "scope": scope,
                "requested_token_type": requested_token_type,
            }
        )
        return ExchangedToken(
            access_token=make_unsigned_jwt(
                {
                    "azp": "mcp-gateway",
                    "aud": audience,
                    "scope": scope,
                    "exp": 1900000000,
                    "call": len(self.exchange_calls),
                }
            ),
            expires_at=datetime(2026, 12, 12, 12, 5, 0, tzinfo=UTC),
            scope=scope,
        )


class _RealEs256TransitSecrets:
    def __init__(self, key_name: str = "hitl-assertion") -> None:
        self._key_name = key_name
        self._priv = ec.generate_private_key(ec.SECP256R1())
        self._pub_pem = self._priv.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")
        self.fail_sign = False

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
        if self.fail_sign:
            raise SecretsUnavailable("Simulated Transit outage")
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


class _RecordingUpstream:
    def __init__(self) -> None:
        self._registry = TicketToolRegistry(load_config(profile="test"), mode="standard")
        self.calls: list[dict[str, Any]] = []
        self.fail_mode: str | None = None

    async def list_tools(self, server_id: str, _bearer_token: str) -> list[ToolDescriptor]:
        return [mcp_tool_to_descriptor(server_id, tool) for tool in self._registry.list_tools()]

    async def call_tool(
        self,
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        bearer_token: str,
        correlation_id: str,
        hitl_assertion: str | None = None,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self.calls.append(
            {
                "server_id": server_id,
                "tool_name": tool_name,
                "arguments": arguments,
                "bearer_token": bearer_token,
                "correlation_id": correlation_id,
                "hitl_assertion": hitl_assertion,
                "meta": meta,
            }
        )
        if self.fail_mode == "exception":
            raise DependencyUnavailable("Simulated upstream timeout", code="UPSTREAM_MCP_UNAVAILABLE")
        if self.fail_mode == "is_error":
            err = {"error_code": "ALREADY_REFUNDED", "message": "Already refunded"}
            return {
                "content": [{"type": "text", "text": json.dumps(err)}],
                "structuredContent": err,
                "isError": True,
            }
        ok = {"ticket": {"ticket_id": arguments.get("ticket_id"), "status": "REFUNDED"}}
        return {
            "content": [{"type": "text", "text": json.dumps(ok)}],
            "structuredContent": ok,
            "isError": False,
        }


class _InMemoryAudit:
    def __init__(self) -> None:
        self.events: list[AuditEventRecord] = []
        self.fail_on_epoch_call = False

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
        if self.fail_on_epoch_call:
            raise AuditUnavailable("Simulated audit DB outage")
        return 1

    async def advance_lab_run_id(self) -> int:
        return 2


def _raw_mcp(client: TestClient, token: str, name: str, arguments: dict[str, Any]) -> Any:
    return client.post(
        "/mcp",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-11-25",
            "X-Correlation-Id": "corr-hitl-flow",
        },
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
    )


def _rpc(client: TestClient, token: str, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    r = _raw_mcp(client, token, name, arguments)
    assert r.status_code == 200, r.text
    return r.json()["result"]


def _build_gateway_bundle() -> tuple[Any, InMemoryHitlRepository, _RealEs256TransitSecrets, _RecordingUpstream, _InMemoryAudit, _FakeIdp, FrozenClock]:
    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    exp_ts = int((clock.now() + timedelta(minutes=5)).timestamp())
    bob_sub = cfg.oidc.seed_users["bob"].sub
    tok_a = VerifiedPrincipal(
        sub=bob_sub,
        azp="ai-agent",
        aud=["mcp-gateway"],
        sid="sid-bob-1",
        email="bob@support.local",
        email_verified=True,
        roles=frozenset({"support_manager"}),
        scopes=frozenset({"tickets:read_own", "tickets:create", "tickets:read_all", "tickets:triage"}),
        effective_permissions=frozenset({"tickets:read_own", "tickets:create", "tickets:read_all", "tickets:triage"}),
        exp=exp_ts,
    )
    bob_hitl = VerifiedPrincipal(
        sub=bob_sub,
        azp="web-app",
        aud=["mcp-gateway-hitl"],
        sid="sid-bob-1",
        email="bob@support.local",
        email_verified=True,
        roles=frozenset({"support_manager"}),
        scopes=frozenset({"hitl:decide"}),
        effective_permissions=frozenset({"hitl:decide"}),
        exp=exp_ts,
    )
    no_sid = tok_a.model_copy(update={"sid": None})
    other_mgr = tok_a.model_copy(update={"sub": "other-mgr-sub", "sid": "sid-other"})
    idp = _FakeIdp(
        {
            "bob-a": tok_a,
            "bob-hitl": bob_hitl,
            "no-sid": no_sid,
            "other-mgr": other_mgr,
        }
    )
    repo = InMemoryHitlRepository(clock=clock)
    secrets_port = _RealEs256TransitSecrets(cfg.hitl.transit_key_name)
    upstream = _RecordingUpstream()
    audit = _InMemoryAudit()
    app = create_gateway_app(
        rate_limiter=UnlimitedRateLimiter(),
        unattended_rate_limiter=UnlimitedRateLimiter(),
        cfg=cfg,
        clock=clock,
        idp=idp,
        upstream=upstream,
        audit=audit,
        hmac_key_provider=lambda: asyncio.sleep(0, result=b"h" * 32),
        hitl_repo=repo,
        tool_pin_repo=InMemoryToolPinRepository(initial_pins=build_authoritative_tool_pins(cfg)),
        secrets=secrets_port,
    )
    return app, repo, secrets_port, upstream, audit, idp, clock


def test_hitl_rule_before_schema_validation_tamper_and_non_cacheable_step_up_jws() -> None:
    app, repo, secrets_port, upstream, audit, idp, clock = _build_gateway_bundle()
    cfg = load_config(profile="test")

    with TestClient(app) as client:
        # 1. Invalid initial schema returns SCHEMA_VALIDATION_ERROR without creating PENDING rows
        bad_init = _rpc(
            client,
            "bob-a",
            "tickets-mcp-server.issue_refund",
            {"ticket_id": "bad/../id", "amount_cents": 4000, "reason": "Dup"},
        )
        assert bad_init["isError"] is True
        assert bad_init["structuredContent"]["error_code"] == "SCHEMA_VALIDATION_ERROR"
        assert asyncio.run(repo.list_pending(cfg.oidc.seed_users["bob"].sub, clock.now())) == []

        # 2. Valid initial call returns HITL_REQUIRED with approval_id and deduplicates
        res1 = _rpc(
            client,
            "bob-a",
            "tickets-mcp-server.issue_refund",
            {"ticket_id": "T-002", "amount_cents": 4000, "reason": "Duplicate billing charge"},
        )
        assert res1["isError"] is True
        aid = res1["structuredContent"]["approval_id"]
        assert res1["structuredContent"]["error_code"] == "HITL_REQUIRED"
        res2 = _rpc(
            client,
            "bob-a",
            "tickets-mcp-server.issue_refund",
            {"ticket_id": "T-002", "amount_cents": 4000, "reason": "Duplicate billing charge"},
        )
        assert res2["structuredContent"]["approval_id"] == aid
        assert audit.events[-1].decision == AuditDecision.HITL_PENDING

        # 3. Approve via /api/v1/hitl/{id}/approve
        assert (
            client.post(f"/api/v1/hitl/{aid}/approve", headers={"Authorization": "Bearer bob-hitl"}).status_code
            == 200
        )

        # 4. Tampered resume args run HitlRule BEFORE SchemaValidationRule -> HITL_PARAM_TAMPERED
        for tampered in (
            {"approval_id": aid, "amount_cents": 999999},
            {"approval_id": aid, "ticket_id": "T-001"},
            {"approval_id": aid, "reason": "Tampered"},
            {"approval_id": aid, "extra": "x"},
        ):
            t_res = _rpc(client, "bob-a", "tickets-mcp-server.issue_refund", tampered)
            assert t_res["isError"] is True
            assert t_res["structuredContent"]["error_code"] == "HITL_PARAM_TAMPERED"
            assert repo.get_snapshot(aid).status == HitlStatus.APPROVED  # type: ignore[union-attr]

        # 5. approval_id-only resume executes stored params + signs ES256 X-HITL-Assertion
        exec_res = _rpc(client, "bob-a", "tickets-mcp-server.issue_refund", {"approval_id": aid})
        assert exec_res["isError"] is False
        assert exec_res["structuredContent"]["ticket"]["status"] == "REFUNDED"
        call = upstream.calls[0]
        assert call["arguments"] == {
            "ticket_id": "T-002",
            "amount_cents": 4000,
            "reason": "Duplicate billing charge",
        }
        jws = call["hitl_assertion"]
        assert pyjwt.get_unverified_header(jws) == {"alg": "ES256", "typ": "JWT", "kid": "hitl-assertion-v1"}
        claims = verify_hitl_jws(
            jws,
            asyncio.run(secrets_port.get_transit_public_keys("hitl-assertion")),
            expected_issuer="mcp-gateway",
            expected_audience="tickets-api",
            clock=clock,
            leeway_seconds=cfg.oidc.jwt_leeway_seconds,
        )
        assert claims.jti == aid
        assert claims.sub == cfg.oidc.seed_users["bob"].sub
        assert claims.ticket_id == "T-002"
        assert claims.amount_cents == 4000
        assert claims.reason_sha256 == hashlib.sha256(b"Duplicate billing charge").hexdigest()
        assert claims.exp - claims.iat == cfg.hitl.assertion_ttl_seconds
        assert repo.get_snapshot(aid).status == HitlStatus.EXECUTED  # type: ignore[union-attr]
        assert any(
            e.decision == AuditDecision.HITL_APPROVED and e.reason_code == "STEP_UP_EXECUTED"
            for e in audit.events
        )

        # 6. Replay & second approval proving tickets:refund skips Hop 2 cache
        replay = _rpc(client, "bob-a", "tickets-mcp-server.issue_refund", {"approval_id": aid})
        assert replay["isError"] is True
        assert replay["structuredContent"]["error_code"] == "HITL_INVALID_STATE"

        aid2 = _rpc(
            client,
            "bob-a",
            "tickets-mcp-server.issue_refund",
            {"ticket_id": "T-002", "amount_cents": 2500, "reason": "Second"},
        )["structuredContent"]["approval_id"]
        assert client.post(f"/api/v1/hitl/{aid2}/approve", headers={"Authorization": "Bearer bob-hitl"}).status_code == 200
        assert _rpc(client, "bob-a", "tickets-mcp-server.issue_refund", {"approval_id": aid2})["isError"] is False
        assert len([c for c in idp.exchange_calls if "tickets:refund" in c["scope"]]) == 2


def test_hitl_rule_missing_sid_owner_mismatch_expiry_and_missing_descriptor() -> None:
    app, repo, _secrets, _upstream, _audit, _idp, clock = _build_gateway_bundle()
    cfg = load_config(profile="test")

    with TestClient(app) as client:
        # Missing sid fails closed without creating approval row
        r_nosid = _rpc(
            client,
            "no-sid",
            "tickets-mcp-server.issue_refund",
            {"ticket_id": "T-002", "amount_cents": 4000, "reason": "Dup"},
        )
        assert r_nosid["isError"] is True
        assert r_nosid["structuredContent"]["error_code"] == "HITL_OWNER_OR_SESSION_MISMATCH"

        # Create + approve as Bob, then resume as other_mgr -> HITL_OWNER_OR_SESSION_MISMATCH
        aid = _rpc(
            client,
            "bob-a",
            "tickets-mcp-server.issue_refund",
            {"ticket_id": "T-002", "amount_cents": 4000, "reason": "Dup"},
        )["structuredContent"]["approval_id"]
        assert client.post(f"/api/v1/hitl/{aid}/approve", headers={"Authorization": "Bearer bob-hitl"}).status_code == 200
        r_other = _rpc(client, "other-mgr", "tickets-mcp-server.issue_refund", {"approval_id": aid})
        assert r_other["isError"] is True
        assert r_other["structuredContent"]["error_code"] == "HITL_OWNER_OR_SESSION_MISMATCH"
        assert repo.get_snapshot(aid).status == HitlStatus.APPROVED  # type: ignore[union-attr]

        # Advance past approval TTL -> resume returns HITL_EXPIRED
        clock.advance(cfg.hitl.approval_ttl_seconds + 2.0)
        r_exp = _rpc(client, "bob-a", "tickets-mcp-server.issue_refund", {"approval_id": aid})
        assert r_exp["isError"] is True
        assert r_exp["structuredContent"]["error_code"] == "HITL_EXPIRED"
        assert repo.get_snapshot(aid).status == HitlStatus.EXPIRED  # type: ignore[union-attr]

    # Direct HitlRule check: ctx.descriptor is None on resume returns UNKNOWN_TOOL WITHOUT claiming
    rule = HitlRule(cfg=cfg, hitl_repo=repo, clock=clock)
    aid_fresh = _rpc_seed_approved(repo, clock, cfg.oidc.seed_users["bob"].sub)
    bob_principal = VerifiedPrincipal(
        sub=cfg.oidc.seed_users["bob"].sub,
        azp="ai-agent",
        aud=["mcp-gateway"],
        sid="sid-bob-1",
        email="bob@support.local",
        email_verified=True,
        roles=frozenset({"support_manager"}),
        scopes=frozenset({"tickets:read_own"}),
        effective_permissions=frozenset({"tickets:read_own"}),
        exp=int((clock.now() + timedelta(minutes=5)).timestamp()),
    )
    decision = asyncio.run(
        rule.evaluate(
            PolicyContext(
                correlation_id="c-nodesc",
                method="tools/call",
                server_id="tickets-mcp-server",
                tool_name="issue_refund",
                arguments={"approval_id": aid_fresh},
                principal=bob_principal,
                descriptor=None,
            )
        )
    )
    assert decision is not None and decision.reason_code == "UNKNOWN_TOOL"
    assert repo.get_snapshot(aid_fresh).status == HitlStatus.APPROVED  # type: ignore[union-attr]


def _rpc_seed_approved(repo: InMemoryHitlRepository, clock: FrozenClock, sub: str) -> str:
    rec = asyncio.run(
        repo.create_or_get_pending(
            human_sub=sub,
            sid="sid-bob-1",
            agent_client_id="ai-agent",
            ticket_id="T-002",
            amount_cents=1000,
            reason="Test",
            params_hash="h" * 64,
            expires_at=clock.now() + timedelta(seconds=30),
        )
    )
    asyncio.run(repo.approve(rec.approval_id, sub, clock.now(), False))
    return rec.approval_id


def test_hitl_execution_failures_and_fail_closed_audit_503_guards() -> None:
    app, repo, secrets_port, upstream, audit, idp, clock = _build_gateway_bundle()
    cfg = load_config(profile="test")
    bob_sub = cfg.oidc.seed_users["bob"].sub

    with TestClient(app) as client:
        # 1. Upstream isError=True -> EXECUTING -> FAILED + DENY
        aid_err = _rpc_seed_approved(repo, clock, bob_sub)
        upstream.fail_mode = "is_error"
        assert _rpc(client, "bob-a", "tickets-mcp-server.issue_refund", {"approval_id": aid_err})["isError"] is True
        assert repo.get_snapshot(aid_err).status == HitlStatus.FAILED  # type: ignore[union-attr]

        # 2. Upstream exception (UPSTREAM_MCP_UNAVAILABLE) -> FAILED + DENY + 503
        aid_exc = _rpc_seed_approved(repo, clock, bob_sub)
        upstream.fail_mode = "exception"
        r_up = _raw_mcp(client, "bob-a", "tickets-mcp-server.issue_refund", {"approval_id": aid_exc})
        assert r_up.status_code == 503
        assert r_up.json()["error_code"] == "UPSTREAM_MCP_UNAVAILABLE"
        assert repo.get_snapshot(aid_exc).status == HitlStatus.FAILED  # type: ignore[union-attr]
        assert any(e.reason_code == "UPSTREAM_MCP_UNAVAILABLE" and e.decision == AuditDecision.DENY for e in audit.events)

        # 3. Hop 2 token exchange failure -> FAILED + DENY + 403
        aid_hop2 = _rpc_seed_approved(repo, clock, bob_sub)
        upstream.fail_mode = None
        idp.fail_exchange = True
        r_hop2 = _raw_mcp(client, "bob-a", "tickets-mcp-server.issue_refund", {"approval_id": aid_hop2})
        assert r_hop2.status_code == 403
        assert repo.get_snapshot(aid_hop2).status == HitlStatus.FAILED  # type: ignore[union-attr]
        assert any(e.reason_code == "STEP_UP_EXECUTION_FAILED" and e.decision == AuditDecision.DENY for e in audit.events)

        # 4. Transit signing failure -> FAILED + 503 SECRETS_UNAVAILABLE
        aid_sig = _rpc_seed_approved(repo, clock, bob_sub)
        idp.fail_exchange = False
        secrets_port.fail_sign = True
        r_sig = _raw_mcp(client, "bob-a", "tickets-mcp-server.issue_refund", {"approval_id": aid_sig})
        assert r_sig.status_code == 503
        assert r_sig.json()["error_code"] == "SECRETS_UNAVAILABLE"
        assert repo.get_snapshot(aid_sig).status == HitlStatus.FAILED  # type: ignore[union-attr]

        # 5. Pre-claim AuditUnavailable fails closed 503 WITHOUT creating PENDING or burning APPROVED
        secrets_port.fail_sign = False
        aid_aud_pre = _rpc_seed_approved(repo, clock, bob_sub)
        audit.fail_on_epoch_call = True
        r_aud_init = _raw_mcp(
            client,
            "bob-a",
            "tickets-mcp-server.issue_refund",
            {"ticket_id": "T-001", "amount_cents": 100, "reason": "Audit down"},
        )
        assert r_aud_init.status_code == 503
        assert r_aud_init.json()["error_code"] == "AUDIT_UNAVAILABLE"

        r_aud_res = _raw_mcp(client, "bob-a", "tickets-mcp-server.issue_refund", {"approval_id": aid_aud_pre})
        assert r_aud_res.status_code == 503
        assert r_aud_res.json()["error_code"] == "AUDIT_UNAVAILABLE"
        assert repo.get_snapshot(aid_aud_pre).status == HitlStatus.APPROVED  # type: ignore[union-attr]
        audit.fail_on_epoch_call = False
        assert not any(e.decision == AuditDecision.HITL_APPROVED for e in audit.events)

    # 6. Pre-mark_executed AuditUnavailable aborts commit -> FAILED (never EXECUTED)
    hmac_fails = {"fail": False}

    async def _flaky_hmac() -> bytes:
        if hmac_fails["fail"]:
            raise AuditUnavailable("Audit HMAC unavailable at commit")
        return b"h" * 32

    class _ToggleAudit(_InMemoryAudit):
        async def current_lab_run_id(self) -> int:
            if hmac_fails["fail"]:
                raise AuditUnavailable("Audit DB unavailable at commit")
            return 1

    repo2 = InMemoryHitlRepository(clock=clock)
    audit2 = _ToggleAudit()
    upstream2 = _RecordingUpstream()
    app2 = create_gateway_app(
        rate_limiter=UnlimitedRateLimiter(),
        unattended_rate_limiter=UnlimitedRateLimiter(),
        cfg=cfg,
        clock=clock,
        idp=idp,
        upstream=upstream2,
        audit=audit2,
        hmac_key_provider=_flaky_hmac,
        hitl_repo=repo2,
        tool_pin_repo=InMemoryToolPinRepository(initial_pins=build_authoritative_tool_pins(cfg)),
        secrets=secrets_port,
    )
    aid_post = _rpc_seed_approved(repo2, clock, bob_sub)

    class _FlippingUpstream(_RecordingUpstream):
        async def call_tool(
            self,
            server_id: str,
            tool_name: str,
            arguments: dict[str, Any],
            bearer_token: str,
            correlation_id: str,
            hitl_assertion: str | None = None,
            meta: dict[str, Any] | None = None,
        ) -> dict[str, Any]:
            del meta
            res = await super().call_tool(
                server_id, tool_name, arguments, bearer_token, correlation_id, hitl_assertion
            )
            hmac_fails["fail"] = True
            return res

    app2_flip = create_gateway_app(
        rate_limiter=UnlimitedRateLimiter(),
        unattended_rate_limiter=UnlimitedRateLimiter(),
        cfg=cfg,
        clock=clock,
        idp=idp,
        upstream=_FlippingUpstream(),
        audit=audit2,
        hmac_key_provider=_flaky_hmac,
        hitl_repo=repo2,
        tool_pin_repo=InMemoryToolPinRepository(initial_pins=build_authoritative_tool_pins(cfg)),
        secrets=secrets_port,
    )
    with TestClient(app2_flip) as c2:
        r_post = _raw_mcp(c2, "bob-a", "tickets-mcp-server.issue_refund", {"approval_id": aid_post})
        assert r_post.status_code == 503
        assert r_post.json()["error_code"] == "AUDIT_UNAVAILABLE"
        assert repo2.get_snapshot(aid_post).status == HitlStatus.FAILED  # type: ignore[union-attr]
        assert not any(e.decision == AuditDecision.HITL_APPROVED for e in audit2.events)
    del app2
