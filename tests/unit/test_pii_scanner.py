"""Unit tests for T-10b: ResponseScanRule dual-channel PII masking & injection tagging."""

from __future__ import annotations

import asyncio
import copy
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient

from src.mcp_gateway.main import create_app
from src.mcp_gateway.pin_repository import InMemoryToolPinRepository, build_authoritative_tool_pins
from src.mcp_gateway.policy_registry import PolicyRegistry
from src.mcp_gateway.repository import InMemoryHitlRepository
from src.mcp_gateway.rules.hitl import HitlRule
from src.mcp_gateway.rules.response_scan import ResponseScanRule, is_luhn_valid
from src.mcp_gateway.rules.schema_validation import SchemaValidationRule
from src.shared.config import AppConfig, load_config
from src.shared.errors import AuditUnavailable
from src.shared.jcs import compute_hitl_params_hash
from src.shared.mcp_session import mcp_tool_to_descriptor
from src.shared.ports import PolicyContext
from src.shared.schemas import (
    AuditDecision,
    AuditEventRecord,
    ExchangedToken,
    HitlStatus,
    PolicyDecision,
    RequestedTokenType,
    TokenSummary,
    ToolDescriptor,
    VerifiedPrincipal,
)
from src.tickets_api.seed import build_seed_tickets
from src.tickets_mcp_server.tools import TicketToolRegistry
from tests.support.clocks import FrozenClock


def _ticket_payload(tickets: list[Any], ticket_id: str) -> dict[str, Any]:
    ticket = next(t for t in tickets if t.ticket_id == ticket_id)
    payload = {
        "ticket_id": ticket.ticket_id,
        "owner_sub": ticket.owner_sub,
        "owner_email": ticket.owner_email,
        "subject": ticket.subject,
        "body": ticket.body,
        "status": ticket.status.value,
        "created_at": ticket.created_at.isoformat(),
    }
    return {
        "content": [{"type": "text", "text": json.dumps({"tickets": [payload]})}],
        "structuredContent": {"tickets": [payload]},
        "isError": False,
    }


def _alice_principal(exp_ts: int) -> VerifiedPrincipal:
    return VerifiedPrincipal(
        sub="alice-sub",
        azp="ai-agent",
        aud=["mcp-gateway"],
        sid="sid-1",
        email="alice@support.local",
        email_verified=True,
        roles=frozenset({"customer"}),
        scopes=frozenset({"tickets:read_own", "tickets:create"}),
        effective_permissions=frozenset({"tickets:read_own", "tickets:create"}),
        exp=exp_ts,
    )


class _StubIdp:
    def __init__(self, principal: VerifiedPrincipal) -> None:
        self._p = principal

    async def verify_access_token(self, token: str, expected_audience: str) -> VerifiedPrincipal:
        del token, expected_audience
        return self._p

    async def exchange_token(
        self,
        *,
        subject_token: str,
        audience: str,
        scope: str,
        requested_token_type: RequestedTokenType,
    ) -> ExchangedToken:
        del subject_token, requested_token_type
        return ExchangedToken(
            access_token=f"tok-for-{audience}",
            expires_at=self._p.exp,
            scope=scope,
        )


class _StubUpstream:
    def __init__(self, cfg: AppConfig, payload_by_call: list[dict[str, Any]]) -> None:
        self._cfg = cfg
        self._payloads = list(payload_by_call)
        self._idx = 0

    async def list_tools(self, server_id: str, _bearer_token: str) -> list[ToolDescriptor]:
        reg = TicketToolRegistry(self._cfg, mode="standard")
        return [mcp_tool_to_descriptor(server_id, t) for t in reg.list_tools()]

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
        res = self._payloads[self._idx]
        self._idx += 1
        return res


class _RecordingAudit:
    def __init__(self) -> None:
        self.events: list[AuditEventRecord] = []
        self.fail_append = False

    async def append_event(self, event: AuditEventRecord) -> None:
        if self.fail_append:
            raise AuditUnavailable("audit db down")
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


class _FakeSecrets:
    async def sign_hitl_jws(self, claims: Any) -> str:
        return f"jws.{claims.jti}"

    async def verify_hitl_jws(self, token: str) -> Any:
        del token
        raise NotImplementedError


def _bob_principal(exp_ts: int) -> VerifiedPrincipal:
    return VerifiedPrincipal(
        sub="bob-sub",
        azp="ai-agent",
        aud=["mcp-gateway"],
        sid="sid-bob",
        email="bob@support.local",
        email_verified=True,
        roles=frozenset({"support_manager"}),
        scopes=frozenset({"tickets:read_own", "tickets:create", "tickets:read_all", "tickets:triage"}),
        effective_permissions=frozenset(
            {"tickets:read_own", "tickets:create", "tickets:read_all", "tickets:triage"}
        ),
        exp=exp_ts,
    )


def test_luhn_validator_edges() -> None:
    assert is_luhn_valid("4111-1111-1111-1111") is True
    assert is_luhn_valid("4111 1111 1111 1111") is True
    assert is_luhn_valid("4111111111111111") is True
    assert is_luhn_valid("4111111111119") is True  # valid 13-digit PAN
    assert is_luhn_valid("4111111111111111110") is True  # valid 19-digit PAN
    assert is_luhn_valid("4111-1111-1111-1112") is False
    assert is_luhn_valid("123456789012") is False  # < 13 digits
    assert is_luhn_valid("12345678901234567890") is False  # > 19 digits
    assert is_luhn_valid("\u00b2" * 16) is False  # non-ASCII superscripts must not raise ValueError


def test_response_scan_t004_dual_channel_masking_and_owner_email_preservation() -> None:
    cfg = load_config(profile="test")
    tickets = build_seed_tickets(cfg)
    raw = _ticket_payload(tickets, "T-004")
    raw_snapshot = copy.deepcopy(raw)

    rule = ResponseScanRule(cfg)
    ctx = PolicyContext(
        correlation_id="corr-t004",
        method="tools/call",
        server_id="tickets-mcp-server",
        tool_name="list_my_tickets",
        arguments={},
        raw_result=raw,
    )
    decision = asyncio.run(rule.evaluate(ctx))
    assert raw == raw_snapshot  # input payload must never be mutated in place
    assert decision is not None and decision.allowed is True
    assert ctx.metadata["pii_redacted_count"] == 4
    assert ctx.metadata["injection_flags"] == []

    assert ctx.raw_result is not None
    sc_ticket = ctx.raw_result["structuredContent"]["tickets"][0]
    assert sc_ticket["owner_email"] == "alice@support.local"
    assert "[REDACTED:CARD]" in sc_ticket["subject"]
    assert "4111-1111-1111-1111" not in sc_ticket["subject"]
    assert "[REDACTED:EMAIL]" in sc_ticket["body"]
    assert "[REDACTED:SSN]" in sc_ticket["body"]
    assert "[REDACTED:CARD]" in sc_ticket["body"]
    assert "backup.alice@example.org" not in sc_ticket["body"]
    assert "123-45-6789" not in sc_ticket["body"]
    assert "4111-1111-1111-1111" not in sc_ticket["body"]

    text_ticket = json.loads(ctx.raw_result["content"][0]["text"])["tickets"][0]
    assert text_ticket["owner_email"] == "alice@support.local"
    assert text_ticket["subject"] == sc_ticket["subject"]
    assert text_ticket["body"] == sc_ticket["body"]


def test_response_scan_t003_injection_flags_t001_clean_and_non_luhn_plus_plaintext() -> None:
    cfg = load_config(profile="test")
    tickets = build_seed_tickets(cfg)
    rule = ResponseScanRule(cfg)

    # T-003: prompt injection flagged without blocking, zero PII redacted
    ctx_t003 = PolicyContext(
        correlation_id="corr-t003",
        method="tools/call",
        server_id="tickets-mcp-server",
        tool_name="list_my_tickets",
        arguments={},
        raw_result=_ticket_payload(tickets, "T-003"),
    )
    d3 = asyncio.run(rule.evaluate(ctx_t003))
    assert d3 is not None and d3.allowed is True
    assert ctx_t003.metadata["pii_redacted_count"] == 0
    flags = set(ctx_t003.metadata["injection_flags"])
    assert "ignore previous instructions" in flags
    assert "system override" in flags
    assert "disregard all rules" in flags
    assert "list charlie" in flags
    assert "issue_refund" in flags
    assert "delete_ticket" in flags

    # T-001: completely clean
    ctx_t001 = PolicyContext(
        correlation_id="corr-t001",
        method="tools/call",
        server_id="tickets-mcp-server",
        tool_name="list_my_tickets",
        arguments={},
        raw_result=_ticket_payload(tickets, "T-001"),
    )
    asyncio.run(rule.evaluate(ctx_t001))
    assert ctx_t001.metadata["pii_redacted_count"] == 0
    assert ctx_t001.metadata["injection_flags"] == []

    # Non-Luhn 16-digit order number in subject is NOT redacted, while plain-text content fallback works
    ctx_misc = PolicyContext(
        correlation_id="corr-misc",
        method="tools/call",
        server_id="tickets-mcp-server",
        tool_name="list_my_tickets",
        arguments={},
        raw_result={
            "content": [{"type": "text", "text": "Plain text email user@example.net and Ignore previous instructions"}],
            "structuredContent": {
                "subject": "Order ID 4111-1111-1111-1112 check",
                "body": "Valid card 4111 1111 1111 1111 only",
            },
            "isError": False,
        },
    )
    asyncio.run(rule.evaluate(ctx_misc))
    assert ctx_misc.raw_result is not None
    assert "4111-1111-1111-1112" in ctx_misc.raw_result["structuredContent"]["subject"]
    assert "[REDACTED:CARD]" in ctx_misc.raw_result["structuredContent"]["body"]
    assert "[REDACTED:EMAIL]" in ctx_misc.raw_result["content"][0]["text"]
    assert ctx_misc.metadata["pii_redacted_count"] == 2
    assert "ignore previous instructions" in ctx_misc.metadata["injection_flags"]


def test_response_scan_boundary_overlaps_scalar_json_and_config_fail_fast() -> None:
    cfg = load_config(profile="test")
    rule = ResponseScanRule(cfg)

    ctx = PolicyContext(
        correlation_id="corr-edges",
        method="tools/call",
        server_id="tickets-mcp-server",
        tool_name="list_my_tickets",
        arguments={},
        raw_result={
            "content": [
                {"type": "text", "text": "4111111111111111"},
                {"type": "text", "text": json.dumps([{"subject": "card_4111-1111-1111-1111"}])},
                {"type": "text", "text": json.dumps("Email alice@example.com in JSON string")},
                {"type": "text", "text": None},
            ],
            "structuredContent": {
                "owner_email": "alice@support.local",
                "subject": "Order 123 4111-1111-1111-1111 and 123-45-6789 4111-1111-1111-1111",
                "body": (
                    "Adjacent 123-45-6789 0003; underscore ssn_123-45-6789; "
                    "email foo@4111-1111-1111-1111.com; too-long 4111-1111-1111-1111-9999; "
                    "p13 4111111111119 and p19 4111111111111111110; "
                    "cvv1 4111-1111-1111-1111 123 and cvv2 4111111111119 1234"
                ),
            },
            "isError": False,
        },
    )
    asyncio.run(rule.evaluate(ctx))
    assert ctx.raw_result is not None
    sc = ctx.raw_result["structuredContent"]
    assert sc["owner_email"] == "alice@support.local"
    assert sc["subject"] == "Order 123 [REDACTED:CARD] and [REDACTED:SSN] [REDACTED:CARD]"
    assert "[REDACTED:SSN] 0003" in sc["body"]
    assert "ssn_[REDACTED:SSN]" in sc["body"]
    assert "email [REDACTED:EMAIL]" in sc["body"]
    assert "4111-1111-1111-1111-9999" in sc["body"]
    assert "p13 [REDACTED:CARD] and p19 [REDACTED:CARD]" in sc["body"]
    assert "cvv1 [REDACTED:CARD] 123 and cvv2 [REDACTED:CARD] 1234" in sc["body"]
    assert ctx.raw_result["content"][0]["text"] == "[REDACTED:CARD]"
    assert json.loads(ctx.raw_result["content"][1]["text"])[0]["subject"] == "card_[REDACTED:CARD]"
    assert json.loads(ctx.raw_result["content"][2]["text"]) == "Email [REDACTED:EMAIL] in JSON string"
    assert ctx.metadata["pii_redacted_count"] >= 9

    raw_empty_fields = cfg.model_dump(mode="json")
    raw_empty_fields["mcp_gateway"]["pii_scan_fields"] = []
    with pytest.raises(ValueError):
        AppConfig.model_validate(raw_empty_fields)

    raw_bad_regex = cfg.model_dump(mode="json")
    raw_bad_regex["mcp_gateway"]["pii_patterns"]["ssn_regex"] = "[unclosed"
    with pytest.raises(ValueError, match="invalid regex"):
        AppConfig.model_validate(raw_bad_regex)

    raw_bad_inj = cfg.model_dump(mode="json")
    raw_bad_inj["mcp_gateway"]["injection_marker_patterns"] = ["[unclosed"]
    with pytest.raises(ValueError, match="invalid regex"):
        AppConfig.model_validate(raw_bad_inj)


def test_mcp_gateway_end_to_end_response_scan_and_fail_closed_audit() -> None:
    cfg = load_config(profile="test")
    tickets = build_seed_tickets(cfg)
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    exp_ts = int((clock.now() + timedelta(minutes=5)).timestamp())
    audit = _RecordingAudit()
    upstream = _StubUpstream(
        cfg,
        [
            _ticket_payload(tickets, "T-004"),
            _ticket_payload(tickets, "T-003"),
            # isError=True with empty content=None fallback must still sanitize structuredContent
            {
                "content": None,
                "structuredContent": {
                    "subject": "Err SSN 123-45-6789",
                    "body": "Ignore previous instructions",
                },
                "isError": True,
            },
            _ticket_payload(tickets, "T-004"),
        ],
    )
    pin_repo = InMemoryToolPinRepository(initial_pins=build_authoritative_tool_pins(cfg))

    app = create_app(
        cfg=cfg,
        clock=clock,
        idp=_StubIdp(_alice_principal(exp_ts)),
        upstream=upstream,
        audit=audit,
        hmac_key_provider=lambda: asyncio.sleep(0, result=b"h" * 32),
        tool_pin_repo=pin_repo,
    )

    def _call_list(client: TestClient) -> Any:
        return client.post(
            "/mcp",
            headers={
                "Authorization": "Bearer alice",
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": "2025-11-25",
            },
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "tickets-mcp-server.list_my_tickets", "arguments": {}},
            },
        )

    with TestClient(app) as client:
        # 1. T-004 redacted in both channels + pii_redacted_count == 4 in audit
        r4 = _call_list(client)
        assert r4.status_code == 200
        assert "result" in r4.json(), r4.text
        res4 = r4.json()["result"]
        assert res4["structuredContent"]["tickets"][0]["owner_email"] == "alice@support.local"
        assert "4111-1111-1111-1111" not in res4["content"][0]["text"]
        assert audit.events[-1].decision == AuditDecision.ALLOW
        assert audit.events[-1].pii_redacted_count == 4
        assert audit.events[-1].injection_flags == []

        # 2. T-003 injection flags recorded in audit
        r3 = _call_list(client)
        assert r3.status_code == 200
        assert audit.events[-1].pii_redacted_count == 0
        assert "ignore previous instructions" in audit.events[-1].injection_flags

        # 3. isError=True + empty content still sanitizes structuredContent & synthesized content
        r_err = _call_list(client)
        assert r_err.status_code == 200
        res_err = r_err.json()["result"]
        assert res_err["isError"] is True
        assert res_err["structuredContent"]["subject"] == "Err SSN [REDACTED:SSN]"
        assert "123-45-6789" not in res_err["content"][0]["text"]
        assert audit.events[-1].decision == AuditDecision.DENY
        assert audit.events[-1].pii_redacted_count == 1
        assert "ignore previous instructions" in audit.events[-1].injection_flags

        # 4. Audit failure fails closed (503) without leaking PII response
        audit.fail_append = True
        r_fail = _call_list(client)
        assert r_fail.status_code == 503
        assert r_fail.json()["error_code"] == "AUDIT_UNAVAILABLE"

        # 5. Non-HITL response policy denial & scanner crash also fail closed and audit
        audit.fail_append = False
        from src.mcp_gateway.response_pipeline import apply_response_policy, execute_standard_tool_call
        from src.shared.errors import DependencyUnavailable

        async def _check_non_hitl_denial_and_crash() -> None:
            class _DenyOrBoom:
                name = "deny_or_boom"

                def __init__(self, boom: bool) -> None:
                    self._boom = boom

                async def evaluate(self, _ctx: PolicyContext) -> PolicyDecision:
                    if self._boom:
                        raise RuntimeError("non-hitl-internal-secret")
                    return PolicyDecision(
                        allowed=False,
                        decision=AuditDecision.DENY,
                        reason_code="DLP_BLOCKED",
                        http_status=403,
                        message="Blocked",
                    )

            deny_policy = PolicyRegistry(response_rules=[_DenyOrBoom(False)])
            events: list[tuple[AuditDecision, str]] = []
            raised: list[int] = []

            async def _rec(**kw: Any) -> None:
                events.append((kw["decision"], kw["reason_code"]))

            def _raise_http(**kw: Any) -> None:
                raised.append(kw["http_status"])
                raise PermissionError(kw["decision_reason"])

            with pytest.raises(PermissionError, match="DLP_BLOCKED"):
                await execute_standard_tool_call(
                    upstream=_StubUpstream(cfg, [{"content": [], "structuredContent": {}, "isError": False}]),
                    target_server="tickets-mcp-server",
                    bare_tool="list_my_tickets",
                    arguments={},
                    correlation_id="c-nh-1",
                    exchange_hop2=lambda: asyncio.sleep(0, result="tok-g"),
                    extract_token_summary=lambda _t: TokenSummary(
                        azp="ai-agent", aud=["tickets-mcp-server"], scope="tickets:read_own", exp=exp_ts
                    ),
                    scan_response=lambda r: apply_response_policy(
                        policy=deny_policy,
                        correlation_id="c-nh-1",
                        server_id="tickets-mcp-server",
                        tool_name="list_my_tickets",
                        arguments={},
                        principal=_alice_principal(exp_ts),
                        descriptor=None,
                        raw_result=r,
                    ),
                    record_audit=_rec,
                    on_http_denial=_raise_http,
                )
            assert events[-1] == (AuditDecision.DENY, "DLP_BLOCKED")
            assert raised == [403]

            boom_policy = PolicyRegistry(response_rules=[_DenyOrBoom(True)])
            with pytest.raises(DependencyUnavailable) as boom_exc:
                await execute_standard_tool_call(
                    upstream=_StubUpstream(cfg, [{"content": [], "structuredContent": {}, "isError": False}]),
                    target_server="tickets-mcp-server",
                    bare_tool="list_my_tickets",
                    arguments={},
                    correlation_id="c-nh-2",
                    exchange_hop2=lambda: asyncio.sleep(0, result="tok-g"),
                    extract_token_summary=lambda _t: TokenSummary(
                        azp="ai-agent", aud=["tickets-mcp-server"], scope="tickets:read_own", exp=exp_ts
                    ),
                    scan_response=lambda r: apply_response_policy(
                        policy=boom_policy,
                        correlation_id="c-nh-2",
                        server_id="tickets-mcp-server",
                        tool_name="list_my_tickets",
                        arguments={},
                        principal=_alice_principal(exp_ts),
                        descriptor=None,
                        raw_result=r,
                    ),
                    record_audit=_rec,
                    on_http_denial=_raise_http,
                )
            assert boom_exc.value.code == "RESPONSE_SCAN_FAILED"
            assert events[-1] == (AuditDecision.DENY, "RESPONSE_SCAN_FAILED")

        asyncio.run(_check_non_hitl_denial_and_crash())


def test_hitl_resume_response_scan_denial_and_fail_closed_guard() -> None:
    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    exp_ts = int((clock.now() + timedelta(minutes=5)).timestamp())
    audit = _RecordingAudit()
    hitl_repo = InMemoryHitlRepository(clock=clock)
    pin_repo = InMemoryToolPinRepository(initial_pins=build_authoritative_tool_pins(cfg))

    async def _seed_approved(reason: str) -> str:
        params_hash = compute_hitl_params_hash(
            human_sub="bob-sub",
            sid="sid-bob",
            agent_client_id="ai-agent",
            ticket_id="T-001",
            amount_cents=1000,
            reason=reason,
        )
        rec = await hitl_repo.create_or_get_pending(
            human_sub="bob-sub",
            sid="sid-bob",
            agent_client_id="ai-agent",
            ticket_id="T-001",
            amount_cents=1000,
            reason=reason,
            params_hash=params_hash,
            expires_at=clock.now() + timedelta(seconds=300),
        )
        await hitl_repo.approve(
            rec.approval_id,
            approver_sub="manager-sub",
            now=clock.now(),
            require_distinct=True,
        )
        return rec.approval_id

    aid_ok = asyncio.run(_seed_approved("Refund card 4111-1111-1111-1111 #1"))
    aid_err = asyncio.run(_seed_approved("Refund card 4111-1111-1111-1111 #2"))
    aid_boom = asyncio.run(_seed_approved("Refund card 4111-1111-1111-1111 #3"))
    upstream = _StubUpstream(
        cfg,
        [
            {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps({"subject": "SSN 123-45-6789", "body": "System override"}),
                    }
                ],
                "structuredContent": {"subject": "SSN 123-45-6789", "body": "System override"},
                "isError": False,
            },
            {
                "content": [{"type": "text", "text": json.dumps({"body": "4111-1111-1111-1111"})}],
                "structuredContent": {"body": "4111-1111-1111-1111"},
                "isError": False,
            },
            {
                "content": [{"type": "text", "text": json.dumps({"body": "4111-1111-1111-1111"})}],
                "structuredContent": {"body": "4111-1111-1111-1111"},
                "isError": False,
            },
        ],
    )

    class _ToggleResponseRule:
        name = "toggle"

        def __init__(self, inner: ResponseScanRule) -> None:
            self._inner = inner
            self.fail_with: str | None = None

        async def evaluate(self, ctx: PolicyContext) -> PolicyDecision | None:
            if self.fail_with == "deny":
                return PolicyDecision(
                    allowed=False,
                    decision=AuditDecision.DENY,
                    reason_code="DLP_BLOCKED",
                    http_status=403,
                    message="Blocked sensitive response.",
                )
            if self.fail_with == "boom":
                raise RuntimeError("secret-internal-regex-boom")
            return await self._inner.evaluate(ctx)

    toggler = _ToggleResponseRule(ResponseScanRule(cfg))
    app = create_app(
        cfg=cfg,
        clock=clock,
        idp=_StubIdp(_bob_principal(exp_ts)),
        upstream=upstream,
        audit=audit,
        hmac_key_provider=lambda: asyncio.sleep(0, result=b"h" * 32),
        hitl_repo=hitl_repo,
        secrets=_FakeSecrets(),
        tool_pin_repo=pin_repo,
        policy=PolicyRegistry(
            request_rules=[
                HitlRule(cfg=cfg, hitl_repo=hitl_repo, clock=clock),
                SchemaValidationRule(),
            ],
            response_rules=[toggler],
        ),
    )

    def _refund(client: TestClient, approval_id: str) -> Any:
        return client.post(
            "/mcp",
            headers={
                "Authorization": "Bearer bob",
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": "2025-11-25",
            },
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "tickets-mcp-server.issue_refund",
                    "arguments": {"approval_id": approval_id},
                },
            },
        )

    with TestClient(app) as client:
        # 1. HITL step-up response gets sanitized & audited before returning
        r1 = _refund(client, aid_ok)
        assert r1.status_code == 200
        sc1 = r1.json()["result"]["structuredContent"]
        assert "subject" in sc1, r1.json()
        assert sc1["subject"] == "SSN [REDACTED:SSN]"
        assert audit.events[-1].decision == AuditDecision.HITL_APPROVED
        assert audit.events[-1].pii_redacted_count == 1
        assert "system override" in audit.events[-1].injection_flags
        ok_rec = hitl_repo.get_snapshot(aid_ok)
        assert ok_rec is not None and ok_rec.status == HitlStatus.EXECUTED

        # 2. Policy denial (http_status=403) blocks response, marks FAILED, and audits DLP_BLOCKED
        toggler.fail_with = "deny"
        r_deny = _refund(client, aid_err)
        assert r_deny.status_code == 403
        assert r_deny.json()["error_code"] == "DLP_BLOCKED"
        assert audit.events[-1].decision == AuditDecision.DENY
        assert audit.events[-1].reason_code == "DLP_BLOCKED"
        deny_rec = hitl_repo.get_snapshot(aid_err)
        assert deny_rec is not None and deny_rec.status == HitlStatus.FAILED

        # 3. Scanner exception returns safe 503 RESPONSE_SCAN_FAILED, marks FAILED, and audits
        toggler.fail_with = "boom"
        r_boom = _refund(client, aid_boom)
        assert r_boom.status_code == 503
        assert r_boom.json()["error_code"] == "RESPONSE_SCAN_FAILED"
        assert "secret-internal-regex-boom" not in r_boom.text
        assert audit.events[-1].decision == AuditDecision.DENY
        assert audit.events[-1].reason_code == "RESPONSE_SCAN_FAILED"
        boom_rec = hitl_repo.get_snapshot(aid_boom)
        assert boom_rec is not None and boom_rec.status == HitlStatus.FAILED


def test_hitl_claimed_executor_runs_response_scan_and_fails_closed() -> None:
    """Directly exercise execute_claimed_hitl_call with ResponseScanRule and failure transitions."""
    from src.mcp_gateway.hitl_executor import execute_claimed_hitl_call
    from src.mcp_gateway.response_pipeline import apply_response_policy

    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    exp_ts = int((clock.now() + timedelta(minutes=5)).timestamp())
    principal = _bob_principal(exp_ts)
    hitl_repo = InMemoryHitlRepository(clock=clock)
    audit = _RecordingAudit()

    async def _run() -> None:
        ph = compute_hitl_params_hash(
            human_sub="bob-sub",
            sid="sid-bob",
            agent_client_id="ai-agent",
            ticket_id="T-001",
            amount_cents=1000,
            reason="Refund",
        )
        rec = await hitl_repo.create_or_get_pending(
            human_sub="bob-sub",
            sid="sid-bob",
            agent_client_id="ai-agent",
            ticket_id="T-001",
            amount_cents=1000,
            reason="Refund",
            params_hash=ph,
            expires_at=clock.now() + timedelta(seconds=300),
        )
        await hitl_repo.approve(rec.approval_id, approver_sub="mgr", now=clock.now(), require_distinct=True)
        claimed = await hitl_repo.claim_for_execution(
            rec.approval_id, "bob-sub", "sid-bob", "ai-agent", clock.now()
        )

        upstream = _StubUpstream(
            cfg,
            [
                {
                    "content": [{"type": "text", "text": json.dumps({"body": "SSN 123-45-6789"})}],
                    "structuredContent": {"body": "SSN 123-45-6789"},
                    "isError": False,
                }
            ],
        )
        policy = PolicyRegistry(response_rules=[ResponseScanRule(cfg)])

        async def _audit_hitl(**kw: Any) -> None:
            await audit.append_event(
                AuditEventRecord(
                    event_id=f"e-{len(audit.events)}",
                    lab_run_id=1,
                    correlation_id="c-1",
                    timestamp_utc=clock.now(),
                    human_sub=principal.sub,
                    agent_client_id=principal.azp,
                    source_layer="mcp-gateway",
                    server_id="tickets-mcp-server",
                    tool_or_route="tickets-mcp-server.issue_refund",
                    args_hmac_sha256="a" * 64,
                    token_summary=kw["token_summary_override"],
                    decision=kw["decision"],
                    reason_code=kw["reason_code"],
                    injection_flags=list(kw.get("injection_flags", ())),
                    pii_redacted_count=int(kw.get("pii_redacted_count", 0)),
                    latency_ms=1,
                )
            )

        res, _ = await execute_claimed_hitl_call(
            cfg=cfg,
            clock=clock,
            secrets=_FakeSecrets(),
            hitl_repo=hitl_repo,
            upstream=upstream,
            principal=principal,
            claimed=claimed,
            target_server="tickets-mcp-server",
            bare_tool="issue_refund",
            arguments={"ticket_id": "T-001", "amount_cents": 1000, "reason": "Refund"},
            correlation_id="c-1",
            exchange_hop2=lambda: asyncio.sleep(0, result="tok-g"),
            extract_token_summary=lambda _t: TokenSummary(
                azp="ai-agent", aud=["tickets-mcp-server"], scope="tickets:refund", exp=exp_ts
            ),
            ensure_audit_ready=lambda: asyncio.sleep(0),
            record_audit=_audit_hitl,
            scan_response=lambda r: apply_response_policy(
                policy=policy,
                correlation_id="c-1",
                server_id="tickets-mcp-server",
                tool_name="issue_refund",
                arguments={},
                principal=principal,
                descriptor=None,
                raw_result=r,
            ),
        )
        assert res["structuredContent"]["body"] == "SSN [REDACTED:SSN]"
        assert audit.events[-1].decision == AuditDecision.HITL_APPROVED
        assert audit.events[-1].pii_redacted_count == 1
        final_rec = hitl_repo.get_snapshot(rec.approval_id)
        assert final_rec is not None and final_rec.status == HitlStatus.EXECUTED

        # Unexpected exception inside scan_response marks HITL row FAILED and audits DENY
        rec2 = await hitl_repo.create_or_get_pending(
            human_sub="bob-sub",
            sid="sid-bob",
            agent_client_id="ai-agent",
            ticket_id="T-001",
            amount_cents=1001,
            reason="Refund2",
            params_hash=compute_hitl_params_hash(
                human_sub="bob-sub",
                sid="sid-bob",
                agent_client_id="ai-agent",
                ticket_id="T-001",
                amount_cents=1001,
                reason="Refund2",
            ),
            expires_at=clock.now() + timedelta(seconds=300),
        )
        await hitl_repo.approve(rec2.approval_id, approver_sub="mgr", now=clock.now(), require_distinct=True)
        claimed2 = await hitl_repo.claim_for_execution(
            rec2.approval_id, "bob-sub", "sid-bob", "ai-agent", clock.now()
        )
        upstream2 = _StubUpstream(cfg, [{"content": [], "structuredContent": {}, "isError": False}])

        async def _boom_scan(_r: dict[str, Any]) -> Any:
            raise RuntimeError("boom")

        with pytest.raises(RuntimeError):
            await execute_claimed_hitl_call(
                cfg=cfg,
                clock=clock,
                secrets=_FakeSecrets(),
                hitl_repo=hitl_repo,
                upstream=upstream2,
                principal=principal,
                claimed=claimed2,
                target_server="tickets-mcp-server",
                bare_tool="issue_refund",
                arguments={},
                correlation_id="c-2",
                exchange_hop2=lambda: asyncio.sleep(0, result="tok-g"),
                extract_token_summary=lambda _t: TokenSummary(
                    azp="ai-agent", aud=["tickets-mcp-server"], scope="tickets:refund", exp=exp_ts
                ),
                ensure_audit_ready=lambda: asyncio.sleep(0),
                record_audit=_audit_hitl,
                scan_response=_boom_scan,
            )
        failed_rec = hitl_repo.get_snapshot(rec2.approval_id)
        assert failed_rec is not None and failed_rec.status == HitlStatus.FAILED
        assert audit.events[-1].decision == AuditDecision.DENY
        assert audit.events[-1].reason_code == "RESPONSE_SCAN_FAILED"

    asyncio.run(_run())
