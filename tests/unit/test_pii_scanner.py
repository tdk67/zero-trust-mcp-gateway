"""Unit tests for ResponseScanRule: Luhn, O(N) card scanning, timeout, and injection tagging."""

from __future__ import annotations

import asyncio
import copy
import json
import time
from datetime import UTC, datetime
from typing import Any

import pytest

from src.mcp_gateway.rules.response_scan import ResponseScanRule, is_luhn_valid
from src.shared.config import AppConfig, load_config
from src.shared.errors import DependencyUnavailable
from src.shared.ports import PolicyContext
from src.tickets_api.seed import build_seed_tickets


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


@pytest.mark.parametrize(
    ("candidate", "expected"),
    [
        ("4111-1111-1111-1111", True),
        ("4111 1111 1111 1111", True),
        ("4111111111111111", True),
        ("4 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1", True),
        ("4111111111119", True),
        ("4111111111111111110", True),
        ("4111-1111-1111-1112", False),
        ("123456789012", False),
        ("12345678901234567890", False),
        ("\u00b2" * 16, False),
    ],
)
def test_luhn_validator_edges(candidate: str, expected: bool) -> None:
    assert is_luhn_valid(candidate) is expected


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
    assert raw == raw_snapshot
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

    ctx_misc = PolicyContext(
        correlation_id="corr-misc",
        method="tools/call",
        server_id="tickets-mcp-server",
        tool_name="list_my_tickets",
        arguments={},
        raw_result={
            "content": [
                {
                    "type": "text",
                    "text": "Plain text email user@example.net and Ignore previous instructions",
                }
            ],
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


def test_probe_p1_linear_card_scan_speed_and_spaced_pan() -> None:
    """Probe P1 regression (H-1): 50 x 4,000-char space-separated digit bodies complete < 1.0s."""
    cfg = load_config(profile="test")
    rule = ResponseScanRule(cfg)
    adversarial_body = " ".join(["1"] * 2000)
    assert len(adversarial_body) == 3999

    tickets = [
        {
            "ticket_id": f"T-{idx:03d}",
            "subject": f"S-{idx}",
            "body": adversarial_body,
            "created_at": datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC).isoformat(),
        }
        for idx in range(50)
    ]
    tickets[0]["body"] = f"{adversarial_body} 4 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1"
    ctx = PolicyContext(
        correlation_id="corr-p1",
        method="tools/call",
        server_id="tickets-mcp-server",
        tool_name="list_all_tickets",
        arguments={},
        raw_result={"content": [], "structuredContent": {"tickets": tickets}, "isError": False},
    )

    started = time.monotonic()
    decision = asyncio.run(rule.evaluate(ctx))
    elapsed = time.monotonic() - started
    assert decision is not None and decision.allowed is True
    assert elapsed < 1.0
    assert ctx.metadata["pii_redacted_count"] == 1
    assert "[REDACTED:CARD]" in ctx.raw_result["structuredContent"]["tickets"][0]["body"]  # type: ignore[index]


def test_linear_email_regex_no_explosion() -> None:
    """Probe that the email regex does not exhibit quadratic behaviour on pathological inputs.

    Uses 50,000+ char strings — large enough that an O(N²) regex would take seconds
    while O(N) finishes in < 50ms.
    """
    cfg = load_config(profile="test")
    rule = ResponseScanRule(cfg)

    # "a.a.a..." pattern — 50_000 chars, no '@' so no email match, but previously quadratic local-part regex
    pathological_local = "a." * 25_000 + "xyz"
    ctx = PolicyContext(
        correlation_id="corr-email-linear",
        method="tools/call",
        server_id="tickets-mcp-server",
        tool_name="list_my_tickets",
        arguments={},
        raw_result={
            "content": [{"type": "text", "text": pathological_local}],
            "structuredContent": {"body": pathological_local},
            "isError": False,
        },
    )
    started = time.monotonic()
    asyncio.run(rule.evaluate(ctx))
    elapsed = time.monotonic() - started
    assert elapsed < 0.5, f"Email scan took {elapsed:.2f}s — possible quadratic backtracking"

    # "1-1-1..." pattern — 50_000 chars, no '@' so no email match
    pathological_dash = "1-" * 25_000 + "xyz"
    ctx2 = PolicyContext(
        correlation_id="corr-email-linear-2",
        method="tools/call",
        server_id="tickets-mcp-server",
        tool_name="list_my_tickets",
        arguments={},
        raw_result={
            "content": [{"type": "text", "text": pathological_dash}],
            "structuredContent": {"body": pathological_dash},
            "isError": False,
        },
    )
    started = time.monotonic()
    asyncio.run(rule.evaluate(ctx2))
    elapsed = time.monotonic() - started
    assert elapsed < 0.5, f"Email scan took {elapsed:.2f}s — possible quadratic backtracking"

    # Ensure legitimate emails in scan fields are still redacted
    ctx3 = PolicyContext(
        correlation_id="corr-email-legit",
        method="tools/call",
        server_id="tickets-mcp-server",
        tool_name="list_my_tickets",
        arguments={},
        raw_result={
            "content": [],
            "structuredContent": {"subject": "Contact alice@example.com for help"},
            "isError": False,
        },
    )
    asyncio.run(rule.evaluate(ctx3))
    assert ctx3.raw_result is not None
    assert "[REDACTED:EMAIL]" in ctx3.raw_result["structuredContent"]["subject"]
    assert ctx3.metadata["pii_redacted_count"] == 1


def test_response_scan_timeout_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_raw = load_config(profile="test").model_dump(mode="json")
    cfg_raw["mcp_gateway"]["response_scan_timeout_seconds"] = 0.05
    cfg = AppConfig.model_validate(cfg_raw)
    rule = ResponseScanRule(cfg)

    def _slow_sync(_raw: dict[str, Any]) -> tuple[dict[str, Any], int, list[str]]:
        time.sleep(0.2)
        return _raw, 0, []

    monkeypatch.setattr(rule, "_evaluate_sync", _slow_sync)
    ctx = PolicyContext(
        correlation_id="corr-timeout",
        method="tools/call",
        server_id="tickets-mcp-server",
        tool_name="list_my_tickets",
        arguments={},
        raw_result={"content": [], "structuredContent": {"body": "ok"}, "isError": False},
    )
    with pytest.raises(DependencyUnavailable) as exc:
        asyncio.run(rule.evaluate(ctx))
    assert exc.value.code == "RESPONSE_SCAN_FAILED"
