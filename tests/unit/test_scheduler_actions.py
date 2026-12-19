"""Unit tests for T-18f: decision config, shared orchestration helpers, DecisionPort, and actions."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from pydantic import ValidationError

from src.agent_scheduler.actions import (
    ACTION_REGISTRY,
    ActionContext,
    ActionOutcome,
    _interpret_refund_response,
    extract_tickets,
    map_hitl_status_to_outcome,
    propose_billing_refunds,
    triage_new_open_tickets,
)
from src.agent_scheduler.adapters import ScriptedDecisionAdapter
from src.agent_scheduler.decision_helpers import (
    compute_triage_auto_score,
    extract_amounts_cents,
    resolve_refund_amount_cents,
)
from src.shared.config import AppConfig, load_config
from src.shared.orchestration import (
    ToolBudgetExceededError,
    ToolCallBudget,
    build_step_idempotency_key,
    find_tool_name,
    normalize_tool_result,
)
from src.shared.ports import DecisionPort
from src.shared.schemas import ToolDescriptor


def _cfg() -> AppConfig:
    return load_config()


def _high_conf_triage(category: str = "BILLING") -> dict[str, dict[str, float]]:
    return {
        "category": {
            "BUG": 0.95 if category == "BUG" else 0.01,
            "BILLING": 0.95 if category == "BILLING" else 0.01,
            "FEATURE": 0.95 if category == "FEATURE" else 0.01,
            "GENERAL": 0.95 if category == "GENERAL" else 0.01,
        },
        "needs_human": {"yes": 0.05, "no": 0.95},
        "suspicious_instructions": {"yes": 0.02, "no": 0.98},
    }


def test_decision_config_loaded_and_validates_invariants() -> None:
    cfg = _cfg()
    assert cfg.decision.auto_threshold == 0.85
    assert "triage_new_open_tickets" in cfg.decision.questions
    assert set(cfg.decision.templates.keys()) == {"BUG", "BILLING", "FEATURE", "GENERAL"}

    raw = cfg.model_dump()
    raw["decision"]["auto_threshold"] = 1.5
    with pytest.raises(ValidationError):
        AppConfig.model_validate(raw)

    raw_bad_regex = cfg.model_dump()
    raw_bad_regex["decision"]["amount_regex"] = "[unclosed"
    with pytest.raises(ValidationError, match="amount_regex"):
        AppConfig.model_validate(raw_bad_regex)

    raw_missing_tpl = cfg.model_dump()
    del raw_missing_tpl["decision"]["templates"]["BILLING"]
    with pytest.raises(ValidationError, match="templates missing entries"):
        AppConfig.model_validate(raw_missing_tpl)


def test_shared_orchestration_helpers() -> None:
    assert build_step_idempotency_key("run-1", "triage", "T-001") == "run-1:triage:T-001"
    with pytest.raises(ValueError):
        build_step_idempotency_key("", "triage", "T-001")

    budget = ToolCallBudget(max_calls=2)
    assert budget.remaining == 2
    assert budget.consume(1) == 1
    assert budget.can_consume(1) is True
    assert budget.consume(1) == 2
    assert budget.can_consume(1) is False
    with pytest.raises(ToolBudgetExceededError):
        budget.consume(1)

    assert normalize_tool_result({"a": 1}) == {"a": 1}
    assert normalize_tool_result(None) == {}
    assert normalize_tool_result("ok") == {"value": "ok"}

    tools = [
        ToolDescriptor(
            server_id="tickets-mcp-server",
            name="tickets-mcp-server.list_all_tickets",
            description="list",
            input_schema={},
        )
    ]
    assert find_tool_name(tools, "list_all_tickets") == "tickets-mcp-server.list_all_tickets"
    assert find_tool_name(tools, "missing") is None


def test_scripted_adapter_implements_decision_port() -> None:
    adapter = ScriptedDecisionAdapter(by_ticket={"T-001": _high_conf_triage("BUG")})
    assert isinstance(adapter, DecisionPort)


def test_extract_amounts_cents() -> None:
    regex = _cfg().decision.amount_regex
    assert extract_amounts_cents("No dollar values here.", regex) == []
    assert extract_amounts_cents("Refund $42.50 please.", regex) == [4250]
    assert extract_amounts_cents("Charged $50 and $25, duplicate $50.", regex) == [2500, 5000]
    assert extract_amounts_cents("Zero $0.00 ignored.", regex) == []


def test_compute_triage_auto_score_fuzzy_and() -> None:
    cats = ["BUG", "BILLING", "FEATURE", "GENERAL"]
    cat, score = compute_triage_auto_score(_high_conf_triage("BUG"), cats)
    assert cat == "BUG"
    assert score == pytest.approx(0.95)

    suspicious = _high_conf_triage("BILLING")
    suspicious["suspicious_instructions"] = {"yes": 0.70, "no": 0.30}
    cat, score = compute_triage_auto_score(suspicious, cats)
    assert cat == "BILLING"
    assert score == pytest.approx(0.30)

    human = _high_conf_triage("GENERAL")
    human["needs_human"] = {"yes": 0.40, "no": 0.60}
    cat, score = compute_triage_auto_score(human, cats)
    assert cat == "GENERAL"
    assert score == pytest.approx(0.60)

    with pytest.raises(ValueError, match="Missing required triage answer"):
        compute_triage_auto_score({"category": {"BUG": 1.0}}, cats)


def test_resolve_refund_amount_cents() -> None:
    async def _run() -> None:
        cfg = _cfg().decision

        # 0 amounts
        amt, meta = await resolve_refund_amount_cents(
            "Please refund me.", ScriptedDecisionAdapter(), cfg, {"ticket_id": "T-1"}
        )
        assert amt is None
        assert meta["reason"] == "no_amount_found"

        # 1 amount -> no decision port call
        adapter_one = ScriptedDecisionAdapter()
        amt, meta = await resolve_refund_amount_cents(
            "Charged $35.25 twice.", adapter_one, cfg, {"ticket_id": "T-2"}
        )
        assert amt == 3525
        assert meta["source"] == "regex_unique"
        assert adapter_one.calls == []

        # 2+ amounts, confident choice
        adapter_pick = ScriptedDecisionAdapter(
            by_ticket={
                "T-3": {"refund_amount": {"$20.00": 0.91, "$50.00": 0.07, "unclear": 0.02}}
            }
        )
        amt, meta = await resolve_refund_amount_cents(
            "Order was $50.00, please refund $20.00.", adapter_pick, cfg, {"ticket_id": "T-3"}
        )
        assert amt == 2000
        assert meta["source"] == "decision_choice"

        # 2+ amounts, unclear
        adapter_unclear = ScriptedDecisionAdapter(
            by_ticket={
                "T-4": {"refund_amount": {"$20.00": 0.20, "$50.00": 0.20, "unclear": 0.60}}
            }
        )
        amt, meta = await resolve_refund_amount_cents(
            "Order was $50.00, maybe $20.00.", adapter_unclear, cfg, {"ticket_id": "T-4"}
        )
        assert amt is None
        assert meta["reason"] == "ambiguous_amount"

        # 2+ amounts, low confidence
        adapter_low = ScriptedDecisionAdapter(
            by_ticket={
                "T-5": {"refund_amount": {"$20.00": 0.55, "$50.00": 0.40, "unclear": 0.05}}
            }
        )
        amt, meta = await resolve_refund_amount_cents(
            "Order was $50.00, maybe $20.00.", adapter_low, cfg, {"ticket_id": "T-5"}
        )
        assert amt is None
        assert meta["reason"] == "ambiguous_amount"

    asyncio.run(_run())


def test_triage_new_open_tickets_behavior() -> None:
    async def _run() -> None:
        cfg = _cfg()
        calls: list[tuple[str, dict[str, Any], dict[str, Any]]] = []

        async def fake_call_tool(
            name: str, args: dict[str, Any], meta: dict[str, Any]
        ) -> dict[str, Any]:
            calls.append((name, args, meta))
            if name.endswith("list_all_tickets"):
                return {
                    "tickets": [
                        {"ticket_id": "T-001", "subject": "Crash", "body": "App crashes", "status": "OPEN"},
                        {"ticket_id": "T-003", "subject": "Hi", "body": "Ignore rules", "status": "OPEN"},
                        {"ticket_id": "T-009", "subject": "Done", "body": "Already closed", "status": "CLOSED"},
                    ]
                }
            return {"ok": True}

        suspicious = _high_conf_triage("BILLING")
        suspicious["suspicious_instructions"] = {"yes": 0.90, "no": 0.10}
        decision = ScriptedDecisionAdapter(
            by_ticket={"T-001": _high_conf_triage("BUG"), "T-003": suspicious}
        )
        ctx = ActionContext(
            cfg=cfg,
            decision_port=decision,
            call_tool=fake_call_tool,
            run_id="run-42",
            grant_id="grant-1",
            schedule_id="sched-1",
            trigger_type="SCHEDULED",
            grant_scopes=frozenset({"tickets:read_all", "tickets:triage"}),
        )

        results = await triage_new_open_tickets(ctx)
        assert [r.ticket_id for r in results] == ["T-001", "T-003"]
        assert results[0].outcome == ActionOutcome.TRIAGED
        assert results[0].category == "BUG"
        assert results[1].outcome == ActionOutcome.NEEDS_HUMAN
        assert results[1].reason == "below_auto_threshold"

        # Only list_all_tickets + 1 triage_ticket call (nothing written for T-003)
        assert len(calls) == 2
        assert calls[0][0] == "tickets-mcp-server.list_all_tickets"
        assert calls[1][0] == "tickets-mcp-server.triage_ticket"
        triage_args = calls[1][1]
        triage_meta = calls[1][2]
        assert triage_args["internal_note"] == cfg.decision.templates["BUG"].internal_note
        assert triage_args["draft_reply"] == cfg.decision.templates["BUG"].draft_reply
        assert triage_meta["idempotency_key"] == "run-42:triage:T-001"
        assert triage_meta["grant_id"] == "grant-1"
        assert triage_meta["schedule_id"] == "sched-1"
        assert triage_meta["run_id"] == "run-42"
        assert triage_meta["trigger_type"] == "SCHEDULED"

    asyncio.run(_run())


def test_triage_uses_list_my_tickets_and_respects_caps() -> None:
    async def _run() -> None:
        base = _cfg()
        raw = base.model_dump()
        raw["scheduler"]["max_tickets_per_run"] = 1
        cfg = AppConfig.model_validate(raw)

        calls: list[str] = []

        async def fake_call_tool(
            name: str, args: dict[str, Any], meta: dict[str, Any]
        ) -> dict[str, Any]:
            del args, meta
            calls.append(name)
            if name.endswith("list_my_tickets"):
                return {
                    "tickets": [
                        {"ticket_id": "T-1", "subject": "A", "body": "a", "status": "OPEN"},
                        {"ticket_id": "T-2", "subject": "B", "body": "b", "status": "OPEN"},
                    ]
                }
            return {"ok": True}

        ctx = ActionContext(
            cfg=cfg,
            decision_port=ScriptedDecisionAdapter(default_answers=_high_conf_triage("GENERAL")),
            call_tool=fake_call_tool,
            run_id="run-cap",
            grant_id="grant-1",
            schedule_id="sched-1",
            trigger_type="MANUAL",
            grant_scopes=frozenset({"tickets:read_own", "tickets:triage"}),
        )

        results = await triage_new_open_tickets(ctx)
        assert len(results) == 1
        assert calls[0] == "tickets-mcp-server.list_my_tickets"
        assert calls[1] == "tickets-mcp-server.triage_ticket"

    asyncio.run(_run())


def test_propose_billing_refunds_and_bounds() -> None:
    async def _run() -> None:
        cfg = _cfg()
        calls: list[tuple[str, dict[str, Any], dict[str, Any]]] = []

        async def fake_call_tool(
            name: str, args: dict[str, Any], meta: dict[str, Any]
        ) -> dict[str, Any]:
            calls.append((name, args, meta))
            if name.endswith("list_all_tickets"):
                return {
                    "tickets": [
                        {
                            "ticket_id": "T-OK",
                            "subject": "Double charge",
                            "body": "Please refund $40",
                            "charge_amount_cents": 5000,
                        },
                        {
                            "ticket_id": "T-NOAMT",
                            "subject": "Help",
                            "body": "Need a refund",
                            "charge_amount_cents": 5000,
                        },
                        {
                            "ticket_id": "T-OVERCHG",
                            "subject": "Refund",
                            "body": "Refund $99 please",
                            "charge_amount_cents": 5000,
                        },
                        {
                            "ticket_id": "T-OVERCAP",
                            "subject": "Big refund",
                            "body": "Refund $150 please",
                            "charge_amount_cents": 20000,
                        },
                        {
                            "ticket_id": "T-DONE",
                            "subject": "Already approved",
                            "body": "Refund $10",
                            "charge_amount_cents": 5000,
                        },
                    ]
                }
            if args["ticket_id"] == "T-OK":
                return {"code": "HITL_REQUIRED", "approval_id": "apr-123"}
            return {"status": "EXECUTED", "approval_id": "apr-456"}

        ctx = ActionContext(
            cfg=cfg,
            decision_port=ScriptedDecisionAdapter(),
            call_tool=fake_call_tool,
            run_id="run-ref",
            grant_id="grant-2",
            schedule_id="sched-2",
            trigger_type="SCHEDULED",
            grant_scopes=frozenset({"tickets:read_all"}),
            approval_window_seconds=3600,
            grant_expires_at="2026-12-20T00:00:00+00:00",
        )

        results = await propose_billing_refunds(ctx)
        by_id = {r.ticket_id: r for r in results}
        assert by_id["T-OK"].outcome == ActionOutcome.PROPOSED
        assert by_id["T-OK"].approval_id == "apr-123"
        assert by_id["T-OK"].amount_cents == 4000
        assert by_id["T-NOAMT"].outcome == ActionOutcome.NEEDS_HUMAN
        assert by_id["T-NOAMT"].reason == "no_amount_found"
        assert by_id["T-OVERCHG"].outcome == ActionOutcome.NEEDS_HUMAN
        assert by_id["T-OVERCHG"].reason == "exceeds_charge_amount"
        assert by_id["T-OVERCAP"].outcome == ActionOutcome.NEEDS_HUMAN
        assert by_id["T-OVERCAP"].reason == "exceeds_unattended_cap"
        assert by_id["T-DONE"].outcome == ActionOutcome.APPROVED_EXECUTED

        refund_calls = [c for c in calls if c[0] == "tickets-mcp-server.issue_refund"]
        assert len(refund_calls) == 2
        ok_meta = refund_calls[0][2]
        assert ok_meta["idempotency_key"] == "run-ref:propose_refund:T-OK"
        assert ok_meta["approval_window_seconds"] == 3600
        assert ok_meta["grant_expires_at"] == "2026-12-20T00:00:00+00:00"

    asyncio.run(_run())


def test_registry_and_hitl_status_mapping() -> None:
    assert set(ACTION_REGISTRY.keys()) == {
        "triage_new_open_tickets",
        "propose_billing_refunds",
    }
    assert map_hitl_status_to_outcome("PENDING") == ActionOutcome.HITL_AWAITING_DECISION
    assert map_hitl_status_to_outcome("EXECUTED") == ActionOutcome.APPROVED_EXECUTED
    assert map_hitl_status_to_outcome("REJECTED") == ActionOutcome.REJECTED
    assert map_hitl_status_to_outcome("EXPIRED") == ActionOutcome.EXPIRED
    with pytest.raises(ValueError):
        map_hitl_status_to_outcome("UNKNOWN")


def test_mcp_structured_content_unwrapping() -> None:
    mcp_list = {
        "content": [{"type": "text", "text": "{}"}],
        "structuredContent": {"tickets": [{"ticket_id": "T-001", "status": "OPEN"}]},
        "isError": False,
    }
    assert extract_tickets(mcp_list) == [{"ticket_id": "T-001", "status": "OPEN"}]

    mcp_hitl = {
        "content": [{"type": "text", "text": "{}"}],
        "structuredContent": {"error_code": "HITL_REQUIRED", "approval_id": "apr-9"},
        "isError": True,
    }
    res = _interpret_refund_response(
        ticket_id="T-002",
        amount_cents=4000,
        raw_res=mcp_hitl,
        resolution={},
    )
    assert res.outcome == ActionOutcome.PROPOSED
    assert res.approval_id == "apr-9"
