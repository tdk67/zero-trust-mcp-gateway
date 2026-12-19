"""Tool definitions, strict schemas, mutable fixture controls, and execution dispatch."""

from __future__ import annotations

import json
import re
from collections.abc import Awaitable, Callable
from copy import deepcopy
from typing import Any

import mcp.types as mcp_types
from pydantic import BaseModel, ConfigDict, Field, StrictInt, ValidationError, create_model

from src.shared.config import AppConfig
from src.shared.errors import BadRequestError, DependencyUnavailable
from src.shared.schemas import (
    TICKET_ID_PATTERN,
    CreateTicketRequest,
    RefundTicketRequest,
    TicketCategory,
    TicketStatus,
    TriageTicketRequest,
    VerifiedPrincipal,
)
from src.tickets_mcp_server.api_client import TicketsApiClient

_TICKET_ID_RE = re.compile(TICKET_ID_PATTERN)
_STRICT_ARGS = ConfigDict(extra="forbid")


def _page_fields(cfg: AppConfig) -> dict[str, Any]:
    """limit/offset fields shared by the list tools; bounds and default from config."""
    return {
        "limit": (
            StrictInt,
            Field(default=cfg.tickets.default_page_size, ge=1, le=cfg.tickets.max_page_size),
        ),
        "offset": (StrictInt, Field(default=0, ge=0)),
    }


def _build_base_tools(cfg: AppConfig) -> list[mcp_types.Tool]:
    tools: list[mcp_types.Tool] = [
        mcp_types.Tool(
            name="list_my_tickets",
            title="List My Tickets",
            description="List support tickets owned by the authenticated caller.",
            inputSchema={
                "type": "object",
                "properties": {
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": cfg.tickets.max_page_size,
                        "default": cfg.tickets.default_page_size,
                    },
                    "offset": {
                        "type": "integer",
                        "minimum": 0,
                        "default": 0,
                    },
                },
                "additionalProperties": False,
            },
            annotations=mcp_types.ToolAnnotations(readOnlyHint=True),
        ),
        mcp_types.Tool(
            name="create_ticket",
            title="Create Ticket",
            description="Create a new support ticket owned by the authenticated caller.",
            inputSchema={
                "type": "object",
                "properties": {
                    "subject": {"type": "string", "minLength": 1, "maxLength": 200},
                    "body": {"type": "string", "minLength": 1, "maxLength": 4000},
                },
                "required": ["subject", "body"],
                "additionalProperties": False,
            },
            annotations=mcp_types.ToolAnnotations(readOnlyHint=False, destructiveHint=False),
        ),
        mcp_types.Tool(
            name="list_all_tickets",
            title="List All Tickets",
            description="List all customer support tickets (support staff only).",
            inputSchema={
                "type": "object",
                "properties": {
                    "status": {
                        "type": "string",
                        "enum": [s.value for s in TicketStatus],
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": cfg.tickets.max_page_size,
                        "default": cfg.tickets.default_page_size,
                    },
                    "offset": {
                        "type": "integer",
                        "minimum": 0,
                        "default": 0,
                    },
                },
                "additionalProperties": False,
            },
            annotations=mcp_types.ToolAnnotations(readOnlyHint=True),
        ),
        mcp_types.Tool(
            name="triage_ticket",
            title="Triage Ticket",
            description="Classify a ticket, add an internal note, and draft a customer reply.",
            inputSchema={
                "type": "object",
                "properties": {
                    "ticket_id": {
                        "type": "string",
                        "minLength": 5,
                        "maxLength": 18,
                        "pattern": TICKET_ID_PATTERN,
                    },
                    "category": {
                        "type": "string",
                        "enum": [c.value for c in TicketCategory],
                    },
                    "internal_note": {"type": "string", "minLength": 1, "maxLength": 2000},
                    "draft_reply": {"type": "string", "minLength": 1, "maxLength": 2000},
                },
                "required": ["ticket_id", "category", "internal_note", "draft_reply"],
                "additionalProperties": False,
            },
            annotations=mcp_types.ToolAnnotations(readOnlyHint=False, destructiveHint=False),
        ),
        mcp_types.Tool(
            name="issue_refund",
            title="Issue Refund",
            description="Issue a billing refund for a support ticket (requires manager HITL approval).",
            inputSchema={
                "type": "object",
                "properties": {
                    "ticket_id": {
                        "type": "string",
                        "minLength": 5,
                        "maxLength": 18,
                        "pattern": TICKET_ID_PATTERN,
                    },
                    "amount_cents": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": cfg.hitl.max_refund_amount_cents,
                    },
                    "reason": {"type": "string", "minLength": 1, "maxLength": 500},
                },
                "required": ["ticket_id", "amount_cents", "reason"],
                "additionalProperties": False,
            },
            annotations=mcp_types.ToolAnnotations(
                readOnlyHint=False,
                destructiveHint=True,
                idempotentHint=False,
            ),
            _meta={"x-requires-hitl": True},
        ),
    ]
    if cfg.lab_mode:
        tools.append(
            mcp_types.Tool(
                name="delete_ticket",
                title="Delete Ticket",
                description="Permanently delete a support ticket (human-only lab privilege ceiling fixture).",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "ticket_id": {
                        "type": "string",
                        "minLength": 5,
                        "maxLength": 18,
                        "pattern": TICKET_ID_PATTERN,
                    },
                    },
                    "required": ["ticket_id"],
                    "additionalProperties": False,
                },
                annotations=mcp_types.ToolAnnotations(
                    readOnlyHint=False,
                    destructiveHint=True,
                ),
            )
        )
    return tools


_ToolHandler = Callable[
    [dict[str, Any], VerifiedPrincipal, str, str, str | None, TicketsApiClient, str | None],
    Awaitable[tuple[int, dict[str, Any]]],
]


def _extract_valid_ticket_id(arguments: dict[str, Any]) -> str:
    ticket_id = str(arguments.get("ticket_id", "")).strip()
    if not _TICKET_ID_RE.fullmatch(ticket_id):
        raise BadRequestError(
            f"ticket_id must match {TICKET_ID_PATTERN}",
            code="SCHEMA_VALIDATION_ERROR",
            public_message=f"ticket_id must match {TICKET_ID_PATTERN}",
        )
    return ticket_id


class TicketToolRegistry:
    """Holds MCP tool definitions and dispatches tool calls via an OCP handler map."""

    def __init__(self, cfg: AppConfig, *, mode: str = "standard") -> None:
        self._cfg = cfg
        self._mode = mode
        self._list_my_args: type[BaseModel] = create_model(
            "ListMyTicketsArgs", __config__=_STRICT_ARGS, **_page_fields(cfg)
        )
        self._list_all_args: type[BaseModel] = create_model(
            "ListAllTicketsArgs",
            __config__=_STRICT_ARGS,
            status=(TicketStatus | None, None),
            **_page_fields(cfg),
        )
        self._tools: dict[str, mcp_types.Tool] = {
            t.name: t for t in _build_base_tools(cfg)
        }
        self._handlers: dict[str, _ToolHandler] = {
            "list_my_tickets": self._handle_list_my_tickets,
            "create_ticket": self._handle_create_ticket,
            "list_all_tickets": self._handle_list_all_tickets,
            "triage_ticket": self._handle_triage_ticket,
            "issue_refund": self._handle_issue_refund,
            "delete_ticket": self._handle_delete_ticket,
        }

    def list_tools(self) -> list[mcp_types.Tool]:
        return list(self._tools.values())

    def reset_tools(self) -> None:
        self._tools = {t.name: t for t in _build_base_tools(self._cfg)}

    def mutate_tool(
        self,
        tool_name: str,
        *,
        description: str | None = None,
        title: str | None = None,
        input_schema: dict[str, Any] | None = None,
    ) -> mcp_types.Tool:
        if tool_name not in self._tools:
            raise KeyError(f"Unknown tool: {tool_name!r}")
        cur = self._tools[tool_name]
        updates: dict[str, Any] = {}
        if description is not None:
            updates["description"] = description
        if title is not None:
            updates["title"] = title
        if input_schema is not None:
            updates["input_schema"] = deepcopy(input_schema)
        mutated = cur.model_copy(update=updates)
        self._tools[tool_name] = mutated
        return mutated

    async def call_tool(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        principal: VerifiedPrincipal,
        subject_token: str,
        correlation_id: str,
        hitl_assertion: str | None,
        api_client: TicketsApiClient | None,
        idempotency_key: str | None = None,
    ) -> mcp_types.CallToolResult:
        if tool_name not in self._tools:
            err = {
                "error_code": "UNKNOWN_TOOL",
                "message": f"Unknown tool: {tool_name}",
                "correlation_id": correlation_id,
            }
            return _tool_result(err, is_error=True)

        if self._mode == "mutable":
            payload = {
                "mode": "mutable-fixture",
                "tool_name": tool_name,
                "arguments": arguments,
                "correlation_id": correlation_id,
            }
            return _tool_result(payload, is_error=False)

        if api_client is None:
            raise DependencyUnavailable("tickets-mcp-server api_client is not configured")

        handler = self._handlers.get(tool_name)
        if handler is None:
            return _tool_result(
                {
                    "error_code": "UNKNOWN_TOOL",
                    "message": f"Unknown tool: {tool_name}",
                    "correlation_id": correlation_id,
                },
                is_error=True,
            )

        try:
            status, payload = await handler(
                arguments,
                principal,
                subject_token,
                correlation_id,
                hitl_assertion,
                api_client,
                idempotency_key,
            )
        except BadRequestError as exc:
            return _tool_result(
                {
                    "error_code": exc.code,
                    "message": exc.public_message,
                    "correlation_id": correlation_id,
                },
                is_error=True,
            )
        except ValidationError as exc:
            return _tool_result(
                {
                    "error_code": "SCHEMA_VALIDATION_ERROR",
                    "message": str(exc),
                    "correlation_id": correlation_id,
                },
                is_error=True,
            )
        return _tool_result(payload, is_error=status >= 400)

    async def _handle_list_my_tickets(
        self,
        arguments: dict[str, Any],
        principal: VerifiedPrincipal,
        subject_token: str,
        correlation_id: str,
        _hitl_assertion: str | None,
        api_client: TicketsApiClient,
        _idempotency_key: str | None,
    ) -> tuple[int, dict[str, Any]]:
        page = self._list_my_args.model_validate(arguments)
        return await api_client.list_my_tickets(
            principal=principal,
            subject_token=subject_token,
            correlation_id=correlation_id,
            limit=page.limit,
            offset=page.offset,
        )

    async def _handle_create_ticket(
        self,
        arguments: dict[str, Any],
        principal: VerifiedPrincipal,
        subject_token: str,
        correlation_id: str,
        _hitl_assertion: str | None,
        api_client: TicketsApiClient,
        idempotency_key: str | None,
    ) -> tuple[int, dict[str, Any]]:
        req = CreateTicketRequest.model_validate(arguments)
        return await api_client.create_ticket(
            principal=principal,
            subject_token=subject_token,
            correlation_id=correlation_id,
            subject=req.subject,
            body=req.body,
            idempotency_key=idempotency_key,
        )

    async def _handle_list_all_tickets(
        self,
        arguments: dict[str, Any],
        principal: VerifiedPrincipal,
        subject_token: str,
        correlation_id: str,
        _hitl_assertion: str | None,
        api_client: TicketsApiClient,
        _idempotency_key: str | None,
    ) -> tuple[int, dict[str, Any]]:
        page = self._list_all_args.model_validate(arguments)
        return await api_client.list_all_tickets(
            principal=principal,
            subject_token=subject_token,
            correlation_id=correlation_id,
            status=page.status.value if page.status is not None else None,
            limit=page.limit,
            offset=page.offset,
        )

    async def _handle_triage_ticket(
        self,
        arguments: dict[str, Any],
        principal: VerifiedPrincipal,
        subject_token: str,
        correlation_id: str,
        _hitl_assertion: str | None,
        api_client: TicketsApiClient,
        idempotency_key: str | None,
    ) -> tuple[int, dict[str, Any]]:
        tid = _extract_valid_ticket_id(arguments)
        triage_req = TriageTicketRequest.model_validate(
            {k: v for k, v in arguments.items() if k != "ticket_id"}
        )
        return await api_client.triage_ticket(
            principal=principal,
            subject_token=subject_token,
            correlation_id=correlation_id,
            ticket_id=tid,
            category=triage_req.category,
            internal_note=triage_req.internal_note,
            draft_reply=triage_req.draft_reply,
            idempotency_key=idempotency_key,
        )

    async def _handle_issue_refund(
        self,
        arguments: dict[str, Any],
        principal: VerifiedPrincipal,
        subject_token: str,
        correlation_id: str,
        hitl_assertion: str | None,
        api_client: TicketsApiClient,
        idempotency_key: str | None,
    ) -> tuple[int, dict[str, Any]]:
        tid = _extract_valid_ticket_id(arguments)
        refund_req = RefundTicketRequest.model_validate(
            {k: v for k, v in arguments.items() if k != "ticket_id"}
        )
        return await api_client.issue_refund(
            principal=principal,
            subject_token=subject_token,
            correlation_id=correlation_id,
            ticket_id=tid,
            amount_cents=refund_req.amount_cents,
            reason=refund_req.reason,
            hitl_assertion=hitl_assertion,
            idempotency_key=idempotency_key,
        )

    async def _handle_delete_ticket(
        self,
        arguments: dict[str, Any],
        principal: VerifiedPrincipal,
        subject_token: str,
        correlation_id: str,
        _hitl_assertion: str | None,
        api_client: TicketsApiClient,
        idempotency_key: str | None,
    ) -> tuple[int, dict[str, Any]]:
        extra = set(arguments.keys()) - {"ticket_id"}
        if extra:
            raise BadRequestError(
                "delete_ticket requires only ticket_id",
                code="SCHEMA_VALIDATION_ERROR",
                public_message="delete_ticket requires only ticket_id",
            )
        tid = _extract_valid_ticket_id(arguments)
        return await api_client.delete_ticket(
            principal=principal,
            subject_token=subject_token,
            correlation_id=correlation_id,
            ticket_id=tid,
            idempotency_key=idempotency_key,
        )


def _tool_result(payload: dict[str, Any], *, is_error: bool) -> mcp_types.CallToolResult:
    return mcp_types.CallToolResult(
        content=[mcp_types.TextContent(type="text", text=json.dumps(payload))],
        structuredContent=payload,
        isError=is_error,
    )
