"""PrivilegeCeilingRule and dynamic role-filtered tools/list filter."""

from __future__ import annotations

from collections.abc import Sequence

from src.mcp_gateway.proxy import TOOL_SCOPE_MAP
from src.shared.config import AppConfig
from src.shared.ports import PolicyContext
from src.shared.schemas import (
    AuditDecision,
    PersonaRole,
    PolicyDecision,
    ToolDescriptor,
    VerifiedPrincipal,
)


def filter_tools_for_principal(
    principal: VerifiedPrincipal,
    descriptors: Sequence[ToolDescriptor],
    cfg: AppConfig,
) -> list[ToolDescriptor]:
    """Filter upstream tools by privilege ceiling and caller roles/effective_permissions."""
    blocked = set(cfg.mcp_gateway.privilege_ceiling_blocked_tools)
    visible: list[ToolDescriptor] = []

    for desc in descriptors:
        if desc.name in blocked:
            continue

        if desc.name == "issue_refund":
            if PersonaRole.SUPPORT_MANAGER.value in principal.roles:
                updated_ann = dict(desc.annotations)
                updated_ann["x-requires-hitl"] = True
                visible.append(desc.model_copy(update={"annotations": updated_ann}))
            continue

        req_scope = TOOL_SCOPE_MAP.get(desc.name)
        if req_scope is not None and req_scope in principal.effective_permissions:
            visible.append(desc)

    return visible


class PrivilegeCeilingRule:
    """Blocks privilege-ceiling tools and unauthorized scopes on tools/call."""

    name = "privilege_ceiling"

    def __init__(self, cfg: AppConfig) -> None:
        self._cfg = cfg
        self._blocked = set(cfg.mcp_gateway.privilege_ceiling_blocked_tools)

    async def evaluate(self, ctx: PolicyContext) -> PolicyDecision | None:
        if ctx.method != "tools/call" or ctx.tool_name is None:
            return None
        if ctx.principal is None:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="INVALID_TOKEN",
                http_status=401,
                message="Missing verified principal.",
            )

        tool_name = ctx.tool_name
        if tool_name in self._blocked:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="PRIVILEGE_CEILING_DENIED",
                http_status=None,
                message=f"Tool {tool_name!r} is blocked by the agent privilege ceiling.",
                details={"tool_name": tool_name, "required_scope": TOOL_SCOPE_MAP.get(tool_name, "")},
            )

        if tool_name == "issue_refund":
            if PersonaRole.SUPPORT_MANAGER.value not in ctx.principal.roles:
                return PolicyDecision(
                    allowed=False,
                    decision=AuditDecision.DENY,
                    reason_code="PRIVILEGE_CEILING_DENIED",
                    http_status=None,
                    message="Refunds require Support Manager role.",
                    details={"tool_name": tool_name, "required_scope": "tickets:refund"},
                )
            if not ctx.metadata.get("hitl_approved"):
                return PolicyDecision(
                    allowed=False,
                    decision=AuditDecision.HITL_PENDING,
                    reason_code="HITL_REQUIRED",
                    http_status=None,
                    message="Explicit human-in-the-loop approval is required to issue a refund.",
                    details={"tool_name": tool_name, "required_scope": "tickets:refund"},
                )
            return None

        req_scope = TOOL_SCOPE_MAP.get(tool_name)
        if req_scope is None:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="UNKNOWN_TOOL",
                http_status=None,
                message=f"Unknown tool {tool_name!r}.",
                details={"tool_name": tool_name},
            )

        if req_scope not in ctx.principal.effective_permissions:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="PRIVILEGE_CEILING_DENIED",
                http_status=None,
                message=f"Caller lacks effective permission {req_scope!r}.",
                details={"tool_name": tool_name, "required_scope": req_scope},
            )

        return None
