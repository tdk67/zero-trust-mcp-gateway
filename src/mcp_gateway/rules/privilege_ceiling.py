"""PrivilegeCeilingRule and dynamic role-filtered tools/list filter."""

from __future__ import annotations

from collections.abc import Sequence

from src.shared.config import AppConfig
from src.shared.ports import PolicyContext
from src.shared.schemas import (
    AuditDecision,
    PolicyDecision,
    ToolDescriptor,
    VerifiedPrincipal,
)


def _allowed_roles_for_scope(cfg: AppConfig, scope_name: str) -> set[str]:
    scfg = cfg.active_scopes().get(scope_name)
    return set(scfg.allowed_roles) if scfg is not None else set()


def filter_tools_for_principal(
    principal: VerifiedPrincipal,
    descriptors: Sequence[ToolDescriptor],
    cfg: AppConfig,
) -> list[ToolDescriptor]:
    """Filter upstream tools by privilege ceiling and caller roles/effective_permissions."""
    blocked = set(cfg.mcp_gateway.privilege_ceiling_blocked_tools)
    tool_scopes = cfg.mcp_gateway.tool_scopes
    hitl_tools = set(cfg.mcp_gateway.hitl_tools)
    visible: list[ToolDescriptor] = []

    for desc in descriptors:
        if desc.name in blocked:
            continue

        req_scope = tool_scopes.get(desc.name)
        if req_scope is None:
            continue

        if desc.name in hitl_tools:
            if principal.roles & _allowed_roles_for_scope(cfg, req_scope):
                updated_ann = dict(desc.annotations)
                updated_ann["x-requires-hitl"] = True
                visible.append(desc.model_copy(update={"annotations": updated_ann}))
            continue

        if req_scope in principal.effective_permissions:
            visible.append(desc)

    return visible


class PrivilegeCeilingRule:
    """Blocks privilege-ceiling tools and unauthorized scopes on tools/call."""

    name = "privilege_ceiling"

    def __init__(self, cfg: AppConfig) -> None:
        self._cfg = cfg
        self._blocked = set(cfg.mcp_gateway.privilege_ceiling_blocked_tools)
        self._tool_scopes = cfg.mcp_gateway.tool_scopes
        self._hitl_tools = set(cfg.mcp_gateway.hitl_tools)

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
        req_scope = self._tool_scopes.get(tool_name)
        if tool_name in self._blocked:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="PRIVILEGE_CEILING_DENIED",
                http_status=None,
                message=f"Tool {tool_name!r} is blocked by the agent privilege ceiling.",
                details={"tool_name": tool_name, "required_scope": req_scope or ""},
            )

        if req_scope is None:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="UNKNOWN_TOOL",
                http_status=None,
                message=f"Unknown tool {tool_name!r}.",
                details={"tool_name": tool_name},
            )

        if tool_name in self._hitl_tools:
            allowed_roles = _allowed_roles_for_scope(self._cfg, req_scope)
            if not (ctx.principal.roles & allowed_roles):
                return PolicyDecision(
                    allowed=False,
                    decision=AuditDecision.DENY,
                    reason_code="PRIVILEGE_CEILING_DENIED",
                    http_status=None,
                    message=f"Tool {tool_name!r} requires authorized human role.",
                    details={"tool_name": tool_name, "required_scope": req_scope},
                )
            if not ctx.metadata.get("hitl_approved"):
                return PolicyDecision(
                    allowed=False,
                    decision=AuditDecision.HITL_PENDING,
                    reason_code="HITL_REQUIRED",
                    http_status=None,
                    message=f"Explicit human-in-the-loop approval is required to run {tool_name}.",
                    details={"tool_name": tool_name, "required_scope": req_scope},
                )
            return None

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
