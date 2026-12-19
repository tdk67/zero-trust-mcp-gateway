"""UnattendedCeilingRule enforcing RFC 7662 liveness and tool allowlist for agent-scheduler."""

from __future__ import annotations

import logging

from src.shared.config import AppConfig
from src.shared.ports import PolicyContext, TokenIntrospectionPort
from src.shared.schemas import AuditDecision, PolicyDecision

log = logging.getLogger(__name__)

ALWAYS_DENIED_UNATTENDED_TOOLS: frozenset[str] = frozenset({"create_ticket", "delete_ticket"})


def _bare_tool_name(tool_name: str) -> str:
    return tool_name.rsplit(".", 1)[-1]


class UnattendedCeilingRule:
    """Restricts unattended (agent-scheduler) tool calls to active grants and allowlisted tools.

    Interactive calls (``principal.azp != config.oidc.client_ids.agent_scheduler``) are
    passed through untouched. For unattended calls:
      1. RFC 7662 introspection must return ``active == True``; otherwise deny with
         ``GRANT_REVOKED`` (HTTP 401 when inactive, HTTP 503 fail-closed on error/timeout).
      2. ``create_ticket`` and ``delete_ticket`` (raw or namespaced) are always denied
         with ``UNATTENDED_TOOL_DENIED`` (HTTP 403).
      3. The tool must be in the union of ``scheduler.actions[*].tool_allowlist``;
         otherwise deny with ``UNATTENDED_TOOL_DENIED`` (HTTP 403).
      4. ``issue_refund`` is allowed through this rule solely so ``HitlRule`` governs
         it downstream.
    """

    name = "unattended_ceiling"

    def __init__(
        self,
        *,
        cfg: AppConfig,
        introspector: TokenIntrospectionPort | None,
    ) -> None:
        self._unattended_azp = cfg.oidc.client_ids.agent_scheduler
        self._introspector = introspector
        allowed: set[str] = set()
        for action_cfg in cfg.scheduler.actions.values():
            for tool in action_cfg.tool_allowlist:
                allowed.add(_bare_tool_name(tool))
        self._allowed_tools: frozenset[str] = frozenset(allowed)

    @property
    def allowed_tools(self) -> frozenset[str]:
        return self._allowed_tools

    async def evaluate(self, ctx: PolicyContext) -> PolicyDecision | None:
        if ctx.principal is None:
            return None
        if ctx.principal.azp != self._unattended_azp:
            return None
        if ctx.method != "tools/call" or ctx.tool_name is None:
            return None

        raw_token = ctx.metadata.get("bearer_token")
        if not isinstance(raw_token, str) or not raw_token:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="GRANT_REVOKED",
                http_status=401,
                message="Unattended delegation token is missing for introspection.",
                details={"active": False},
            )

        if self._introspector is None:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="GRANT_REVOKED",
                http_status=503,
                message="Token introspection is not configured; unattended call denied.",
                details={"error": "introspection_unavailable"},
            )

        try:
            result = await self._introspector.introspect_token(raw_token)
        except Exception as exc:
            log.warning("Unattended token introspection failed (fail-closed): %s", exc)
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="GRANT_REVOKED",
                http_status=503,
                message="Token introspection failed; unattended call denied.",
                details={"error": "introspection_unavailable"},
            )

        if not isinstance(result, dict) or result.get("active") is not True:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="GRANT_REVOKED",
                http_status=401,
                message="Unattended delegation grant is no longer active.",
                details={"active": False},
            )

        bare = _bare_tool_name(ctx.tool_name)
        if bare in ALWAYS_DENIED_UNATTENDED_TOOLS:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="UNATTENDED_TOOL_DENIED",
                http_status=403,
                message=f"Tool {bare!r} is forbidden in unattended runs.",
                details={"tool_name": bare},
            )

        if bare not in self._allowed_tools:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="UNATTENDED_TOOL_DENIED",
                http_status=403,
                message=f"Tool {bare!r} is not in the unattended action allowlist.",
                details={"tool_name": bare},
            )

        return None
