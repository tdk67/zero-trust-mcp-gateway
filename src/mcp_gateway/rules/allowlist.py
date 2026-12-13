"""AllowlistRule rejecting unapproved upstream MCP servers before opening sockets."""

from __future__ import annotations

from src.shared.config import AppConfig
from src.shared.ports import PolicyContext
from src.shared.schemas import AuditDecision, PolicyDecision


class AllowlistRule:
    """Rejects requests targeting servers outside cfg.active_servers() allowlist."""

    name = "allowlist"

    def __init__(self, cfg: AppConfig) -> None:
        self._cfg = cfg

    async def evaluate(self, ctx: PolicyContext) -> PolicyDecision | None:
        scfg = self._cfg.active_servers().get(ctx.server_id)
        if scfg is None or not scfg.allowlisted:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="UNAPPROVED_SERVER",
                http_status=403,
                message=f"MCP server {ctx.server_id!r} is not allowlisted.",
                details={"server_id": ctx.server_id},
            )
        return None
