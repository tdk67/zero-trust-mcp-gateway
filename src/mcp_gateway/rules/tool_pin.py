"""ToolPinRule enforcing full-descriptor JCS SHA-256 pinning and non-DoS quarantine."""

from __future__ import annotations

from collections import Counter
from collections.abc import Awaitable, Callable, Sequence

from src.shared.config import AppConfig
from src.shared.jcs import compute_tool_pin_digest
from src.shared.ports import PolicyContext, ToolPinRepositoryPort
from src.shared.schemas import AuditDecision, PolicyDecision, ToolDescriptor, ToolPinStatus


class ToolPinRule:
    """Verifies upstream ToolDescriptor digests against authoritative ToolPinRepositoryPort."""

    name = "tool_pin"

    def __init__(self, *, cfg: AppConfig, pin_repo: ToolPinRepositoryPort) -> None:
        self._cfg = cfg
        self._pin_repo = pin_repo
        self._blocked = set(cfg.mcp_gateway.privilege_ceiling_blocked_tools)

    async def verify_descriptor(
        self, descriptor: ToolDescriptor
    ) -> tuple[bool, AuditDecision, str]:
        """Verify descriptor pin; quarantine on SHA-256 mutation and return (ok, decision, reason_code)."""
        observed_hash = compute_tool_pin_digest(descriptor)
        pin = await self._pin_repo.get_pin(descriptor.server_id, descriptor.name)
        if pin is None:
            return False, AuditDecision.DENY, "UNPINNED_TOOL"
        if pin.status == ToolPinStatus.QUARANTINED:
            return False, AuditDecision.RUG_PULL_BLOCKED, "RUG_PULL_BLOCKED"
        if pin.sha256_digest != observed_hash:
            await self._pin_repo.set_status(
                descriptor.server_id,
                descriptor.name,
                ToolPinStatus.QUARANTINED,
            )
            return False, AuditDecision.RUG_PULL_BLOCKED, "TOOL_SCHEMA_MUTATION"
        return True, AuditDecision.ALLOW, "PIN_OK"

    async def filter_and_audit_descriptors(
        self,
        descriptors: Sequence[ToolDescriptor],
        *,
        record_rejection: Callable[[ToolDescriptor, AuditDecision, str], Awaitable[None]],
    ) -> list[ToolDescriptor]:
        """Verify all descriptors cleanly, quarantining and omitting duplicates or mutations."""
        counts = Counter((d.server_id, d.name) for d in descriptors)
        handled_duplicates: set[tuple[str, str]] = set()
        verified: list[ToolDescriptor] = []
        for desc in descriptors:
            key = (desc.server_id, desc.name)
            if counts[key] > 1:
                if key not in handled_duplicates:
                    handled_duplicates.add(key)
                    pin = await self._pin_repo.get_pin(desc.server_id, desc.name)
                    if pin is not None:
                        await self._pin_repo.set_status(
                            desc.server_id, desc.name, ToolPinStatus.QUARANTINED
                        )
                        await record_rejection(
                            desc, AuditDecision.RUG_PULL_BLOCKED, "TOOL_SCHEMA_MUTATION"
                        )
                    else:
                        await record_rejection(desc, AuditDecision.DENY, "UNPINNED_TOOL")
                continue
            if not self._cfg.lab_mode and desc.name in self._blocked:
                verified.append(desc)
                continue
            ok, decision, reason = await self.verify_descriptor(desc)
            if not ok:
                await record_rejection(desc, decision, reason)
                continue
            verified.append(desc)
        return verified

    async def evaluate(self, ctx: PolicyContext) -> PolicyDecision | None:
        if ctx.method != "tools/call" or ctx.tool_name is None:
            return None
        if not self._cfg.lab_mode and ctx.tool_name in self._blocked:
            return None

        if ctx.descriptor is None:
            pin = await self._pin_repo.get_pin(ctx.server_id, ctx.tool_name)
            if pin is not None and pin.status == ToolPinStatus.QUARANTINED:
                return PolicyDecision(
                    allowed=False,
                    decision=AuditDecision.RUG_PULL_BLOCKED,
                    reason_code="RUG_PULL_BLOCKED",
                    http_status=None,
                    message=f"Tool {ctx.server_id}.{ctx.tool_name} is quarantined due to metadata mutation.",
                    details={"server_id": ctx.server_id, "tool_name": ctx.tool_name},
                )
            return None

        ok, decision, reason = await self.verify_descriptor(ctx.descriptor)
        if not ok:
            if decision == AuditDecision.RUG_PULL_BLOCKED:
                return PolicyDecision(
                    allowed=False,
                    decision=AuditDecision.RUG_PULL_BLOCKED,
                    reason_code="RUG_PULL_BLOCKED",
                    http_status=None,
                    message=(
                        f"Tool {ctx.server_id}.{ctx.tool_name} failed descriptor pin verification "
                        "and has been quarantined."
                    ),
                    details={
                        "server_id": ctx.server_id,
                        "tool_name": ctx.tool_name,
                        "detection_reason": reason,
                    },
                )
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="UNPINNED_TOOL",
                http_status=None,
                message=f"Tool {ctx.server_id}.{ctx.tool_name} has no authoritative pin.",
                details={"server_id": ctx.server_id, "tool_name": ctx.tool_name},
            )
        return None
