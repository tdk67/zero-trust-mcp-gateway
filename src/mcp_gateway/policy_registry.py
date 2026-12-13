"""Open-Closed PolicyRule pipeline implementing GatewayPolicyPort."""

from __future__ import annotations

from collections.abc import Sequence

from src.shared.ports import PolicyContext, PolicyRule
from src.shared.schemas import AuditDecision, PolicyDecision


class PolicyRegistry:
    """Evaluates ordered request and response PolicyRule lists, stopping on first denial."""

    def __init__(
        self,
        *,
        request_rules: Sequence[PolicyRule] = (),
        response_rules: Sequence[PolicyRule] = (),
    ) -> None:
        self._request_rules = tuple(request_rules)
        self._response_rules = tuple(response_rules)

    async def evaluate_request(self, ctx: PolicyContext) -> PolicyDecision:
        for rule in self._request_rules:
            decision = await rule.evaluate(ctx)
            if decision is not None and not decision.allowed:
                return decision
        return PolicyDecision(
            allowed=True,
            decision=AuditDecision.ALLOW,
            reason_code="ALLOW",
        )

    async def evaluate_response(self, ctx: PolicyContext) -> PolicyDecision:
        for rule in self._response_rules:
            decision = await rule.evaluate(ctx)
            if decision is not None and not decision.allowed:
                return decision
        return PolicyDecision(
            allowed=True,
            decision=AuditDecision.ALLOW,
            reason_code="ALLOW",
        )
