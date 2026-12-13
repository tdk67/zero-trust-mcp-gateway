"""SchemaValidationRule enforcing strict JSON Schema (additionalProperties: false)."""

from __future__ import annotations

import jsonschema

from src.shared.ports import PolicyContext
from src.shared.schemas import AuditDecision, PolicyDecision


class SchemaValidationRule:
    """Validates tool arguments against the upstream ToolDescriptor inputSchema."""

    name = "schema_validation"

    async def evaluate(self, ctx: PolicyContext) -> PolicyDecision | None:
        if ctx.method != "tools/call" or ctx.tool_name is None:
            return None
        if ctx.descriptor is None:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="UNKNOWN_TOOL",
                http_status=None,
                message=f"Tool {ctx.tool_name!r} not found on upstream server.",
                details={"tool_name": ctx.tool_name},
            )

        validator = jsonschema.Draft202012Validator(ctx.descriptor.input_schema)
        errors = sorted(validator.iter_errors(ctx.arguments), key=lambda e: list(e.path))
        if errors:
            first = errors[0]
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="SCHEMA_VALIDATION_ERROR",
                http_status=None,
                message=first.message,
                details={"tool_name": ctx.tool_name},
            )
        return None
