"""JwtAuthRule validating Token_A inside the gateway PolicyRule chain."""

from __future__ import annotations

from src.shared.errors import AudienceMismatch, EmailNotVerified, ServiceError
from src.shared.ports import ClockPort, IdentityProviderPort, PolicyContext
from src.shared.schemas import AuditDecision, PolicyDecision


class JwtAuthRule:
    """Enforces authenticated Token_A (aud='mcp-gateway', email_verified=True, unexpired)."""

    name = "jwt_auth"

    def __init__(
        self,
        *,
        expected_audience: str,
        idp: IdentityProviderPort | None = None,
        clock: ClockPort | None = None,
        leeway_seconds: int = 0,
    ) -> None:
        if not expected_audience.strip():
            raise ValueError("expected_audience must be non-empty")
        self._idp = idp
        self._clock = clock
        self._leeway = leeway_seconds
        self._expected_audience = expected_audience

    async def evaluate(self, ctx: PolicyContext) -> PolicyDecision | None:
        if ctx.principal is None:
            raw_token = ctx.metadata.get("bearer_token")
            if isinstance(raw_token, str) and raw_token and self._idp is not None:
                try:
                    ctx.principal = await self._idp.verify_access_token(
                        raw_token, expected_audience=self._expected_audience
                    )
                except (AudienceMismatch, EmailNotVerified) as exc:
                    return PolicyDecision(
                        allowed=False,
                        decision=AuditDecision.DENY,
                        reason_code=exc.code,
                        http_status=exc.http_status,
                        message=exc.public_message,
                        details=exc.details,
                    )
                except ServiceError as exc:
                    return PolicyDecision(
                        allowed=False,
                        decision=AuditDecision.DENY,
                        reason_code=exc.code,
                        http_status=exc.http_status,
                        message=exc.public_message,
                        details=exc.details,
                    )
            else:
                return PolicyDecision(
                    allowed=False,
                    decision=AuditDecision.DENY,
                    reason_code="INVALID_TOKEN",
                    http_status=401,
                    message="Authentication token is required.",
                )

        p = ctx.principal
        if p.aud != [self._expected_audience]:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="AUDIENCE_MISMATCH",
                http_status=403,
                message="Token audience does not match mcp-gateway.",
                details={"expected_audience": self._expected_audience},
            )
        if not p.email_verified:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="EMAIL_NOT_VERIFIED",
                http_status=403,
                message="Email verification is required.",
            )
        if self._clock is not None and (p.exp + self._leeway) <= self._clock.now().timestamp():
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="INVALID_TOKEN",
                http_status=401,
                message="Authentication token expired.",
            )
        return None
