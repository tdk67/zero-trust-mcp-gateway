"""Typed authentication, authorization, and infrastructure availability errors."""

from __future__ import annotations

from typing import Any

from src.shared.schemas import ErrorEnvelope


class ServiceError(Exception):
    """Base error separating client-safe envelope fields from internal log context."""

    default_code: str = "SERVICE_ERROR"
    default_http_status: int = 500
    default_public_message: str = "Request could not be completed."

    def __init__(
        self,
        message: str | None = None,
        *,
        code: str | None = None,
        http_status: int | None = None,
        public_message: str | None = None,
        details: dict[str, Any] | None = None,
        log_context: dict[str, Any] | None = None,
    ) -> None:
        resolved_public = public_message if public_message is not None else self.default_public_message
        resolved_message = message if message is not None else resolved_public
        super().__init__(resolved_message)
        self.message = resolved_message
        self.public_message = resolved_public
        self.code = code or self.default_code
        self.http_status = http_status if http_status is not None else self.default_http_status
        self.details = dict(details) if details is not None else {}
        self.log_context = dict(log_context) if log_context is not None else {}

    def to_envelope(self, correlation_id: str) -> ErrorEnvelope:
        """Render this error into the canonical client-safe API ErrorEnvelope."""
        return ErrorEnvelope(
            error_code=self.code,
            message=self.public_message,
            correlation_id=correlation_id,
            details=self.details,
        )


class AuthError(ServiceError):
    """Base authentication and authorization error."""

    default_code = "AUTH_ERROR"
    default_http_status = 401
    default_public_message = "Authentication or authorization failed."


class DependencyUnavailable(ServiceError):
    """Base error for fail-closed infrastructure or upstream dependency failures (HTTP 503)."""

    default_code = "DEPENDENCY_UNAVAILABLE"
    default_http_status = 503
    default_public_message = "Required upstream dependency is unavailable."


class TokenInvalid(AuthError):
    """Malformed, expired, future-iat, untrusted-kid, or bad-signature JWT (HTTP 401)."""

    default_code = "INVALID_TOKEN"
    default_http_status = 401
    default_public_message = "Authentication token is invalid."


class AudienceMismatch(AuthError):
    """Token audience does not strictly match the expected resource server (HTTP 403)."""

    default_code = "AUDIENCE_MISMATCH"
    default_http_status = 403
    default_public_message = "Token audience does not match expected resource."


class EmailNotVerified(AuthError):
    """Token lacks email_verified == true (HTTP 403)."""

    default_code = "EMAIL_NOT_VERIFIED"
    default_http_status = 403
    default_public_message = "Email verification is required."


class TokenExchangeError(AuthError):
    """Keycloak rejected an RFC 8693 token exchange request (HTTP 403)."""

    default_code = "TOKEN_EXCHANGE_DENIED"
    default_http_status = 403
    default_public_message = "Token exchange was denied."


class IdpUnavailable(DependencyUnavailable):
    """Identity Provider (JWKS or token endpoint) is unreachable or returned invalid data (HTTP 503)."""

    default_code = "IDP_UNAVAILABLE"
    default_http_status = 503
    default_public_message = "Identity provider unavailable."


class SecretsUnavailable(DependencyUnavailable):
    """OpenBao is unreachable, uninitialized, revoked, or returned malformed data (HTTP 503)."""

    default_code = "SECRETS_UNAVAILABLE"
    default_http_status = 503
    default_public_message = "Secrets service unavailable."


class AuditUnavailable(DependencyUnavailable):
    """Audit database is unreachable or failed to persist/query events (HTTP 503)."""

    default_code = "AUDIT_UNAVAILABLE"
    default_http_status = 503
    default_public_message = "Audit logging unavailable."


class BadRequestError(ServiceError):
    """Client input failed semantic or query validation (HTTP 400)."""

    default_code = "BAD_REQUEST"
    default_http_status = 400
    default_public_message = "Invalid request."


class ForbiddenError(ServiceError):
    """Caller lacks required permission, role, or channel authorization (HTTP 403)."""

    default_code = "FORBIDDEN"
    default_http_status = 403
    default_public_message = "Access denied."


class NotFoundError(ServiceError):
    """Requested domain entity does not exist (HTTP 404)."""

    default_code = "NOT_FOUND"
    default_http_status = 404
    default_public_message = "Resource not found."


class ConflictError(ServiceError):
    """State transition or uniqueness invariant conflict (HTTP 409)."""

    default_code = "CONFLICT"
    default_http_status = 409
    default_public_message = "Resource state conflict."


class UnprocessableEntityError(ServiceError):
    """Domain invariant or idempotency payload mismatch (HTTP 422)."""

    default_code = "UNPROCESSABLE_ENTITY"
    default_http_status = 422
    default_public_message = "Request could not be processed."


class LLMTimeoutError(ServiceError):
    """Live LLM request exceeded timeout (HTTP 504)."""

    default_code = "LLM_TIMEOUT"
    default_http_status = 504
    default_public_message = "LLM request timed out."


class RateLimitExceededError(ServiceError):
    """Fixed-window request quota exceeded (HTTP 429)."""

    default_code = "RATE_LIMITED"
    default_http_status = 429
    default_public_message = "Rate limit exceeded."


def service_error_to_http(err: ServiceError, correlation_id: str) -> tuple[int, dict[str, Any]]:
    """Map any ServiceError consistently to a client-safe (http_status, json_body) pair."""
    return err.http_status, err.to_envelope(correlation_id).model_dump()


def service_error_headers(err: ServiceError, correlation_id: str) -> dict[str, str]:
    """Return client-safe response headers for a ServiceError (Retry-After on 429)."""
    headers = {"X-Correlation-Id": correlation_id}
    if isinstance(err, RateLimitExceededError):
        retry_after = err.details.get("retry_after_seconds")
        if isinstance(retry_after, int) and retry_after >= 0:
            headers["Retry-After"] = str(retry_after)
    return headers
