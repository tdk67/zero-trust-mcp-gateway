"""Telemetry API (`GET /api/v1/telemetry`) enforcing DESIGN §3.5 / ADR-9.

The route verifies the bearer token resolves to a ``VerifiedPrincipal`` whose
``aud`` contains ``mcp-gateway-telemetry``, whose ``azp`` is ``web-app``, and
whose ``effective_permissions`` include the configured telemetry scope. It returns
audit events of the active lab run without argument HMACs, scoped by RBAC
(``mcp_gateway.telemetry_see_all_roles`` see all rows; others only their own).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, Header, Query, Request, Response

from src.shared.audit_client import CORRELATION_ID_RE, sanitize_correlation_id
from src.shared.errors import ForbiddenError, ServiceError
from src.shared.ports import AuditRepositoryPort, IdentityProviderPort
from src.shared.schemas import AuditEventRecord
from src.shared.service_runtime import extract_bearer_token

if TYPE_CHECKING:
    from src.shared.schemas import VerifiedPrincipal

_PRIVATE_EVENT_FIELDS = frozenset({"args_hmac_sha256", "lab_run_id"})


def _public_event(event: AuditEventRecord) -> dict[str, Any]:
    """Audit event for the Inspector: decision trail + token_summary, no argument HMACs."""
    return event.model_dump(mode="json", exclude=set(_PRIVATE_EVENT_FIELDS))


class TelemetryService:
    """Authoritative telemetry authorization + query orchestration (API -> Service)."""

    def __init__(
        self,
        *,
        idp: IdentityProviderPort,
        audit: AuditRepositoryPort,
        telemetry_audience: str,
        web_app_azp: str,
        see_all_roles: frozenset[str],
        host_scope: str,
    ) -> None:
        self._idp = idp
        self._audit = audit
        self._telemetry_audience = telemetry_audience
        self._web_app_azp = web_app_azp
        self._see_all_roles = see_all_roles
        self._host_scope = host_scope

    async def _authorize(self, bearer_token: str) -> VerifiedPrincipal:
        """Verify token and enforce azp, aud, and audit:read permission."""
        principal = await self._idp.verify_access_token(
            bearer_token, expected_audience=self._telemetry_audience
        )
        if self._telemetry_audience not in principal.aud:
            raise ForbiddenError(
                f"Telemetry requires aud containing '{self._telemetry_audience}'",
                code="TELEMETRY_AUDIENCE_MISMATCH",
                public_message="Token audience does not grant telemetry access.",
                details={"expected_audience": self._telemetry_audience},
            )
        if principal.azp != self._web_app_azp:
            raise ForbiddenError(
                f"Telemetry requires azp == '{self._web_app_azp}', got '{principal.azp}'",
                code="TELEMETRY_AZP_MISMATCH",
                public_message="Only web-app tokens may access telemetry.",
                details={"expected_azp": self._web_app_azp, "actual_azp": principal.azp},
            )
        if self._host_scope not in principal.effective_permissions:
            raise ForbiddenError(
                f"Subject lacks required scope '{self._host_scope}'",
                code="TELEMETRY_SCOPE_MISSING",
                public_message="Token lacks audit:read permission.",
                details={"required_scope": self._host_scope},
            )
        return principal

    async def list_events(
        self,
        *,
        bearer_token: str,
        correlation_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return non-secret audit events (with token_summary) in the caller's RBAC scope.

        When ``correlation_id`` is *explicitly* provided (non-None) it is passed as a
        query filter.  When ``None`` all events in the caller's RBAC scope are returned.
        """
        principal = await self._authorize(bearer_token)
        epoch = await self._audit.current_lab_run_id()

        # Staff (agents + managers) see ALL events; customers see only their own.
        is_staff = bool(set(principal.roles) & self._see_all_roles)
        human_sub: str | None = None if is_staff else principal.sub

        events = await self._audit.query_events(
            lab_run_id=epoch,
            correlation_id=correlation_id,
            human_sub=human_sub,
        )
        return [_public_event(e) for e in events]


def build_telemetry_router(
    *,
    get_service: Callable[[], TelemetryService | None],
) -> APIRouter:
    """Build ``GET /api/v1/telemetry`` delegating authZ + query to TelemetryService."""
    router = APIRouter()

    def _require_service() -> TelemetryService:
        svc = get_service()
        if svc is None:
            raise ServiceError(
                "mcp-gateway telemetry service not initialized",
                code="DEPENDENCY_UNAVAILABLE",
                http_status=503,
                public_message="Telemetry service is not initialized.",
            )
        return svc

    @router.get("/api/v1/telemetry")
    async def get_telemetry(
        request: Request,
        response: Response,
        authorization: str | None = Header(default=None),
        x_correlation_id: str | None = Header(default=None),
        correlation_id: str | None = Query(default=None),
    ) -> dict[str, Any]:
        # The X-Correlation-Id header is used for request tracing (correlation_id on
        # request.state and response header).  It is NOT passed as a query filter.
        trace_corr = sanitize_correlation_id(x_correlation_id)
        request.state.correlation_id = trace_corr
        response.headers["X-Correlation-Id"] = trace_corr

        # The ?correlation_id= query parameter is an OPTIONAL filter.  When explicitly
        # provided it must match the expected format; when omitted we pass None (no filter).
        query_corr: str | None = None
        if correlation_id is not None:
            if CORRELATION_ID_RE.fullmatch(correlation_id) is None:
                raise ServiceError(
                    "Invalid correlation_id query parameter",
                    code="INVALID_CORRELATION_ID",
                    http_status=400,
                    public_message="correlation_id must match ^[A-Za-z0-9-]{1,128}$.",
                )
            query_corr = correlation_id

        token = extract_bearer_token(authorization)
        events = await _require_service().list_events(
            bearer_token=token,
            correlation_id=query_corr,
        )
        return {"events": events}

    return router
