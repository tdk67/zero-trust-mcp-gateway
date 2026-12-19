"""UnattendedCeilingRule enforcing RFC 7662 liveness and per-action tool allowlist."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from urllib.parse import quote

import httpx

from src.shared.config import AppConfig
from src.shared.ports import (
    ClockPort,
    PolicyContext,
    SystemClock,
    TokenIntrospectionPort,
    UnattendedActionResolverPort,
)
from src.shared.schemas import AuditDecision, PolicyDecision
from src.shared.service_runtime import (
    INTERNAL_AUTH_HEADER,
    sign_internal_grant_action_request,
)

log = logging.getLogger(__name__)

ALWAYS_DENIED_UNATTENDED_TOOLS: frozenset[str] = frozenset({"create_ticket", "delete_ticket"})


def _bare_tool_name(tool_name: str) -> str:
    return tool_name.rsplit(".", 1)[-1]


class HttpUnattendedActionResolver:
    """Queries agent-scheduler's internal endpoint to resolve a grant's authorized action."""

    def __init__(
        self,
        *,
        base_url: str,
        timeout_seconds: float,
        auth_key_provider: Callable[[], Awaitable[bytes]],
        clock: ClockPort | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._auth_key_provider = auth_key_provider
        self._clock = clock if clock is not None else SystemClock()
        self._owns_client = client is None
        self._client = (
            client if client is not None else httpx.AsyncClient(timeout=timeout_seconds)
        )

    @classmethod
    def from_config(
        cls,
        cfg: AppConfig,
        *,
        auth_key_provider: Callable[[], Awaitable[bytes]],
        clock: ClockPort | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> HttpUnattendedActionResolver:
        sched = cfg.services.agent_scheduler
        return cls(
            base_url=f"http://{sched.host}:{sched.port}",
            timeout_seconds=float(cfg.timeouts.http_seconds),
            auth_key_provider=auth_key_provider,
            clock=clock,
            client=client,
        )

    async def resolve_action(
        self,
        *,
        grant_id: str,
        schedule_id: str | None,
        offline_sid: str,
    ) -> str | None:
        params: dict[str, str] = {"offline_sid": offline_sid}
        if schedule_id:
            params["schedule_id"] = schedule_id
        key = await self._auth_key_provider()
        sig = sign_internal_grant_action_request(
            key=key,
            grant_id=grant_id,
            offline_sid=offline_sid,
            schedule_id=schedule_id,
            timestamp=int(self._clock.now().timestamp()),
        )
        url = f"{self._base_url}/internal/v1/grants/{quote(grant_id, safe='')}/action"
        resp = await self._client.get(
            url,
            params=params,
            headers={INTERNAL_AUTH_HEADER: sig},
        )
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        body = resp.json()
        action = body.get("action") if isinstance(body, dict) else None
        return action if isinstance(action, str) and action else None

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()


class UnattendedCeilingRule:
    """Restricts unattended (agent-scheduler) tool calls to active grants and per-action allowlists.

    Interactive calls (``principal.azp != config.oidc.client_ids.agent_scheduler``) are
    passed through untouched. For unattended calls:
      1. RFC 7662 introspection must return ``active == True``; otherwise deny with
         ``GRANT_REVOKED`` (HTTP 401 when inactive, HTTP 503 fail-closed on error/timeout).
      2. ``create_ticket`` and ``delete_ticket`` (raw or namespaced) are always denied
         with ``UNATTENDED_TOOL_DENIED`` (HTTP 403).
      3. Resolve the grant's action server-side via ``UnattendedActionResolverPort`` (never
         trusting client-supplied ``_meta.action`` alone). Reject mismatches or unknown actions.
      4. Enforce the tool is in ``scheduler.actions[resolved_action].tool_allowlist``.
      5. ``issue_refund`` is allowed through only for actions whose allowlist contains it,
         so ``HitlRule`` governs it downstream.
    """

    name = "unattended_ceiling"

    def __init__(
        self,
        *,
        cfg: AppConfig,
        introspector: TokenIntrospectionPort | None,
        action_resolver: UnattendedActionResolverPort | None = None,
    ) -> None:
        self._unattended_azp = cfg.oidc.client_ids.agent_scheduler
        self._introspector = introspector
        self._action_resolver = action_resolver
        self._action_allowlists: dict[str, frozenset[str]] = {
            action_name: frozenset(_bare_tool_name(t) for t in action_cfg.tool_allowlist)
            for action_name, action_cfg in cfg.scheduler.actions.items()
        }
        allowed: set[str] = set()
        for tools in self._action_allowlists.values():
            allowed |= tools
        self._allowed_tools: frozenset[str] = frozenset(allowed)

    @property
    def allowed_tools(self) -> frozenset[str]:
        return self._allowed_tools

    @property
    def action_allowlists(self) -> dict[str, frozenset[str]]:
        return dict(self._action_allowlists)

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

        mcp_meta = ctx.metadata.get("mcp_meta") or {}
        grant_id = mcp_meta.get("grant_id") if isinstance(mcp_meta, dict) else None
        schedule_id = mcp_meta.get("schedule_id") if isinstance(mcp_meta, dict) else None
        claimed_action = mcp_meta.get("action") if isinstance(mcp_meta, dict) else None

        if self._action_resolver is None:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="UNATTENDED_TOOL_DENIED",
                http_status=503,
                message="Unattended action resolver is not configured; call denied.",
                details={"error": "action_resolver_unavailable"},
            )

        if not isinstance(grant_id, str) or not grant_id or not ctx.principal.sid:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="UNATTENDED_TOOL_DENIED",
                http_status=403,
                message="Unattended call is missing required grant_id or session binding.",
                details={"tool_name": bare},
            )

        try:
            resolved_action = await self._action_resolver.resolve_action(
                grant_id=grant_id,
                schedule_id=schedule_id if isinstance(schedule_id, str) else None,
                offline_sid=ctx.principal.sid,
            )
        except Exception as exc:
            log.warning("Unattended action resolution failed (fail-closed): %s", exc)
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="UNATTENDED_TOOL_DENIED",
                http_status=503,
                message="Could not resolve unattended grant action; call denied.",
                details={"error": "action_resolver_unavailable"},
            )

        if resolved_action is None or resolved_action not in self._action_allowlists:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="UNATTENDED_TOOL_DENIED",
                http_status=403,
                message="Unattended grant action is inactive or unknown.",
                details={"tool_name": bare, "grant_id": grant_id},
            )

        if isinstance(claimed_action, str) and claimed_action != resolved_action:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="UNATTENDED_TOOL_DENIED",
                http_status=403,
                message="Claimed unattended action does not match the authorized grant action.",
                details={
                    "tool_name": bare,
                    "claimed_action": claimed_action,
                    "resolved_action": resolved_action,
                },
            )

        if bare not in self._action_allowlists[resolved_action]:
            return PolicyDecision(
                allowed=False,
                decision=AuditDecision.DENY,
                reason_code="UNATTENDED_TOOL_DENIED",
                http_status=403,
                message=f"Tool {bare!r} is not allowlisted for action {resolved_action!r}.",
                details={"tool_name": bare, "action": resolved_action},
            )

        return None
