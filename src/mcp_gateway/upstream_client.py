"""HTTP upstream MCP adapter and namespacing helpers for mcp-gateway."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any

import jwt as pyjwt

from src.shared.audit_client import sanitize_meta_id
from src.shared.config import AppConfig
from src.shared.errors import (
    BadRequestError,
    DependencyUnavailable,
    ForbiddenError,
    ServiceError,
    TokenInvalid,
)
from src.shared.mcp_session import StreamableHttpMcpClient
from src.shared.schemas import TokenSummary, ToolDescriptor, TriggerType

_SAFE_META_ID_KEYS = ("idempotency_key", "grant_id", "schedule_id", "run_id", "action")
_VALID_TRIGGER_TYPES = frozenset(t.value for t in TriggerType)


def extract_safe_mcp_meta(raw_meta: Mapping[str, Any] | None) -> dict[str, Any]:
    """Keep only format-validated _meta propagation keys (never arbitrary user metadata)."""
    if not raw_meta:
        return {}
    out: dict[str, Any] = {}
    for key in _SAFE_META_ID_KEYS:
        val = sanitize_meta_id(raw_meta.get(key))
        if val is not None:
            out[key] = val
    raw_trigger = raw_meta.get("trigger_type")
    if isinstance(raw_trigger, str) and raw_trigger in _VALID_TRIGGER_TYPES:
        out["trigger_type"] = raw_trigger
    raw_window = raw_meta.get("approval_window_seconds")
    if isinstance(raw_window, int) and not isinstance(raw_window, bool):
        out["approval_window_seconds"] = raw_window
    raw_grant_exp = raw_meta.get("grant_expires_at")
    if isinstance(raw_grant_exp, int) and not isinstance(raw_grant_exp, bool):
        out["grant_expires_at"] = raw_grant_exp
    elif isinstance(raw_grant_exp, str) and raw_grant_exp.strip():
        try:
            parsed = datetime.fromisoformat(raw_grant_exp.replace("Z", "+00:00"))
        except ValueError:
            parsed = None
        if parsed is not None and parsed.tzinfo is not None:
            out["grant_expires_at"] = raw_grant_exp
    return out


def parse_namespaced_tool(
    raw_name: str, default_server_id: str | None = None
) -> tuple[str, str]:
    """Split `<server_id>.<tool_name>` or resolve bare tool name on a targeted server."""
    if "." in raw_name:
        server_id, tool_name = raw_name.split(".", 1)
        if not server_id or not tool_name or "." in tool_name:
            raise BadRequestError(
                f"Tool name {raw_name!r} has invalid <server_id>.<tool_name> format",
                code="INVALID_TOOL_NAME",
                public_message="Tool name must use <server_id>.<tool_name> format.",
            )
        if default_server_id is not None and server_id != default_server_id:
            raise ForbiddenError(
                f"Tool name {raw_name!r} targets server {server_id!r} on endpoint for {default_server_id!r}",
                code="SERVER_MISMATCH",
                public_message="Tool name does not match the targeted MCP server.",
            )
        return server_id, tool_name
    if default_server_id:
        return default_server_id, raw_name
    raise BadRequestError(
        f"Tool name {raw_name!r} must be namespaced as <server_id>.<tool_name>",
        code="INVALID_TOOL_NAME",
        public_message="Tool name must use <server_id>.<tool_name> format.",
    )


def extract_token_summary_from_jwt(token: str) -> TokenSummary | None:
    """Decode JWT claims unverified solely to extract audit TokenSummary metadata."""
    try:
        claims = pyjwt.decode(token, options={"verify_signature": False})
    except pyjwt.PyJWTError:
        return None
    aud_raw = claims.get("aud")
    if isinstance(aud_raw, str):
        aud_list = [aud_raw]
    elif isinstance(aud_raw, list):
        aud_list = [str(a) for a in aud_raw]
    else:
        aud_list = []
    azp = str(claims.get("azp", ""))
    exp_raw = claims.get("exp", 0)
    exp_int = (
        int(exp_raw)
        if isinstance(exp_raw, (int, float)) and not isinstance(exp_raw, bool)
        else 0
    )
    scope_str = str(claims.get("scope", ""))
    if not azp or not aud_list:
        return None
    return TokenSummary(azp=azp, aud=aud_list, scope=scope_str, exp=exp_int)


def require_token_summary_from_jwt(token: str) -> TokenSummary:
    """Decode JWT claims unverified and require mandatory azp and aud audit metadata."""
    summary = extract_token_summary_from_jwt(token)
    if summary is None:
        raise TokenInvalid(
            "Exchanged upstream JWT is missing required azp or aud claims",
            code="TOKEN_INVALID",
            public_message="Upstream exchanged token metadata is invalid.",
        )
    return summary


class HttpMcpUpstreamClient:
    """Production McpUpstreamPort adapter speaking Streamable HTTP with pooled keep-alive."""

    def __init__(
        self,
        cfg: AppConfig,
        *,
        mcp_client: StreamableHttpMcpClient | None = None,
    ) -> None:
        self._cfg = cfg
        self._owns_client = mcp_client is None
        self._mcp = (
            mcp_client
            if mcp_client is not None
            else StreamableHttpMcpClient(timeout_seconds=float(cfg.timeouts.http_seconds))
        )

    async def aclose(self) -> None:
        if self._owns_client:
            await self._mcp.aclose()

    def _server_url(self, server_id: str) -> str:
        servers = self._cfg.active_servers()
        scfg = servers.get(server_id)
        if scfg is None or not scfg.allowlisted:
            raise ForbiddenError(
                f"Upstream server {server_id!r} is not allowlisted",
                code="UNAPPROVED_SERVER",
                public_message=f"MCP server {server_id!r} is not allowlisted.",
            )
        return scfg.base_url

    async def list_tools(self, server_id: str, bearer_token: str) -> list[ToolDescriptor]:
        url = self._server_url(server_id)
        try:
            return await self._mcp.list_tools(
                url,
                server_id,
                {"Authorization": f"Bearer {bearer_token}"},
            )
        except ServiceError:
            raise
        except Exception as exc:
            raise DependencyUnavailable(
                f"Upstream MCP list_tools failed for {server_id!r}: {exc}",
                code="UPSTREAM_MCP_UNAVAILABLE",
                public_message=f"Upstream MCP server {server_id!r} is unavailable.",
            ) from exc

    async def call_tool(
        self,
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        bearer_token: str,
        correlation_id: str,
        hitl_assertion: str | None = None,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        url = self._server_url(server_id)
        headers: dict[str, str] = {
            "Authorization": f"Bearer {bearer_token}",
            "X-Correlation-Id": correlation_id,
        }
        if hitl_assertion:
            headers["X-HITL-Assertion"] = hitl_assertion

        try:
            return await self._mcp.call_tool(
                url, tool_name, arguments, headers, meta=meta
            )
        except ServiceError:
            raise
        except Exception as exc:
            raise DependencyUnavailable(
                f"Upstream MCP call_tool failed for {server_id!r}.{tool_name}: {exc}",
                code="UPSTREAM_MCP_UNAVAILABLE",
                public_message=f"Upstream MCP server {server_id!r} is unavailable.",
            ) from exc
