"""Production MCP tool caller for agent-scheduler (offline refresh -> Token_A -> mcp-gateway)."""

from __future__ import annotations

from typing import Any

from src.agent_scheduler.grant_service import GrantService
from src.ai_agent.mcp_client import GatewayMcpClient
from src.shared.audit_client import sanitize_correlation_id
from src.shared.schemas import ToolDescriptor


class SchedulerMcpToolCaller:
    """Refreshes an offline delegation grant into Token_A in memory and calls mcp-gateway."""

    def __init__(
        self,
        *,
        grant_service: GrantService,
        gateway_client: GatewayMcpClient,
    ) -> None:
        self._grant_service = grant_service
        self._gateway_client = gateway_client

    async def list_tools(
        self,
        *,
        grant_id: str,
        correlation_id: str,
    ) -> list[ToolDescriptor]:
        refreshed = await self._grant_service.refresh_grant_token(grant_id)
        corr_id = sanitize_correlation_id(correlation_id)
        return await self._gateway_client.list_tools(refreshed.access_token, corr_id)

    async def call_tool(
        self,
        *,
        grant_id: str,
        correlation_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        meta: dict[str, Any],
    ) -> dict[str, Any]:
        refreshed = await self._grant_service.refresh_grant_token(grant_id)
        corr_id = sanitize_correlation_id(correlation_id)
        return await self._gateway_client.call_tool(
            refreshed.access_token,
            corr_id,
            tool_name,
            arguments,
            meta=meta,
        )

    async def aclose(self) -> None:
        await self._gateway_client.aclose()
