"""MCP Streamable HTTP client connecting ai-agent to mcp-gateway."""

from __future__ import annotations

import uuid
from typing import Any

import httpx

from src.shared.config import AppConfig
from src.shared.errors import DependencyUnavailable, ServiceError
from src.shared.mcp_session import StreamableHttpMcpClient
from src.shared.schemas import ToolDescriptor


class GatewayMcpClient:
    """Connects to mcp-gateway `/mcp` using Token_A with pooled keep-alive HTTP client."""

    def __init__(
        self,
        cfg: AppConfig,
        *,
        mcp_client: StreamableHttpMcpClient | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._cfg = cfg
        gw = cfg.services.mcp_gateway
        self._mcp_url = f"http://{gw.host}:{gw.port}/mcp"
        self._owns_client = mcp_client is None
        self._mcp = (
            mcp_client
            if mcp_client is not None
            else StreamableHttpMcpClient(
                timeout_seconds=float(cfg.timeouts.http_seconds),
                http_client=http_client,
            )
        )

    async def aclose(self) -> None:
        if self._owns_client:
            await self._mcp.aclose()

    async def list_tools(
        self, token_a: str, correlation_id: str
    ) -> list[ToolDescriptor]:
        headers = {
            "Authorization": f"Bearer {token_a}",
            "X-Correlation-Id": correlation_id,
        }
        try:
            return await self._mcp.list_tools(
                self._mcp_url,
                self._cfg.oidc.client_ids.mcp_gateway,
                headers,
                namespace_from_tool_name=True,
            )
        except ServiceError:
            raise
        except Exception as exc:
            raise DependencyUnavailable(
                f"Failed listing tools from mcp-gateway: {exc}",
                code="GATEWAY_UNAVAILABLE",
                public_message="MCP Gateway is unavailable.",
            ) from exc

    async def call_tool(
        self,
        token_a: str,
        correlation_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        idempotency_key: str | None = None,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        headers = {
            "Authorization": f"Bearer {token_a}",
            "X-Correlation-Id": correlation_id,
        }
        call_meta = dict(meta) if meta else {}
        if idempotency_key is not None:
            call_meta["idempotency_key"] = idempotency_key
        elif "idempotency_key" not in call_meta:
            call_meta["idempotency_key"] = str(uuid.uuid4())
        try:
            return await self._mcp.call_tool(
                self._mcp_url, tool_name, arguments, headers, meta=call_meta
            )
        except ServiceError:
            raise
        except Exception as exc:
            raise DependencyUnavailable(
                f"Failed calling tool {tool_name!r} on mcp-gateway: {exc}",
                code="GATEWAY_UNAVAILABLE",
                public_message="MCP Gateway is unavailable.",
            ) from exc
