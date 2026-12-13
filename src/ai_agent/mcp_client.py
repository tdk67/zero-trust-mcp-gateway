"""MCP Streamable HTTP client connecting ai-agent to mcp-gateway."""

from __future__ import annotations

from typing import Any

from mcp import ClientSession
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client

from src.mcp_gateway.proxy import _mcp_tool_to_descriptor
from src.shared.config import AppConfig
from src.shared.errors import DependencyUnavailable, ServiceError
from src.shared.schemas import ToolDescriptor


class GatewayMcpClient:
    """Connects to mcp-gateway `/mcp` using Token_A (never bypassing the gateway)."""

    def __init__(self, cfg: AppConfig) -> None:
        self._cfg = cfg
        gw = cfg.services.mcp_gateway
        self._mcp_url = f"http://{gw.host}:{gw.port}/mcp"

    async def list_tools(
        self, token_a: str, correlation_id: str
    ) -> list[ToolDescriptor]:
        headers = {
            "Authorization": f"Bearer {token_a}",
            "X-Correlation-Id": correlation_id,
        }
        try:
            async with create_mcp_http_client(headers=headers) as http_client:
                async with streamable_http_client(
                    self._mcp_url, http_client=http_client, terminate_on_close=False
                ) as (read_stream, write_stream):
                    async with ClientSession(read_stream, write_stream) as session:
                        await session.initialize()
                        res = await session.list_tools()
                        descriptors: list[ToolDescriptor] = []
                        for tool in res.tools:
                            sid = tool.name.split(".", 1)[0] if "." in tool.name else "mcp-gateway"
                            descriptors.append(_mcp_tool_to_descriptor(sid, tool))
                        return descriptors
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
    ) -> dict[str, Any]:
        headers = {
            "Authorization": f"Bearer {token_a}",
            "X-Correlation-Id": correlation_id,
        }
        try:
            async with create_mcp_http_client(headers=headers) as http_client:
                async with streamable_http_client(
                    self._mcp_url, http_client=http_client, terminate_on_close=False
                ) as (read_stream, write_stream):
                    async with ClientSession(read_stream, write_stream) as session:
                        await session.initialize()
                        res = await session.call_tool(tool_name, arguments=arguments)
                        content_items = [
                            item.model_dump(by_alias=True, exclude_none=True)
                            for item in res.content
                        ]
                        return {
                            "content": content_items,
                            "structuredContent": res.structured_content,
                            "isError": bool(res.is_error),
                        }
        except ServiceError:
            raise
        except Exception as exc:
            raise DependencyUnavailable(
                f"Failed calling tool {tool_name!r} on mcp-gateway: {exc}",
                code="GATEWAY_UNAVAILABLE",
                public_message="MCP Gateway is unavailable.",
            ) from exc
