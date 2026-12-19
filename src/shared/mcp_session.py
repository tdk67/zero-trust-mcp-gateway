"""Shared Streamable HTTP MCP client with connection pooling and descriptor conversion."""

from __future__ import annotations

import contextvars
from typing import Any

import httpx
import mcp.types as mcp_types
from mcp import ClientSession
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client

from src.shared.schemas import ToolDescriptor

_STANDARD_ANNOTATION_KEYS = frozenset(
    {"title", "readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"}
)

_REQUEST_HEADERS: contextvars.ContextVar[dict[str, str] | None] = contextvars.ContextVar(
    "mcp_session_request_headers", default=None
)


def inject_context_headers(request: Any) -> Any:
    """Inject per-task ContextVar headers onto a shared httpx/httpx2 AsyncClient request."""
    headers = _REQUEST_HEADERS.get()
    if headers:
        for k, v in headers.items():
            request.headers[k] = v
    return request


def mcp_tool_to_descriptor(server_id: str, tool: mcp_types.Tool) -> ToolDescriptor:
    """Convert an MCP SDK `Tool` into a canonical `ToolDescriptor`."""
    annotations: dict[str, Any] = {}
    if tool.annotations is not None:
        annotations.update(tool.annotations.model_dump(by_alias=True, exclude_none=True))
    if tool.meta:
        annotations.update(dict(tool.meta))
    return ToolDescriptor(
        server_id=server_id,
        name=tool.name,
        title=tool.title,
        description=tool.description or "",
        input_schema=dict(tool.input_schema),
        output_schema=dict(tool.output_schema) if tool.output_schema is not None else None,
        annotations=annotations,
    )


def descriptor_to_mcp_tool(descriptor: ToolDescriptor, *, namespaced: bool) -> mcp_types.Tool:
    """Convert internal `ToolDescriptor` back to MCP SDK `Tool` for `tools/list` output."""
    public_name = (
        f"{descriptor.server_id}.{descriptor.name}" if namespaced else descriptor.name
    )
    std_ann = {
        k: v for k, v in descriptor.annotations.items() if k in _STANDARD_ANNOTATION_KEYS
    }
    extra_meta = {
        k: v for k, v in descriptor.annotations.items() if k not in _STANDARD_ANNOTATION_KEYS
    }
    return mcp_types.Tool(
        name=public_name,
        title=descriptor.title,
        description=descriptor.description,
        inputSchema=descriptor.input_schema,
        outputSchema=descriptor.output_schema,
        annotations=mcp_types.ToolAnnotations.model_validate(std_ann) if std_ann else None,
        _meta=extra_meta or None,
    )


class StreamableHttpMcpClient:
    """Shared persistent-connection Streamable HTTP MCP client for gateway and agent."""

    def __init__(
        self,
        *,
        timeout_seconds: float,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._owns_client = http_client is None
        if http_client is not None:
            self._client: Any = http_client
        else:
            timeout_tuple = (
                timeout_seconds,
                max(timeout_seconds, 60.0),
                timeout_seconds,
                timeout_seconds,
            )
            self._client = create_mcp_http_client(
                timeout=timeout_tuple,  # type: ignore[arg-type]
                auth=inject_context_headers,  # type: ignore[arg-type]
            )

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def list_tools(
        self,
        url: str,
        server_id: str,
        headers: dict[str, str],
        *,
        namespace_from_tool_name: bool = False,
    ) -> list[ToolDescriptor]:
        token = _REQUEST_HEADERS.set(dict(headers))
        try:
            async with streamable_http_client(
                url, http_client=self._client, terminate_on_close=False
            ) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    res = await session.list_tools()
                    out: list[ToolDescriptor] = []
                    for tool in res.tools:
                        resolved_sid = (
                            tool.name.split(".", 1)[0]
                            if (namespace_from_tool_name and "." in tool.name)
                            else server_id
                        )
                        out.append(mcp_tool_to_descriptor(resolved_sid, tool))
                    return out
        finally:
            _REQUEST_HEADERS.reset(token)

    async def call_tool(
        self,
        url: str,
        tool_name: str,
        arguments: dict[str, Any],
        headers: dict[str, str],
        *,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        token = _REQUEST_HEADERS.set(dict(headers))
        try:
            async with streamable_http_client(
                url, http_client=self._client, terminate_on_close=False
            ) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    res = await session.call_tool(
                        tool_name,
                        arguments=arguments,
                        meta=meta,  # type: ignore[arg-type]
                    )
                    content_items = [
                        item.model_dump(by_alias=True, exclude_none=True)
                        for item in res.content
                    ]
                    return {
                        "content": content_items,
                        "structuredContent": res.structured_content,
                        "isError": bool(res.is_error),
                    }
        finally:
            _REQUEST_HEADERS.reset(token)
