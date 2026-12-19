"""Bearer-token forwarding from web-bff to internal services (APISIX, ai-agent, mcp-gateway)."""

from __future__ import annotations

from typing import Any

import httpx
from fastapi import Request
from fastapi.responses import JSONResponse, Response

from src.shared.errors import BadRequestError, DependencyUnavailable


async def forward_json(
    http: httpx.AsyncClient,
    *,
    method: str,
    url: str,
    bearer_token: str,
    correlation_id: str,
    unavailable_code: str,
    unavailable_message: str,
    json_body: Any = None,
    query_params: dict[str, str] | None = None,
    idempotency_key: str | None = None,
) -> tuple[int, Any]:
    """Send one request with the exchanged token; return ``(status, parsed JSON or None)``."""
    headers = {
        "Authorization": f"Bearer {bearer_token}",
        "X-Correlation-Id": correlation_id,
    }
    if idempotency_key:
        headers["Idempotency-Key"] = idempotency_key
    try:
        resp = await http.request(
            method,
            url,
            headers=headers,
            json=json_body,
            params=query_params,
        )
    except httpx.HTTPError as exc:
        raise DependencyUnavailable(
            f"{method} {url} failed: {type(exc).__name__}",
            code=unavailable_code,
            public_message=unavailable_message,
        ) from exc
    if resp.status_code == 204 or not resp.content:
        return resp.status_code, None
    try:
        return resp.status_code, resp.json()
    except ValueError as exc:
        raise DependencyUnavailable(
            f"{method} {url} returned non-JSON HTTP {resp.status_code}",
            code=unavailable_code,
            public_message=unavailable_message,
        ) from exc


def relay(status: int, body: Any, correlation_id: str) -> Response:
    """Relay an upstream status/body to the browser with the correlation id."""
    headers = {"X-Correlation-Id": correlation_id}
    if body is None:
        return Response(status_code=status, headers=headers)
    return JSONResponse(status_code=status, content=body, headers=headers)


async def read_json_body(request: Request) -> Any:
    try:
        return await request.json()
    except ValueError as exc:
        raise BadRequestError(
            "Malformed JSON request body",
            code="INVALID_JSON",
            public_message="Request body must be valid JSON.",
        ) from exc
