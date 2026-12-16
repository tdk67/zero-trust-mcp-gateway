"""Shared FastAPI runtime helpers: error handler, OpenBao bootstrap, HMAC cache, ASGI bearer extraction."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.types import Message, Receive, Scope, Send

from src.shared.audit_client import sanitize_correlation_id
from src.shared.config import AppConfig
from src.shared.errors import (
    ServiceError,
    TokenInvalid,
    service_error_headers,
    service_error_to_http,
)
from src.shared.openbao_client import OpenBaoClient
from src.shared.ports import ClockPort


def register_service_error_handler(app: FastAPI) -> None:
    """Register canonical ServiceError -> JSONResponse envelope handler with sanitized correlation ID."""

    @app.exception_handler(ServiceError)
    async def _handle_service_error(request: Request, exc: ServiceError) -> JSONResponse:
        state_corr = getattr(request.state, "correlation_id", None)
        corr_id = (
            state_corr
            if isinstance(state_corr, str) and state_corr
            else sanitize_correlation_id(request.headers.get("X-Correlation-Id"))
        )
        status, body = service_error_to_http(exc, corr_id)
        return JSONResponse(
            status_code=status,
            content=body,
            headers=service_error_headers(exc, corr_id),
        )


def asgi_header_value(scope: Scope, name: bytes) -> str | None:
    """Read a case-insensitive header value from an ASGI scope."""
    target = name.lower()
    for raw_k, raw_v in scope.get("headers", ()):
        if raw_k.lower() == target:
            return raw_v.decode("latin-1")
    return None


def extract_bearer_token(auth_header: str | None) -> str:
    """Strictly parse a Bearer token from an Authorization header or fail closed with 401."""
    if not auth_header or not auth_header.startswith("Bearer "):
        raise TokenInvalid("Missing Bearer authorization header")
    raw_token = auth_header.removeprefix("Bearer ").strip()
    if not raw_token:
        raise TokenInvalid("Empty Bearer authorization header")
    return raw_token


def build_healthz_response(
    *,
    ready: bool,
    openbao_client: OpenBaoClient | None = None,
    extra_ok: dict[str, str] | None = None,
) -> JSONResponse:
    """Return consistent fail-closed 503/200 readiness JSON for `/healthz`."""
    if not ready:
        return JSONResponse(status_code=503, content={"status": "starting"})
    if openbao_client is not None and not openbao_client.healthy:
        return JSONResponse(status_code=503, content={"status": "unhealthy"})
    payload: dict[str, str] = {"status": "ok"}
    if extra_ok:
        payload.update(extra_ok)
    return JSONResponse(status_code=200, content=payload)


async def startup_openbao_from_config(cfg: AppConfig, clock: ClockPort) -> OpenBaoClient:
    """Construct OpenBaoClient from config and complete single-use AppRole startup."""
    bao = OpenBaoClient.from_config(cfg, clock=clock)
    approle_path = Path(cfg.openbao.secrets_dir) / "approle.json"
    await bao.startup_from_file(approle_path, start_background_tasks=True)
    return bao


class LazyHmacKeyProvider:
    """Coroutine-safe single-fetch cache for the OpenBao audit HMAC key."""

    def __init__(self, bao_factory: Callable[[], OpenBaoClient]) -> None:
        self._bao_factory = bao_factory
        self._cached_key: bytes | None = None
        self._lock = asyncio.Lock()

    async def __call__(self) -> bytes:
        if self._cached_key is not None:
            return self._cached_key
        async with self._lock:
            if self._cached_key is None:
                self._cached_key = await self._bao_factory().get_audit_hmac_key()
            return self._cached_key


def make_openbao_secret_provider(
    bao: OpenBaoClient, client_id: str
) -> Callable[[], Awaitable[str]]:
    """Return an async callable fetching `client_id`'s OIDC secret from OpenBao KV."""

    async def _fetch() -> str:
        return await bao.get_client_secret(client_id)

    return _fetch


async def handle_stateless_mcp_request(
    session_manager: StreamableHTTPSessionManager,
    scope: Scope,
    receive: Receive,
    send: Send,
    *,
    corr_id: str,
    get_captured_error: Callable[[], ServiceError | None],
    unauthorized_challenge: str | None,
) -> None:
    """Run stateless MCP handle_request while surfacing raised ServiceErrors with proper HTTP status.

    ``unauthorized_challenge`` is the ``WWW-Authenticate`` value added to 401 responses
    (the gateway's RFC 9728 resource-metadata hint), or None for services without one.
    """
    buffered: list[Message] = []

    async def _capturing_send(message: Message) -> None:
        buffered.append(message)

    await session_manager.handle_request(scope, receive, _capturing_send)
    captured = get_captured_error()
    if captured is not None:
        status, body = service_error_to_http(captured, corr_id)
        headers = service_error_headers(captured, corr_id)
        if status == 401 and unauthorized_challenge is not None:
            headers["WWW-Authenticate"] = unauthorized_challenge
        resp = JSONResponse(status_code=status, content=body, headers=headers)
        await resp(scope, receive, send)
        return

    for msg in buffered:
        await send(msg)
