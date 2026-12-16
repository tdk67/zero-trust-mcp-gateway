"""web-bff browser hardening: CSRF origin/header checks and security headers (DESIGN §3.6)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from src.shared.audit_client import sanitize_correlation_id
from src.shared.config import SessionConfig
from src.shared.errors import ForbiddenError, service_error_headers, service_error_to_http

_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def csrf_violation(request: Request, cfg: SessionConfig) -> str | None:
    """Return why a state-changing request is not same-origin, or None when it is.

    Requires the custom header (browsers cannot set it cross-site without CORS, and
    web-bff answers no CORS preflight) plus an allowed ``Origin`` — or, when a
    browser omits ``Origin``, ``Sec-Fetch-Site: same-origin``.
    """
    if request.method in _SAFE_METHODS:
        return None
    if request.headers.get(cfg.csrf_header_name) != cfg.csrf_header_value:
        return f"missing or wrong {cfg.csrf_header_name} header"
    origin = request.headers.get("origin")
    if origin is not None:
        return None if origin in cfg.allowed_origins else "origin not allowed"
    if request.headers.get("sec-fetch-site") == "same-origin":
        return None
    return "no Origin and no Sec-Fetch-Site: same-origin"


def install_browser_security(app: FastAPI, cfg: SessionConfig) -> None:
    """Reject cross-site state changes (403) and add CSP/hardening headers to every response."""
    headers = {
        "Content-Security-Policy": cfg.content_security_policy,
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store",
    }

    @app.middleware("http")
    async def _browser_security(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        reason = csrf_violation(request, cfg)
        if reason is not None:
            corr_id = sanitize_correlation_id(request.headers.get("x-correlation-id"))
            err = ForbiddenError(
                f"CSRF check failed: {reason}",
                code="CSRF_REJECTED",
                public_message="Cross-site request rejected.",
            )
            status, body = service_error_to_http(err, corr_id)
            response: Response = JSONResponse(
                status_code=status, content=body, headers=service_error_headers(err, corr_id)
            )
        else:
            response = await call_next(request)
        for name, value in headers.items():
            response.headers[name] = value
        return response
