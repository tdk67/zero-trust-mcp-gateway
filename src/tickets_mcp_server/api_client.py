"""Hop 3 token-exchange client calling tickets-api via Apache APISIX."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx

from src.shared.config import AppConfig
from src.shared.errors import DependencyUnavailable
from src.shared.ports import IdentityProviderPort
from src.shared.schemas import RequestedTokenType, TicketCategory, VerifiedPrincipal
from src.shared.token_cache import TokenExchangeCache


class TicketsApiClient:
    """Performs Hop 3 token exchange (Token_G -> Token_B) and proxies tool calls to APISIX."""

    def __init__(
        self,
        *,
        cfg: AppConfig,
        idp: IdentityProviderPort,
        token_cache: TokenExchangeCache,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._cfg = cfg
        self._idp = idp
        self._cache = token_cache
        self._base_url = f"http://{cfg.services.apisix.host}:{cfg.services.apisix.port}"
        self._audience = cfg.apisix.audience_client_id
        self._owns_client = http_client is None
        self._http = (
            http_client
            if http_client is not None
            else httpx.AsyncClient(
                base_url=self._base_url,
                timeout=float(cfg.timeouts.http_seconds),
            )
        )

    async def aclose(self) -> None:
        if self._owns_client:
            await self._http.aclose()

    async def _exchange_hop3(
        self,
        *,
        principal: VerifiedPrincipal,
        subject_token: str,
        op_scope: str,
    ) -> str:
        full_scope = f"aud-{self._audience} {op_scope}"
        exchanged = await self._cache.get_or_exchange(
            sub=principal.sub,
            sid=principal.sid,
            azp=principal.azp,
            audience=self._audience,
            scope=full_scope,
            fetcher=lambda: self._idp.exchange_token(
                subject_token=subject_token,
                audience=self._audience,
                scope=full_scope,
                requested_token_type=RequestedTokenType.ACCESS_TOKEN,
            ),
        )
        return exchanged.access_token

    async def _call_api(
        self,
        *,
        method: str,
        path: str,
        principal: VerifiedPrincipal,
        subject_token: str,
        op_scope: str,
        correlation_id: str,
        json_body: dict[str, Any] | None = None,
        params: dict[str, str] | None = None,
        hitl_assertion: str | None = None,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        token_b = await self._exchange_hop3(
            principal=principal,
            subject_token=subject_token,
            op_scope=op_scope,
        )
        headers: dict[str, str] = {
            "Authorization": f"Bearer {token_b}",
            "X-Correlation-Id": correlation_id,
        }
        if hitl_assertion:
            headers["X-HITL-Assertion"] = hitl_assertion
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key

        try:
            resp = await self._http.request(
                method,
                path,
                headers=headers,
                json=json_body,
                params=params,
            )
        except httpx.HTTPError as exc:
            raise DependencyUnavailable(
                f"tickets-api request failed: {exc}",
                code="API_UNAVAILABLE",
                public_message="Backend tickets API is unavailable.",
            ) from exc

        if resp.status_code == 204:
            return resp.status_code, {"deleted": True}
        if not resp.content:
            return resp.status_code, {
                "error_code": "UPSTREAM_EMPTY_RESPONSE",
                "message": f"Empty HTTP {resp.status_code} response from tickets-api.",
                "correlation_id": correlation_id,
            }
        try:
            data = resp.json()
        except ValueError:
            return resp.status_code, {
                "error_code": "UPSTREAM_NON_JSON",
                "message": f"Non-JSON HTTP {resp.status_code} response from tickets-api.",
                "correlation_id": correlation_id,
            }
        return resp.status_code, data if isinstance(data, dict) else {"data": data}

    async def list_my_tickets(
        self,
        *,
        principal: VerifiedPrincipal,
        subject_token: str,
        correlation_id: str,
        limit: int,
        offset: int,
    ) -> tuple[int, dict[str, Any]]:
        params: dict[str, str] = {"limit": str(limit), "offset": str(offset)}
        return await self._call_api(
            method="GET",
            path="/api/v1/tickets/mine",
            principal=principal,
            subject_token=subject_token,
            op_scope=self._cfg.mcp_gateway.tool_scopes["list_my_tickets"],
            correlation_id=correlation_id,
            params=params,
        )

    async def create_ticket(
        self,
        *,
        principal: VerifiedPrincipal,
        subject_token: str,
        correlation_id: str,
        subject: str,
        body: str,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        return await self._call_api(
            method="POST",
            path="/api/v1/tickets",
            principal=principal,
            subject_token=subject_token,
            op_scope=self._cfg.mcp_gateway.tool_scopes["create_ticket"],
            correlation_id=correlation_id,
            json_body={"subject": subject, "body": body},
            idempotency_key=idempotency_key,
        )

    async def list_all_tickets(
        self,
        *,
        principal: VerifiedPrincipal,
        subject_token: str,
        correlation_id: str,
        status: str | None = None,
        limit: int,
        offset: int,
    ) -> tuple[int, dict[str, Any]]:
        params: dict[str, str] = {"limit": str(limit), "offset": str(offset)}
        if status is not None:
            params["status"] = status
        return await self._call_api(
            method="GET",
            path="/api/v1/tickets",
            principal=principal,
            subject_token=subject_token,
            op_scope=self._cfg.mcp_gateway.tool_scopes["list_all_tickets"],
            correlation_id=correlation_id,
            params=params,
        )

    async def triage_ticket(
        self,
        *,
        principal: VerifiedPrincipal,
        subject_token: str,
        correlation_id: str,
        ticket_id: str,
        category: TicketCategory,
        internal_note: str,
        draft_reply: str,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        safe_id = quote(ticket_id, safe="")
        return await self._call_api(
            method="POST",
            path=f"/api/v1/tickets/{safe_id}/triage",
            principal=principal,
            subject_token=subject_token,
            op_scope=self._cfg.mcp_gateway.tool_scopes["triage_ticket"],
            correlation_id=correlation_id,
            json_body={
                "category": category.value,
                "internal_note": internal_note,
                "draft_reply": draft_reply,
            },
            idempotency_key=idempotency_key,
        )

    async def issue_refund(
        self,
        *,
        principal: VerifiedPrincipal,
        subject_token: str,
        correlation_id: str,
        ticket_id: str,
        amount_cents: int,
        reason: str,
        hitl_assertion: str | None = None,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        safe_id = quote(ticket_id, safe="")
        return await self._call_api(
            method="POST",
            path=f"/api/v1/tickets/{safe_id}/refund",
            principal=principal,
            subject_token=subject_token,
            op_scope=self._cfg.mcp_gateway.tool_scopes["issue_refund"],
            correlation_id=correlation_id,
            json_body={"amount_cents": amount_cents, "reason": reason},
            hitl_assertion=hitl_assertion,
            idempotency_key=idempotency_key,
        )

    async def delete_ticket(
        self,
        *,
        principal: VerifiedPrincipal,
        subject_token: str,
        correlation_id: str,
        ticket_id: str,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        safe_id = quote(ticket_id, safe="")
        return await self._call_api(
            method="DELETE",
            path=f"/api/v1/tickets/{safe_id}",
            principal=principal,
            subject_token=subject_token,
            op_scope=self._cfg.mcp_gateway.tool_scopes["delete_ticket"],
            correlation_id=correlation_id,
            idempotency_key=idempotency_key,
        )
