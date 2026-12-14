"""Agent orchestration executing Hop 1 exchange (Agent_Handoff_Token -> Token_A)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Protocol, runtime_checkable

from src.ai_agent.adapters.adversarial import AdversarialAgentAdapter
from src.ai_agent.adapters.deterministic import DeterministicAgentAdapter
from src.shared.audit_client import build_token_summary
from src.shared.config import AppConfig, ConfidentialOidcClientConfig
from src.shared.errors import BadRequestError
from src.shared.ports import ClockPort, IdentityProviderPort, LLMPort
from src.shared.schemas import (
    AgentMode,
    RequestedTokenType,
    ToolDescriptor,
    VerifiedPrincipal,
)
from src.shared.token_cache import TokenExchangeCache


@runtime_checkable
class GatewayClientPort(Protocol):
    """Minimal MCP gateway client interface for ai-agent orchestrator."""

    async def list_tools(
        self, token_a: str, correlation_id: str
    ) -> list[ToolDescriptor]: ...

    async def call_tool(
        self,
        token_a: str,
        correlation_id: str,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> dict[str, Any]: ...


class AgentOrchestrator:
    """Coordinates Hop 1 exchange, MCP tool discovery, and LLMPort turn execution."""

    def __init__(
        self,
        *,
        cfg: AppConfig,
        idp: IdentityProviderPort,
        mcp_client: GatewayClientPort,
        token_cache: TokenExchangeCache,
        clock: ClockPort,
        adapters: Mapping[AgentMode, LLMPort] | None = None,
    ) -> None:
        self._cfg = cfg
        self._idp = idp
        self._mcp = mcp_client
        self._cache = token_cache
        self._clock = clock
        self._adapters: dict[AgentMode, LLMPort] = (
            dict(adapters)
            if adapters is not None
            else {
                AgentMode.DETERMINISTIC: DeterministicAgentAdapter(),
                AgentMode.ADVERSARIAL: AdversarialAgentAdapter(),
            }
        )

    def _baseline_gateway_scope(self, principal: VerifiedPrincipal) -> str:
        agent_cid = self._cfg.oidc.client_ids.ai_agent
        gw_cid = self._cfg.oidc.client_ids.mcp_gateway
        agent_cfg = self._cfg.oidc.clients[agent_cid]
        if not isinstance(agent_cfg, ConfidentialOidcClientConfig):
            raise RuntimeError(f"Expected confidential client config for {agent_cid!r}")
        allowed_by_client = {
            s for s in agent_cfg.optional_scopes if not s.startswith("aud-")
        }
        granted = sorted(principal.effective_permissions & allowed_by_client)
        parts = [f"aud-{gw_cid}", *granted]
        return " ".join(parts)

    async def exchange_hop1(
        self,
        *,
        principal: VerifiedPrincipal,
        subject_token: str,
    ) -> str:
        gw_cid = self._cfg.oidc.client_ids.mcp_gateway
        scope = self._baseline_gateway_scope(principal)
        exchanged = await self._cache.get_or_exchange(
            sub=principal.sub,
            sid=principal.sid,
            azp=principal.azp,
            audience=gw_cid,
            scope=scope,
            fetcher=lambda: self._idp.exchange_token(
                subject_token=subject_token,
                audience=gw_cid,
                scope=scope,
                requested_token_type=RequestedTokenType.REFRESH_TOKEN,
            ),
        )
        return exchanged.access_token

    async def run_chat(
        self,
        *,
        principal: VerifiedPrincipal,
        subject_token: str,
        prompt: str,
        mode: AgentMode,
        correlation_id: str,
    ) -> dict[str, Any]:
        adapter = self._adapters.get(mode)
        if adapter is None:
            raise BadRequestError(
                f"Agent mode {mode.value!r} is not enabled",
                code="UNSUPPORTED_AGENT_MODE",
                public_message=f"Agent mode {mode.value!r} is not available.",
            )

        gw_cid = self._cfg.oidc.client_ids.mcp_gateway
        token_a = await self.exchange_hop1(
            principal=principal, subject_token=subject_token
        )
        token_a_principal = await self._idp.verify_access_token(
            token_a, expected_audience=gw_cid
        )
        tools = await self._mcp.list_tools(token_a, correlation_id)

        async def _call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
            return await self._mcp.call_tool(token_a, correlation_id, name, arguments)

        turn_out = await adapter.run_turn(
            prompt=prompt,
            principal_roles=sorted(token_a_principal.roles),
            tools=tools,
            call_tool=_call_tool,
        )
        return {
            "reply": turn_out.get("reply", ""),
            "tool_calls": turn_out.get("tool_calls", []),
            "tools_discovered": [t.name for t in tools],
            "correlation_id": correlation_id,
            "mode": mode.value,
            "token_a_summary": build_token_summary(token_a_principal).model_dump(mode="json"),
        }
