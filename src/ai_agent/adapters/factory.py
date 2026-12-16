"""Composition helpers building the LLMPort adapter set from config (ADR-8)."""

from __future__ import annotations

from collections.abc import Mapping

from src.ai_agent.adapters.adversarial import AdversarialAgentAdapter
from src.ai_agent.adapters.deterministic import DeterministicAgentAdapter
from src.ai_agent.adapters.live_llm import LiveLLMAdapter
from src.shared.config import AppConfig, LlmConfig, validate_required_env
from src.shared.ports import LLMPort
from src.shared.schemas import AgentMode


def resolve_llm_api_key(cfg: LlmConfig, env: Mapping[str, str]) -> str | None:
    """Return the provider API key from the env var named in config; fail fast if empty."""
    if cfg.api_key_env is None:
        return None
    return validate_required_env([cfg.api_key_env], env)[cfg.api_key_env]


def build_agent_adapters(cfg: AppConfig, env: Mapping[str, str]) -> dict[AgentMode, LLMPort]:
    """Deterministic + adversarial always; live LLM only when ``llm.live_enabled``."""
    adapters: dict[AgentMode, LLMPort] = {
        AgentMode.DETERMINISTIC: DeterministicAgentAdapter(),
        AgentMode.ADVERSARIAL: AdversarialAgentAdapter(),
    }
    if cfg.llm.live_enabled:
        adapters[AgentMode.LIVE_LLM] = LiveLLMAdapter(
            cfg=cfg.llm, api_key=resolve_llm_api_key(cfg.llm, env)
        )
    return adapters
