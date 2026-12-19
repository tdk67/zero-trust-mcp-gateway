"""Fail-fast typed configuration loader and environment validator (zero silent defaults)."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping, Sequence
from copy import deepcopy
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, create_model, model_validator

from src.shared.config_scheduler import (
    MAX_TICKET_JSON_BYTES,
    DecisionConfig,
    DecisionQuestionConfig,
    DecisionTemplateConfig,
    IdempotencyConfig,
    RefundsConfig,
    SchedulerActionConfig,
    SchedulerConfig,
    UnattendedRateLimitConfig,
    UnattendedWindowSecondsConfig,
)
from src.shared.config_validators import validate_core_invariants

__all__ = [
    "MAX_TICKET_JSON_BYTES",
    "DecisionConfig",
    "DecisionQuestionConfig",
    "DecisionTemplateConfig",
    "IdempotencyConfig",
    "RefundsConfig",
    "SchedulerActionConfig",
    "SchedulerConfig",
    "UnattendedRateLimitConfig",
    "UnattendedWindowSecondsConfig",
]

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
DEFAULT_CONFIG_PATH = ROOT_DIR / "config.json"

NonEmptyStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ServiceEndpoint(_StrictModel):
    host: NonEmptyStr
    port: int = Field(ge=1, le=65535)


class KeycloakServiceEndpoint(ServiceEndpoint):
    admin_realm: NonEmptyStr
    admin_client_id: NonEmptyStr
    admin_username: NonEmptyStr


class PostgresDatabasesConfig(_StrictModel):
    keycloak: NonEmptyStr
    tickets: NonEmptyStr
    gateway: NonEmptyStr
    audit: NonEmptyStr
    scheduler: NonEmptyStr


class PostgresServiceEndpoint(ServiceEndpoint):
    bootstrap_user: NonEmptyStr
    sslmode: Literal["disable", "allow", "prefer", "require", "verify-ca", "verify-full"]
    databases: PostgresDatabasesConfig


class ServicesConfig(_StrictModel):
    web_bff: ServiceEndpoint
    ai_agent: ServiceEndpoint
    agent_scheduler: ServiceEndpoint
    mcp_gateway: ServiceEndpoint
    tickets_mcp_server: ServiceEndpoint
    tickets_mcp_mutable: ServiceEndpoint
    tickets_api: ServiceEndpoint
    apisix: ServiceEndpoint
    keycloak: KeycloakServiceEndpoint
    openbao: ServiceEndpoint
    postgres: PostgresServiceEndpoint
    mailpit_smtp: ServiceEndpoint
    mailpit_http: ServiceEndpoint


class ConfidentialOidcClientConfig(_StrictModel):
    client_type: Literal["confidential"]
    access_token_lifespan_seconds: int = Field(ge=1, le=3600)
    standard_flow: bool
    consent_required: bool
    exchange_enabled: bool
    lab_only: bool
    redirect_uris: list[str]
    default_scopes: list[str]
    optional_scopes: list[str]
    lab_optional_scopes: list[str]
    offline_session_max_lifespan_seconds: int | None = Field(ge=60, le=604800)
    offline_session_idle_timeout_seconds: int | None = Field(ge=60, le=604800)


class OidcClientIdsConfig(_StrictModel):
    web_app: NonEmptyStr
    ai_agent: NonEmptyStr
    agent_scheduler: NonEmptyStr
    agent_scheduler_api: NonEmptyStr
    mcp_gateway: NonEmptyStr
    tickets_mcp_server: NonEmptyStr
    tickets_mcp_mutable: NonEmptyStr
    tickets_api: NonEmptyStr
    mcp_gateway_hitl: NonEmptyStr
    mcp_gateway_telemetry: NonEmptyStr
    lab_admin: NonEmptyStr


class BearerOnlyOidcClientConfig(_StrictModel):
    client_type: Literal["bearer_only"]
    lab_only: bool


OidcClientConfig = Annotated[
    ConfidentialOidcClientConfig | BearerOnlyOidcClientConfig,
    Field(discriminator="client_type"),
]


class OidcScopeConfig(_StrictModel):
    allowed_roles: list[NonEmptyStr]
    cacheable: bool
    lab_only: bool


class SeedUserConfig(_StrictModel):
    sub: NonEmptyStr
    email: NonEmptyStr
    role: NonEmptyStr
    lab_only: bool


class OidcConfig(_StrictModel):
    realm: NonEmptyStr
    issuer: NonEmptyStr
    front_url: NonEmptyStr
    internal_url: NonEmptyStr
    jwks_uri: NonEmptyStr
    token_endpoint: NonEmptyStr
    discovery_url: NonEmptyStr
    web_app_redirect_uri: NonEmptyStr
    smtp_from_email: NonEmptyStr
    claims_scope_name: NonEmptyStr
    realm_access_token_lifespan_seconds: int = Field(ge=1, le=3600)
    offline_session_max_lifespan_seconds: int = Field(ge=60, le=604800)
    offline_session_idle_timeout_seconds: int = Field(ge=60, le=604800)
    offline_role: NonEmptyStr
    offline_scope: NonEmptyStr
    offline_eligible_roles: list[NonEmptyStr] = Field(min_length=1)
    jwt_leeway_seconds: int = Field(ge=0, le=120)
    jwt_algorithms: list[NonEmptyStr] = Field(min_length=1)
    jwks_cache_ttl_seconds: int = Field(ge=1, le=3600)
    jwks_min_refresh_interval_seconds: int = Field(ge=1, le=300)
    roles: list[NonEmptyStr]
    lab_roles: list[NonEmptyStr]
    cache_safety_margin_seconds: int = Field(ge=0, le=120)
    token_cache_max_entries: int = Field(ge=16, le=100000)
    client_ids: OidcClientIdsConfig
    clients: dict[NonEmptyStr, OidcClientConfig]
    scopes: dict[NonEmptyStr, OidcScopeConfig]
    seed_users: dict[NonEmptyStr, SeedUserConfig]


class ApisixRouteConfig(_StrictModel):
    id: NonEmptyStr
    uri: NonEmptyStr
    methods: list[Literal["GET", "POST", "PUT", "PATCH", "DELETE"]]
    required_scopes: list[NonEmptyStr]
    any_of_scopes: list[NonEmptyStr]
    priority: int = 0
    lab_only: bool


class ApisixConfig(_StrictModel):
    router_http: Literal["radixtree_uri_with_parameter", "radixtree_uri", "radixtree_host_uri"]
    audience_client_id: NonEmptyStr
    routes: list[ApisixRouteConfig]


class McpServerConfig(_StrictModel):
    base_url: NonEmptyStr
    audience: NonEmptyStr
    allowlisted: bool
    lab_only: bool


class PiiPatternsConfig(_StrictModel):
    ssn_regex: NonEmptyStr
    email_regex: NonEmptyStr
    card_candidate_regex: NonEmptyStr


class McpGatewayConfig(_StrictModel):
    protocol_version: NonEmptyStr
    prm_resource_uri: NonEmptyStr
    prm_metadata_url: NonEmptyStr
    servers: dict[NonEmptyStr, McpServerConfig]
    tool_scopes: dict[NonEmptyStr, NonEmptyStr]
    hitl_tools: list[NonEmptyStr]
    discovery_scopes: list[NonEmptyStr] = Field(min_length=1)
    prm_excluded_scopes: list[NonEmptyStr]
    descriptor_cache_ttl_seconds: int = Field(ge=0, le=3600)
    tool_pins: dict[str, str]
    privilege_ceiling_blocked_tools: list[NonEmptyStr]
    pii_scan_fields: list[NonEmptyStr] = Field(min_length=1)
    pii_patterns: PiiPatternsConfig
    injection_marker_patterns: list[NonEmptyStr]
    max_response_bytes: int = Field(ge=1024, le=10485760)
    response_scan_timeout_seconds: float = Field(gt=0.0, le=30.0)
    response_scan_max_workers: int = Field(ge=1, le=32)
    telemetry_see_all_roles: list[NonEmptyStr]
    telemetry_scope: NonEmptyStr


class TicketsConfig(_StrictModel):
    max_page_size: int = Field(ge=1, le=1000)
    default_page_size: int = Field(ge=1, le=1000)


class HitlConfig(_StrictModel):
    assertion_issuer: NonEmptyStr
    approval_ttl_seconds: int = Field(ge=1, le=300)
    assertion_ttl_seconds: int = Field(ge=1, le=300)
    executing_timeout_seconds: int = Field(ge=1, le=300)
    unattended_window_seconds: UnattendedWindowSecondsConfig
    expiry_warning_seconds: int = Field(ge=1)
    decide_scope: NonEmptyStr
    transit_key_name: NonEmptyStr
    transit_key_type: Literal["ecdsa-p256", "ed25519"]
    require_distinct_approver: bool
    max_refund_amount_cents: int = Field(ge=1)


class RateLimitBucketConfig(_StrictModel):
    count: int = Field(ge=1)
    time_window_seconds: int = Field(ge=1)


class ApisixRateLimitConfig(RateLimitBucketConfig):
    group: NonEmptyStr


class RateLimitsConfig(_StrictModel):
    mcp_gateway: RateLimitBucketConfig
    apisix: ApisixRateLimitConfig


class SessionConfig(_StrictModel):
    idle_ttl_seconds: int = Field(ge=60)
    max_ttl_seconds: int = Field(ge=60)
    pkce_state_ttl_seconds: int = Field(ge=30, le=3600)
    max_pkce_states: int = Field(ge=10, le=100000)
    max_sessions: int = Field(ge=10, le=100000)
    hitl_token_max_age_seconds: int = Field(ge=10, le=300)
    telemetry_token_max_age_seconds: int = Field(ge=10, le=300)
    csrf_header_name: NonEmptyStr
    csrf_header_value: NonEmptyStr
    allowed_origins: list[NonEmptyStr] = Field(min_length=1)
    content_security_policy: NonEmptyStr
    cookie_secure: bool
    post_login_redirect_path: NonEmptyStr
    # FR-11 AC2: the audit feed must update within 2 s.
    inspector_poll_interval_ms: int = Field(ge=250, le=2000)


class OpenBaoDbRolesConfig(_StrictModel):
    tickets_api: NonEmptyStr
    gateway: NonEmptyStr
    audit_writer_gateway: NonEmptyStr
    audit_writer_tickets: NonEmptyStr
    audit_reader_inspector: NonEmptyStr
    scheduler: NonEmptyStr


class OpenBaoConfig(_StrictModel):
    url: NonEmptyStr
    secrets_dir: NonEmptyStr
    kv_mount: NonEmptyStr
    transit_mount: NonEmptyStr
    database_mount: NonEmptyStr
    approle_mount: NonEmptyStr
    audit_hmac_kv_path: NonEmptyStr
    scheduler_internal_auth_kv_path: NonEmptyStr
    keycloak_clients_kv_prefix: NonEmptyStr
    delegation_transit_key_name: NonEmptyStr
    delegation_transit_key_type: Literal["aes256-gcm96"]
    secret_id_wrap_ttl_seconds: int = Field(ge=10, le=300)
    approle_token_period_seconds: int = Field(ge=10, le=300)
    token_renew_fraction: float = Field(gt=0.0, lt=1.0)
    db_lease_rotate_fraction: float = Field(gt=0.0, lt=1.0)
    renew_retry_seconds: int = Field(ge=1, le=60)
    maintenance_min_interval_seconds: float = Field(gt=0.0, le=60.0)
    transit_key_cache_ttl_seconds: int = Field(ge=1, le=3600)
    db_default_ttl_seconds: int = Field(ge=10, le=300)
    db_max_ttl_seconds: int = Field(ge=10, le=300)
    db_pool_max_lifetime_seconds: int = Field(ge=10, le=300)
    db_pool_min_size: int = Field(ge=1, le=50)
    db_pool_max_size: int = Field(ge=1, le=100)
    db_pool_audit_max_size: int = Field(ge=1, le=50)
    db_pool_close_timeout_seconds: float = Field(gt=0.0, le=60.0)
    db_roles: OpenBaoDbRolesConfig


class TestingConfig(_StrictModel):
    mailpit_front_url: NonEmptyStr
    mailpit_http_seconds: float = Field(gt=0)
    mailpit_poll_attempts: int = Field(ge=1)
    mailpit_poll_interval_seconds: float = Field(gt=0)


class LlmConfig(_StrictModel):
    mode: Literal["deterministic", "adversarial", "live_llm"]
    # When true, ai-agent builds LiveLLMAdapter at startup (fails fast if the
    # provider needs an API key and the env var named by api_key_env is empty).
    live_enabled: bool
    provider: Literal["ollama", "openai", "openrouter"]
    base_url: NonEmptyStr
    model_name: NonEmptyStr
    timeout_seconds: int = Field(ge=1)
    # Name of the .env variable holding the API key (never the key itself);
    # null for providers that need no key (ollama).
    api_key_env: NonEmptyStr | None
    system_prompt: NonEmptyStr
    temperature: float = Field(ge=0.0, le=2.0)
    max_tool_rounds: int = Field(ge=1, le=20)
    tool_result_max_chars: int = Field(ge=256, le=200000)

    @model_validator(mode="after")
    def _validate_key_requirement(self) -> LlmConfig:
        if self.provider == "ollama" and self.api_key_env is not None:
            raise ValueError("llm.api_key_env must be null for provider 'ollama'")
        if self.provider != "ollama" and self.api_key_env is None:
            raise ValueError(f"llm.api_key_env is required for provider {self.provider!r}")
        if self.mode == "live_llm" and not self.live_enabled:
            raise ValueError("llm.mode 'live_llm' requires llm.live_enabled = true")
        return self


class TimeoutsConfig(_StrictModel):
    http_seconds: int = Field(ge=1)
    startup_seconds: int = Field(ge=1)
    reset_budget_seconds: int = Field(ge=1)


class AppConfig(_StrictModel):
    profile: NonEmptyStr
    lab_mode: bool
    services: ServicesConfig
    oidc: OidcConfig
    apisix: ApisixConfig
    mcp_gateway: McpGatewayConfig
    tickets: TicketsConfig
    idempotency: IdempotencyConfig
    hitl: HitlConfig
    refunds: RefundsConfig
    rate_limits: RateLimitsConfig
    mcp_rate_limit_unattended: UnattendedRateLimitConfig
    scheduler: SchedulerConfig
    decision: DecisionConfig
    session: SessionConfig
    openbao: OpenBaoConfig
    testing: TestingConfig
    llm: LlmConfig
    timeouts: TimeoutsConfig
    profiles: dict[NonEmptyStr, dict[str, Any]]

    def active_clients(self) -> dict[str, OidcClientConfig]:
        """Return OIDC clients enabled for the current lab_mode."""
        return {
            cid: cfg for cid, cfg in self.oidc.clients.items() if self.lab_mode or not cfg.lab_only
        }

    def active_scopes(self) -> dict[str, OidcScopeConfig]:
        """Return OIDC operation scopes enabled for the current lab_mode."""
        return {
            name: cfg for name, cfg in self.oidc.scopes.items() if self.lab_mode or not cfg.lab_only
        }

    def active_roles(self) -> list[str]:
        """Return realm roles enabled for the current lab_mode."""
        return [*self.oidc.roles, *(self.oidc.lab_roles if self.lab_mode else [])]

    def active_seed_users(self) -> dict[str, SeedUserConfig]:
        """Return seeded users enabled for the current lab_mode."""
        return {
            uname: cfg
            for uname, cfg in self.oidc.seed_users.items()
            if self.lab_mode or not cfg.lab_only
        }

    def active_servers(self) -> dict[str, McpServerConfig]:
        """Return MCP upstream servers enabled for the current lab_mode."""
        return {
            sid: cfg
            for sid, cfg in self.mcp_gateway.servers.items()
            if self.lab_mode or not cfg.lab_only
        }

    def active_apisix_routes(self) -> list[ApisixRouteConfig]:
        """Return APISIX routes enabled for the current lab_mode."""
        return [r for r in self.apisix.routes if self.lab_mode or not r.lab_only]

    @model_validator(mode="after")
    def _validate_security_invariants(self) -> AppConfig:
        validate_core_invariants(self)
        return self


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = deepcopy(base)
    for key, val in override.items():
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], val)
        else:
            merged[key] = deepcopy(val)
    return merged


def load_config(config_path: Path | None = None, profile: str | None = None) -> AppConfig:
    """Load and strictly validate config.json and every declared profile."""
    path = config_path or DEFAULT_CONFIG_PATH
    if not path.exists():
        raise FileNotFoundError(f"Missing configuration file: {path}")

    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Configuration root must be a JSON object: {path}")

    AppConfig.model_validate(raw)

    validated_profiles: dict[str, AppConfig] = {}
    for pname, override in raw["profiles"].items():
        if not isinstance(override, dict):
            raise ValueError(f"Profile override for {pname!r} must be a JSON object")
        merged = _deep_merge(raw, override)
        merged["profile"] = pname
        validated_profiles[pname] = AppConfig.model_validate(merged)

    selected_profile = profile or os.getenv("APP_PROFILE") or raw["profile"]
    if selected_profile not in validated_profiles:
        raise ValueError(f"Unknown configuration profile: {selected_profile!r}")
    return validated_profiles[selected_profile]


def validate_required_env(
    required_keys: Sequence[str],
    env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Validate that every required environment variable is present and non-empty without leaking values."""
    source = env if env is not None else os.environ
    subset = {key: source[key] for key in required_keys if key in source}
    fields: dict[str, Any] = {key: (NonEmptyStr, ...) for key in required_keys}
    env_model = create_model(
        "RequiredEnv",
        __config__=ConfigDict(extra="ignore", hide_input_in_errors=True),
        **fields,
    )
    validated = env_model.model_validate(subset)
    return validated.model_dump()
