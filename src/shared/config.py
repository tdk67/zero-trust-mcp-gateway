"""Fail-fast typed configuration loader and environment validator (zero silent defaults)."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping, Sequence
from copy import deepcopy
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, create_model, model_validator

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


class IdempotencyConfig(_StrictModel):
    retention_seconds: int = Field(ge=60, le=2_592_000)


class UnattendedWindowSecondsConfig(_StrictModel):
    min: int = Field(ge=1)
    default: int = Field(ge=1)
    max: int = Field(ge=1)

    @model_validator(mode="after")
    def _validate_bounds(self) -> UnattendedWindowSecondsConfig:
        if not (self.min <= self.default <= self.max):
            raise ValueError(
                "hitl.unattended_window_seconds invariant violated: min <= default <= max"
            )
        return self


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


class RefundsConfig(_StrictModel):
    unattended_cap_cents: int = Field(ge=1)


class RateLimitBucketConfig(_StrictModel):
    count: int = Field(ge=1)
    time_window_seconds: int = Field(ge=1)


class ApisixRateLimitConfig(RateLimitBucketConfig):
    group: NonEmptyStr


class RateLimitsConfig(_StrictModel):
    mcp_gateway: RateLimitBucketConfig
    apisix: ApisixRateLimitConfig


class UnattendedRateLimitConfig(_StrictModel):
    requests_per_window: int = Field(ge=1)
    window_seconds: int = Field(ge=1)


class SchedulerActionConfig(_StrictModel):
    required_role: NonEmptyStr
    scopes: list[NonEmptyStr] = Field(min_length=1)
    tool_allowlist: list[NonEmptyStr] = Field(min_length=1)


class SchedulerConfig(_StrictModel):
    min_interval_seconds: int = Field(ge=1)
    max_grant_lifetime_seconds: int = Field(ge=1, le=604800)
    dispatcher_poll_seconds: int = Field(ge=1)
    approval_poll_seconds: int = Field(ge=1)
    max_tickets_per_run: int = Field(ge=1, le=500)
    max_tool_calls_per_run: int = Field(ge=1, le=2000)
    failure_pause_threshold: int = Field(ge=1, le=100)
    actions: dict[NonEmptyStr, SchedulerActionConfig] = Field(min_length=1)


class DecisionQuestionConfig(_StrictModel):
    id: NonEmptyStr
    type: Literal["choice", "binary"]
    prompt: NonEmptyStr
    options: list[NonEmptyStr] = Field(min_length=2)


class DecisionTemplateConfig(_StrictModel):
    internal_note: NonEmptyStr
    draft_reply: NonEmptyStr


class DecisionConfig(_StrictModel):
    provider_model: NonEmptyStr
    endpoint: NonEmptyStr
    auto_threshold: float = Field(ge=0.0, le=1.0)
    questions: dict[NonEmptyStr, list[DecisionQuestionConfig]] = Field(min_length=1)
    amount_regex: NonEmptyStr
    templates: dict[NonEmptyStr, DecisionTemplateConfig] = Field(min_length=1)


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
        if any(alg.lower() == "none" for alg in self.oidc.jwt_algorithms):
            raise ValueError("oidc.jwt_algorithms must not include 'none'")

        non_cacheable_scopes = (
            "tickets:refund",
            "tickets:delete",
            "hitl:decide",
            "audit:read",
            "grants:manage",
            "tickets:admin_reset",
        )
        for sc in non_cacheable_scopes:
            if sc not in self.oidc.scopes:
                raise ValueError(f"oidc.scopes must declare {sc!r}")
            if self.oidc.scopes[sc].cacheable:
                raise ValueError(f"oidc.scopes[{sc!r}].cacheable must be false")

        # Validate OIDC endpoint URL consistency with front_url, internal_url, and realm
        front = self.oidc.front_url.rstrip("/")
        internal = self.oidc.internal_url.rstrip("/")
        realm = self.oidc.realm
        expected_urls = {
            "issuer": f"{front}/realms/{realm}",
            "jwks_uri": f"{internal}/realms/{realm}/protocol/openid-connect/certs",
            "token_endpoint": f"{internal}/realms/{realm}/protocol/openid-connect/token",
            "discovery_url": f"{internal}/realms/{realm}/.well-known/openid-configuration",
        }
        for attr, expected in expected_urls.items():
            actual = getattr(self.oidc, attr)
            if actual != expected:
                raise ValueError(f"oidc.{attr}={actual!r} inconsistent with expected {expected!r}")

        if not (
            self.openbao.db_pool_max_lifetime_seconds
            < self.openbao.db_default_ttl_seconds
            <= self.openbao.db_max_ttl_seconds
            <= 300
        ):
            raise ValueError(
                "openbao DB TTL invariant violated: pool_max_lifetime < db_default_ttl <= db_max_ttl <= 300"
            )

        if not (10 <= self.openbao.approle_token_period_seconds <= 300):
            raise ValueError(
                "openbao AppRole periodic token invariant violated: 10 <= approle_token_period_seconds <= 300"
            )
        if self.openbao.renew_retry_seconds >= self.openbao.approle_token_period_seconds:
            raise ValueError(
                "openbao.renew_retry_seconds must be < openbao.approle_token_period_seconds"
            )
        if self.openbao.secret_id_wrap_ttl_seconds < self.timeouts.startup_seconds:
            raise ValueError(
                "openbao.secret_id_wrap_ttl_seconds must be >= timeouts.startup_seconds"
            )

        lab_roles_set = set(self.oidc.lab_roles)
        valid_roles = set(self.oidc.roles) | lab_roles_set
        for scope_name, scope_cfg in self.oidc.scopes.items():
            unknown = set(scope_cfg.allowed_roles) - valid_roles
            if unknown:
                raise ValueError(f"Scope {scope_name!r} references unknown roles: {sorted(unknown)}")
            if not scope_cfg.lab_only:
                leaked_roles = set(scope_cfg.allowed_roles) & lab_roles_set
                if leaked_roles:
                    raise ValueError(
                        f"Non-lab scope {scope_name!r} references lab-only roles: {sorted(leaked_roles)}"
                    )

        if self.oidc.offline_session_idle_timeout_seconds > self.oidc.offline_session_max_lifespan_seconds:
            raise ValueError(
                "oidc.offline_session_idle_timeout_seconds must be <= oidc.offline_session_max_lifespan_seconds"
            )
        unknown_offline_roles = set(self.oidc.offline_eligible_roles) - set(self.oidc.roles)
        if unknown_offline_roles:
            raise ValueError(
                f"oidc.offline_eligible_roles references unknown roles: {sorted(unknown_offline_roles)}"
            )
        if "customer" in self.oidc.offline_eligible_roles:
            raise ValueError("oidc.offline_eligible_roles must not include 'customer'")

        seen_subs: set[str] = set()
        for uname, ucfg in self.oidc.seed_users.items():
            if ucfg.sub in seen_subs:
                raise ValueError(f"Duplicate seed user sub: {ucfg.sub!r}")
            seen_subs.add(ucfg.sub)
            if ucfg.role not in valid_roles:
                raise ValueError(f"Seed user {uname!r} references unknown role: {ucfg.role!r}")
            if not ucfg.lab_only and ucfg.role in lab_roles_set:
                raise ValueError(f"Non-lab seed user {uname!r} references lab-only role: {ucfg.role!r}")

        if self.tickets.default_page_size > self.tickets.max_page_size:
            raise ValueError("tickets.default_page_size must be <= tickets.max_page_size")
        if self.idempotency.retention_seconds < self.hitl.approval_ttl_seconds:
            raise ValueError(
                "idempotency.retention_seconds must be >= hitl.approval_ttl_seconds"
            )
        unknown_see_all = set(self.mcp_gateway.telemetry_see_all_roles) - set(self.oidc.roles)
        if unknown_see_all:
            raise ValueError(
                f"mcp_gateway.telemetry_see_all_roles references unknown roles: {sorted(unknown_see_all)}"
            )

        valid_clients = set(self.oidc.clients.keys())
        valid_scopes = set(self.oidc.scopes.keys())

        for role_key, cid in self.oidc.client_ids.model_dump().items():
            if cid not in valid_clients:
                raise ValueError(
                    f"oidc.client_ids.{role_key}={cid!r} is not declared in oidc.clients"
                )

        if self.hitl.assertion_issuer not in valid_clients:
            raise ValueError(
                f"hitl.assertion_issuer={self.hitl.assertion_issuer!r} is not declared in oidc.clients"
            )
        if self.refunds.unattended_cap_cents > self.hitl.max_refund_amount_cents:
            raise ValueError(
                "refunds.unattended_cap_cents must be <= hitl.max_refund_amount_cents"
            )
        if not (
            self.openbao.db_pool_min_size
            <= self.openbao.db_pool_audit_max_size
            <= self.openbao.db_pool_max_size
        ):
            raise ValueError(
                "openbao DB pool invariant violated: db_pool_min_size <= db_pool_audit_max_size <= db_pool_max_size"
            )

        client_all_scopes: dict[str, set[str]] = {}
        client_lab_scopes: dict[str, set[str]] = {}
        for cid, ccfg in self.oidc.clients.items():
            if isinstance(ccfg, BearerOnlyOidcClientConfig):
                client_all_scopes[cid] = set()
                client_lab_scopes[cid] = set()
                continue
            base_scopes = set(ccfg.default_scopes) | set(ccfg.optional_scopes)
            lab_scopes = set(ccfg.lab_optional_scopes)
            client_all_scopes[cid] = base_scopes
            client_lab_scopes[cid] = lab_scopes

            for is_lab_bucket, scope_bucket in ((False, base_scopes), (True, lab_scopes)):
                for scope_name in scope_bucket:
                    if scope_name in (self.oidc.claims_scope_name, self.oidc.offline_scope):
                        continue
                    if scope_name.startswith("aud-"):
                        target = scope_name.removeprefix("aud-")
                        if target not in valid_clients:
                            raise ValueError(
                                f"Client {cid!r} references unknown audience client {target!r} in {scope_name!r}"
                            )
                        if (not is_lab_bucket and not ccfg.lab_only) and self.oidc.clients[target].lab_only:
                            raise ValueError(
                                f"Non-lab client {cid!r} references lab-only audience target {target!r}"
                            )
                    elif scope_name not in valid_scopes:
                        raise ValueError(
                            f"Client {cid!r} references undeclared scope {scope_name!r}"
                        )
                    elif (not is_lab_bucket and not ccfg.lab_only) and self.oidc.scopes[scope_name].lab_only:
                        raise ValueError(
                            f"Non-lab client {cid!r} references lab-only scope {scope_name!r}"
                        )

        gw_cid = self.oidc.client_ids.mcp_gateway
        for sid, scfg in self.mcp_gateway.servers.items():
            if scfg.audience not in valid_clients:
                raise ValueError(
                    f"mcp_gateway.servers[{sid!r}].audience={scfg.audience!r} not in oidc.clients"
                )
            if not scfg.lab_only and self.oidc.clients[scfg.audience].lab_only:
                raise ValueError(
                    f"Non-lab MCP server {sid!r} references lab-only audience {scfg.audience!r}"
                )
            needed_aud_scope = f"aud-{scfg.audience}"
            if scfg.lab_only:
                if needed_aud_scope not in (client_all_scopes[gw_cid] | client_lab_scopes[gw_cid]):
                    raise ValueError(
                        f"mcp-gateway missing {needed_aud_scope!r} for server {sid!r}"
                    )
            elif needed_aud_scope not in client_all_scopes[gw_cid]:
                raise ValueError(
                    f"mcp-gateway non-lab scopes missing {needed_aud_scope!r} for server {sid!r}"
                )

        for sid in self.mcp_gateway.servers:
            if "." in sid:
                raise ValueError(
                    f"mcp_gateway.servers key {sid!r} must not contain '.'"
                )
        for tname, sname in self.mcp_gateway.tool_scopes.items():
            if "." in tname:
                raise ValueError(
                    f"mcp_gateway.tool_scopes key {tname!r} must not contain '.'"
                )
            if sname not in valid_scopes:
                raise ValueError(
                    f"mcp_gateway.tool_scopes[{tname!r}] references unknown scope {sname!r}"
                )
        for pin_key, digest in self.mcp_gateway.tool_pins.items():
            if "." not in pin_key:
                raise ValueError(
                    f"mcp_gateway.tool_pins key {pin_key!r} must use '<server_id>.<tool_name>'"
                )
            pin_server, pin_tool = pin_key.split(".", 1)
            if not pin_server or not pin_tool or "." in pin_tool:
                raise ValueError(
                    f"mcp_gateway.tool_pins key {pin_key!r} must have non-empty dot-free server_id and tool_name"
                )
            if re.fullmatch(r"[0-9a-f]{64}", digest) is None:
                raise ValueError(
                    f"mcp_gateway.tool_pins[{pin_key!r}] must be a 64-char lowercase hex SHA-256 digest"
                )
        for tname in self.mcp_gateway.hitl_tools:
            if tname not in self.mcp_gateway.tool_scopes:
                raise ValueError(
                    f"mcp_gateway.hitl_tools references undeclared tool {tname!r}"
                )
        for sname in (*self.mcp_gateway.discovery_scopes, *self.mcp_gateway.prm_excluded_scopes):
            if sname not in valid_scopes:
                raise ValueError(
                    f"mcp_gateway references undeclared scope {sname!r}"
                )
        for pname, pattern in (
            ("ssn_regex", self.mcp_gateway.pii_patterns.ssn_regex),
            ("email_regex", self.mcp_gateway.pii_patterns.email_regex),
            ("card_candidate_regex", self.mcp_gateway.pii_patterns.card_candidate_regex),
        ):
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(
                    f"mcp_gateway.pii_patterns.{pname} invalid regex: {exc}"
                ) from exc
        for idx, pattern in enumerate(self.mcp_gateway.injection_marker_patterns):
            try:
                re.compile(pattern, re.IGNORECASE)
            except re.error as exc:
                raise ValueError(
                    f"mcp_gateway.injection_marker_patterns[{idx}] invalid regex: {exc}"
                ) from exc

        # APISIX route & router validation (H-1, H-3, H-8)
        if self.apisix.audience_client_id not in valid_clients:
            raise ValueError(
                f"apisix.audience_client_id {self.apisix.audience_client_id!r} not in oidc.clients"
            )
        seen_route_ids: set[str] = set()
        for route in self.apisix.routes:
            if route.id in seen_route_ids:
                raise ValueError(f"Duplicate APISIX route id: {route.id!r}")
            seen_route_ids.add(route.id)
            if not route.methods:
                raise ValueError(f"APISIX route {route.id!r} must declare at least one HTTP method")
            if not route.required_scopes and not route.any_of_scopes:
                raise ValueError(
                    f"APISIX route {route.id!r} must declare required_scopes or any_of_scopes"
                )
            if "*" in route.uri[:-1]:
                raise ValueError(
                    f"APISIX route {route.id!r} has mid-path '*' in uri {route.uri!r}; use parameter segments instead"
                )
            if "/:" in route.uri and self.apisix.router_http != "radixtree_uri_with_parameter":
                raise ValueError(
                    f"APISIX route {route.id!r} uses parameter URI {route.uri!r} requiring router_http='radixtree_uri_with_parameter'"
                )
            for sname in (*route.required_scopes, *route.any_of_scopes):
                if sname not in valid_scopes:
                    raise ValueError(
                        f"APISIX route {route.id!r} references undeclared scope {sname!r}"
                    )
                if not route.lab_only and self.oidc.scopes[sname].lab_only:
                    raise ValueError(
                        f"Non-lab APISIX route {route.id!r} references lab-only scope {sname!r}"
                    )

        if self.hitl.decide_scope not in valid_scopes:
            raise ValueError(
                f"hitl.decide_scope references undeclared scope {self.hitl.decide_scope!r}"
            )

        # ADR-1 per-client ceiling & hop reachability invariants
        cids = self.oidc.client_ids
        for req_client in (
            cids.web_app,
            cids.ai_agent,
            cids.agent_scheduler,
            cids.mcp_gateway,
            cids.tickets_mcp_server,
        ):
            if req_client not in client_all_scopes:
                raise ValueError(f"Missing required OIDC client {req_client!r}")

        forbidden_agent = client_all_scopes[cids.ai_agent] & {
            "tickets:refund",
            "tickets:delete",
            self.hitl.decide_scope,
        }
        if forbidden_agent:
            raise ValueError(
                f"{cids.ai_agent} must never hold privileged scopes: {sorted(forbidden_agent)}"
            )

        forbidden_scheduler = client_all_scopes[cids.agent_scheduler] & {
            "tickets:create",
            "tickets:refund",
            "tickets:delete",
            self.hitl.decide_scope,
            "grants:manage",
        }
        if forbidden_scheduler:
            raise ValueError(
                f"{cids.agent_scheduler} must never hold forbidden scopes: {sorted(forbidden_scheduler)}"
            )

        if self.scheduler.max_grant_lifetime_seconds > self.oidc.offline_session_max_lifespan_seconds:
            raise ValueError(
                "scheduler.max_grant_lifetime_seconds must be <= "
                "oidc.offline_session_max_lifespan_seconds"
            )

        forbidden_unattended_tools = {"create_ticket", "delete_ticket"}
        for action_name, action_cfg in self.scheduler.actions.items():
            if action_cfg.required_role not in set(self.oidc.roles):
                raise ValueError(
                    f"scheduler.actions[{action_name!r}].required_role={action_cfg.required_role!r} "
                    f"is not a non-lab role"
                )
            if action_cfg.required_role == "customer":
                raise ValueError(
                    f"scheduler.actions[{action_name!r}].required_role must not be 'customer'"
                )
            unknown_action_scopes = set(action_cfg.scopes) - valid_scopes
            if unknown_action_scopes:
                raise ValueError(
                    f"scheduler.actions[{action_name!r}] references unknown scopes: "
                    f"{sorted(unknown_action_scopes)}"
                )
            ungranted_scopes = set(action_cfg.scopes) - client_all_scopes[cids.agent_scheduler]
            if ungranted_scopes:
                raise ValueError(
                    f"scheduler.actions[{action_name!r}] scopes not permitted for "
                    f"{cids.agent_scheduler}: {sorted(ungranted_scopes)}"
                )
            bad_tools = {t.rsplit(".", 1)[-1] for t in action_cfg.tool_allowlist} & forbidden_unattended_tools
            if bad_tools:
                raise ValueError(
                    f"scheduler.actions[{action_name!r}].tool_allowlist must not include "
                    f"forbidden unattended tools: {sorted(bad_tools)}"
                )

        try:
            re.compile(self.decision.amount_regex)
        except re.error as exc:
            raise ValueError(f"decision.amount_regex invalid regex: {exc}") from exc

        triage_questions = self.decision.questions.get("triage_new_open_tickets")
        if triage_questions:
            by_id = {q.id: q for q in triage_questions}
            cat_q = by_id.get("category")
            if cat_q is not None:
                missing_templates = set(cat_q.options) - set(self.decision.templates.keys())
                if missing_templates:
                    raise ValueError(
                        f"decision.templates missing entries for categories: {sorted(missing_templates)}"
                    )

        delete_holders = {
            cid for cid, scs in client_all_scopes.items() if "tickets:delete" in scs
        }
        if delete_holders != {cids.web_app}:
            raise ValueError(
                f"tickets:delete must be held only by {cids.web_app}, got {sorted(delete_holders)}"
            )

        refund_holders = {
            cid for cid, scs in client_all_scopes.items() if "tickets:refund" in scs
        }
        expected_refund_holders = {
            cids.web_app,
            cids.mcp_gateway,
            cids.tickets_mcp_server,
        }
        if refund_holders != expected_refund_holders:
            raise ValueError(
                f"tickets:refund holders must be {sorted(expected_refund_holders)}, got {sorted(refund_holders)}"
            )

        required_aud_edges = {
            cids.web_app: {
                f"aud-{cids.web_app}",
                f"aud-{cids.tickets_api}",
                f"aud-{cids.mcp_gateway_hitl}",
                f"aud-{cids.mcp_gateway_telemetry}",
                f"aud-{cids.ai_agent}",
                f"aud-{cids.agent_scheduler_api}",
            },
            cids.ai_agent: {f"aud-{cids.mcp_gateway}"},
            cids.agent_scheduler: {f"aud-{cids.mcp_gateway}"},
            cids.mcp_gateway: {f"aud-{cids.tickets_mcp_server}"},
            cids.tickets_mcp_server: {f"aud-{cids.tickets_api}"},
        }
        for cid, needed in required_aud_edges.items():
            missing = needed - client_all_scopes[cid]
            if missing:
                raise ValueError(f"Client {cid!r} missing required audience scopes: {sorted(missing)}")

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
