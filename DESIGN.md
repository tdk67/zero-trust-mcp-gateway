# System Design Document (DESIGN): ZeroTrustMCPGateway

**Document Altitude:** System Architecture (`HOW` only). Requirements live in `PRD.md`; accepted local-lab trade-offs live in `LIMITATIONS.md`; ordered build tasks and Phase 0 verification spikes live in `IMPLEMENTATION_PLAN.md`.  
**Source Requirements:** `PRD.md` (`FR-1`–`FR-12`, `NFR-1`–`NFR-6`; `FR-12` = Milestone D, detailed in `§10`)  
**Pinned Infrastructure Versions:** `Keycloak 26.7.x`, `Apache APISIX 3.11.x`, `OpenBao 2.1.x`, `PostgreSQL 16.x`, `Mailpit 1.21.x`  
**Runtime Target:** Local container stack (via WSL2 Docker / Docker Compose on Windows or native Docker on Linux/macOS) + Python 3.12+ (`uv`) services.

---

## 1. Architecture Decision Log (P6)

### ADR-1 — Identity Provider, Email Sandbox & 4-Hop Audience-Correct Token Exchange
- **Context:** The lab requires OAuth 2.1 / OIDC authentication, pre-seeded personas plus self-registration with local email verification (`FR-1`), strict audience binding with zero token passthrough across every hop (`FR-4`), agent containment so `ai-agent` never holds human API or HITL credentials (`FR-3`), role-gated scope enforcement (`AT-1.3`), and unified issuer validation across browser and container networks.
- **Options Considered:**
  1. Custom lightweight JWT issuer written in Python.
  2. Keycloak 26.2.x (GA Standard Token Exchange V2) paired with Mailpit local SMTP/web inbox.
  3. Authentik or Ory Hydra + Kratos.
- **Choice:** **Keycloak 26.2.x** with Standard Token Exchange V2 + **Mailpit 1.21.x** (`SMTP :1025`, Web UI `:8025`), using a 4-hop audience-correct exchange chain, `azp` + dedicated `aud` positive allowlists, role-to-scope intersection, and a single `config.json` generator for realm structure (with client secrets synced dynamically by `openbao-init`).
- **Rationale:**
  - **Audience-Correct Standard Token Exchange V2:** Keycloak V2 requires the requesting confidential client to appear in the `aud` claim of the submitted `subject_token` and uses the RFC 8693 `audience` parameter to narrow downstream targets. Therefore:
    - `User_Token` (`aud: ["web-app"]`, `azp: "web-app"`) stays strictly inside `web-bff`.
    - `web-bff` (`web-app` ∈ `User_Token.aud`) exchanges `User_Token` into four purpose-bound tokens: `Manual_API_Token` (`aud: "tickets-api"`), `HITL_Token` (`aud: "mcp-gateway-hitl"`), `Telemetry_Token` (`aud: "mcp-gateway-telemetry"`), and `Agent_Handoff_Token` (`aud: "ai-agent"`, baseline scopes only — **no `tickets:delete`, no `tickets:refund`**).
    - **Hop 1:** `ai-agent` (`ai-agent` ∈ `Agent_Handoff_Token.aud`) exchanges into `Token_A` (`aud: "mcp-gateway"`, `azp: "ai-agent"`).
    - **Hop 2:** `mcp-gateway` (`mcp-gateway` ∈ `Token_A.aud`) exchanges into `Token_G` (`aud: "tickets-mcp-server"`, `azp: "mcp-gateway"`, single requested operation scope).
    - **Hop 3:** `tickets-mcp-server` (`tickets-mcp-server` ∈ `Token_G.aud`) exchanges into `Token_B` (`aud: "tickets-api"`, `azp: "tickets-mcp-server"`, single requested operation scope).
  - **Per-Client IdP Scope Ceiling & Explicit `tickets:refund` Holders:** Keycloak Standard Token Exchange V2 evaluates granted scopes against the **requesting client's** configured client scopes rather than carrying the upstream `subject_token`'s scope ceiling down the chain (which is also required so `mcp-gateway` can step up to `tickets:refund` on Hop 2 post-HITL). The effective privilege ceiling holds via three deterministic layers: (1) per-client scope sets (only `web-app` holds `tickets:delete`; `ai-agent` is **never** granted `tickets:refund` or `tickets:delete`; only `web-app`, `mcp-gateway`, and `tickets-mcp-server` hold `tickets:refund`), (2) resource-server enforcement of `roles ∩ scopes`, and (3) gateway-signed `X-HITL-Assertion` JWS verification on agent-originated refund calls (`ADR-6`). Downstream target audiences without outbound exchange (`mcp-gateway-hitl`, `mcp-gateway-telemetry`, `tickets-api`) are modeled as `bearerOnly` resource-only clients with no client secret.
  - **Delegation Enforcement via `azp` + `aud` Allowlists:** Keycloak 26.2.x V2 natively populates `azp` to the exchanging client without emitting nested RFC 8693 `act` chains. Authorization checks therefore use positive `azp` + dedicated `aud` allowlists (`azp == "web-app"` + `aud == "mcp-gateway-hitl"` for HITL approval; `azp == "web-app"` + `aud == "mcp-gateway-telemetry"` for Inspector telemetry; `azp == "web-app"` + `aud == "tickets-api"` for manual `DELETE`), while multi-hop traces join via `X-Correlation-Id`.
  - **Claim Propagation & Role-to-Scope Gating:** All clients disable `Full scope allowed`, and operation scopes on `ai-agent`, `mcp-gateway`, and `tickets-mcp-server` are **optional** (only `lab-claims` is default) so each downstream token carries only the single requested operation scope. Every operation `clientScope` defines explicit `scopeMappings` to allowed realm roles so unauthorized personas (`Customer` Alice) never receive privileged scopes in exchanged tokens, and self-registration assigns `customer` via `default-roles-support-lab`. To ensure `sub`, `realm_access.roles`, `email_verified`, and `sid` survive all 4 exchanges, every confidential client maps `oidc-sub-mapper` (`sub`), `email` / `emailVerified` (`email_verified`), `AUTH_SESSION_ID` (`sid`), and realm-role scope mappings. Every resource server enforces `effective_permissions = role_permissions(realm_access.roles) ∩ token_scopes` (`AT-1.3`), verifies singleton `aud` membership, and rejects forbidden cross-zone audiences.
  - **Hostname / Issuer & Lab Admin:** Keycloak runs with `KC_HOSTNAME=http://localhost:8080` and `KC_HOSTNAME_BACKCHANNEL_DYNAMIC=true`; `config.json` keeps `issuer` (`http://localhost:8080/realms/support-lab`) separate from internal `jwks_uri` (`http://keycloak:8080/...`). A dedicated `lab-admin` test user/client (enabled only when `lab_mode == true`) holds `tickets:admin_reset` for `POST /api/v1/admin/reset`.
- **Consequences:** Eight logical OAuth client/audience definitions (`web-app`, `ai-agent`, `mcp-gateway`, `mcp-gateway-hitl`, `mcp-gateway-telemetry`, `tickets-mcp-server`, `tickets-api`, plus test-only `lab-admin` / `test-short-ttl` when `lab_mode == true`) are provisioned declaratively. **Spike 0A (Verified — `tests/spikes/RESULTS.md`):** Confirmed singleton `aud` across all 8 token classes, single-operation scope on `Token_G`/`Token_B`, `sid` matching Keycloak user sessions across all 4 hops, `ai-agent` rejection on `tickets:refund`/`tickets:delete` (`400 invalid_scope`), `customer` role-gated scope omission for Alice, `customer` default role + pre-verification login block via Mailpit, and three empirical Keycloak `26.2.5` requirements: (1) exchanging clients must set `standard.token.exchange.enableRefreshRequestedTokenType = "SAME_SESSION"` and pass `requested_token_type = refresh_token` on intermediate hops (callers discard `refresh_token`) so `sid` survives past Hop 1; (2) optional `aud-<target>` scopes (`include.in.token.scope = false`) must be listed in `scope` alongside `audience=<target>`; (3) custom `clientScopes` in realm import must include `oidc-sub-mapper`. Measured 100-sample pooled production-shape (`REFRESH_TOKEN_TYPE`) exchange latency: `p50 = 65.5ms / p95 = 77.1ms` (Run 1) and `p50 = 59.1ms / p95 = 64.0ms` (Run 2) on `start-dev` H2 (re-measured on PostgreSQL-backed Keycloak in `T-15`, requiring token caching on cacheable scopes).

### ADR-2 — Backend API Gateway
- **Context:** An API Gateway must sit in front of `tickets-api` to validate JWT signatures, `iss`, `aud`, route-level scopes, and isolated per-`(sub, azp)` rate limits (`FR-3`, `FR-4`, `FR-9`).
- **Options Considered:**
  1. Kong OSS (`openid-connect` is Enterprise-only).
  2. Traefik OSS (no native OIDC scope + `aud` validation).
  3. **Apache APISIX 3.11.x (Standalone declarative YAML mode)** + belt-and-suspenders JWT verification in `tickets-api`.
- **Choice:** **Apache APISIX 3.11.x (Standalone mode)** paired with cached-JWKS JWT validation inside `tickets-api` middleware.
- **Rationale:** In Apache APISIX `3.11.x` standalone mode, `apisix.router.http: radixtree_uri_with_parameter` enables single-segment parameter matching (`/api/v1/tickets/:ticket_id`, `/:ticket_id/triage`, `/:ticket_id/refund`, with explicit `priority: 10` on `/api/v1/tickets/mine`), preventing mid-path `*` literal mismatches and isolating deeper paths such as `DELETE /api/v1/tickets/T-1/triage`. `openid-connect` executes in the `rewrite` phase (`bearer_only: true`, `use_jwks: true`, `set_access_token_header: false`, `accept_unsupported_alg: false`, `iat_slack: <jwt_leeway_seconds>`, `required_scopes`) to verify signature, `iss`, `exp`, and `required_scopes`. Because APISIX `openid-connect` defaults `iat_slack` to `120s` and `set_access_token_header` to `true`, both are explicitly overridden in generated `apisix.yaml` (`unused-bearer-only-jwks` is used for the required `client_secret` field since `bearer_only` + `use_jwks` never uses a secret). Because `openid-connect` does **not** enforce `aud` or `email_verified`, `serverless-pre-function` runs immediately after in the `access` phase (priority `10000`, before `limit-count` priority `1002`), strips any client-supplied `X-Verified-Sub`, `X-Verified-Azp`, and `X-RateLimit-Key` headers, decodes the already-verified JWT payload to enforce `aud == "tickets-api"` (`403 AUDIENCE_MISMATCH`), `email_verified == true` (`403 EMAIL_NOT_VERIFIED`), and non-empty `sub` and `azp` (`401 INVALID_TOKEN`, failing closed; Lua responses set `Content-Type: application/json` and sanitize `X-Correlation-Id` to `^[A-Za-z0-9-]{1,128}$` with `"apisix-edge"` fallback, while plugin-originated `openid-connect` `401` errors emit APISIX's reduced envelope + `WWW-Authenticate`), and populates `X-RateLimit-Key = sub + ":" + azp` for `limit-count` (`http_x_ratelimit_key`, `group: "tickets-api"` shared across all API routes, fixed `60s` window). Because standalone `limit-count` counters live in nginx shared memory and are not cleared by `NFR-6` DB resets, APISIX sets a high ceiling (`100/60s`) in the `test` profile so `AT-6b` tests `mcp-gateway`'s resettable Postgres limiter cleanly, while a dedicated `AT-6b-apigw` test exercises APISIX's limiter using a fresh ephemeral test `sub`. `tickets-api` independently validates the Bearer JWT via local cached JWKS (`< 1ms`), ignores `X-Verified-*` headers for authorization, enforces `email_verified == true` (`403`), computes `effective = union(role_permissions(r) for r in roles) ∩ scopes`, and enforces `azp == "web-app"` on `DELETE`.
- **Consequences:** `scripts/generate_infra.py` renders `apisix.yaml` from `config.json`. **Spike 0B (Verified — `tests/spikes/RESULTS.md`):** Confirmed header stripping (and `X-Access-Token` suppression), `401` on missing/tampered/`alg:none`/foreign-key/expired (`iat_slack: 1`) JWTs, `403 AUDIENCE_MISMATCH` on wrong `aud`, `403` on missing scope, two-route shared-group `sub:azp` quota isolation (`429` vs `200`), and 100-sample steady-state APISIX overhead (`overhead_p95 = 2.6ms` Run 1 / `3.3ms` Run 2, `< 50ms` budget).

### ADR-3 — Central MCP Gateway & Protocol Alignment (`2025-11-25`)
- **Context:** A central governance proxy must front all MCP servers for server allowlisting, tool-description pinning (`FR-8`), role-filtered `tools/list` (`FR-5`), HITL gating (`FR-7`), PII/injection scanning, rate limiting, and MCP `2025-11-25` authorization compliance.
- **Options Considered:**
  1. High-level FastMCP wrapper per server with duplicated security logic.
  2. Dedicated **`mcp-gateway`** built on the **low-level MCP Python SDK `Server` + per-upstream `ClientSession`**, speaking stateless Streamable HTTP (`MCP-Protocol-Version: 2025-11-25`).
- **Choice:** **Dedicated `mcp-gateway` on low-level MCP Python SDK `Server` + per-upstream `ClientSession`**, enforcing an Open-Closed `PolicyRule` registry, tool namespacing, RFC 9728 Protected Resource Metadata, and a single lab-only mutable server fixture (`tickets-mcp-mutable`).
- **Rationale:** The low-level SDK `Server` provides explicit JSON-RPC dispatch and per-upstream `ClientSession` pooling. Exposing `GET /.well-known/oauth-protected-resource` with canonical in-network URI `resource = "http://mcp-gateway:8000/mcp"` (configured via `config.json`) aligns with RFC 9728 (while documenting client-ID `aud` vs RFC 8707 in `LIMITATIONS.md`). Running stateless Streamable HTTP ensures `Mcp-Session-Id` is never treated as authentication (`NFR-5`). Tool namespacing (`server_id.tool_name`) on aggregated `POST /mcp` prevents tool shadowing. For non-vacuous privilege-ceiling testing (`AT-1.2`), `tickets-mcp-server` registers `delete_ticket` in `lab_mode` so `mcp-gateway` genuinely strips it from `tools/list` and blocks `tools/call`. For `AT-5a`, requesting unregistered `server_id="unapproved-mcp"` is rejected before any upstream socket opens (no container needed); for `AT-5b`, a second instance `tickets-mcp-mutable` (loaded only when `lab_mode == true`) exposes a lab-only control endpoint `POST /_lab/mutate-tool` on the `mcp` network (unreachable from `ai-agent`).
- **Consequences:** `mcp-gateway` uses an extensible `PolicyRule` registry (`JwtAuthRule`, `AllowlistRule`, `RateLimitRule`, `ToolPinRule`, `PrivilegeCeilingRule`, `HitlRule`, `SchemaValidationRule`, `ResponseScanRule`) with explicit execution order (`HitlRule` evaluates before `SchemaValidationRule` on `issue_refund`).

### ADR-4 — Dynamic Short-Lived Secrets Management & Provisioning Lifecycle
- **Context:** `FR-10` requires per-service dynamic secrets with TTL `<= 300s`, active lease revocation (`AT-7`), zero static client secrets in git/config, and clear container restart behavior.
- **Options Considered:**
  1. Static client secrets in `.env` / `realm.json` and dynamic DB credentials for `tickets-api` only.
  2. **OpenBao 2.1.x** as secret generator and dynamic lease broker for **all** confidential services and databases, using per-service `tmpfs` named volumes and OpenBao Transit signing.
- **Choice:** **OpenBao 2.1.x (dev mode: `bao server -dev`, in-memory, auto-unsealed, re-provisioned by `openbao-init` on each `up`)** provisioning: (a) **5 runtime AppRoles** (`web-bff-role`, `ai-agent-role`, `mcp-gateway-role`, `tickets-mcp-role`, `tickets-api-role`) configured with **periodic service tokens** (`token_period = 180s <= 300s`, no `token_max_ttl`, single-use `secret_id`) delivered via response-wrapped files (`wrap_ttl = 120s >= startup_seconds`, written **last** by `openbao-init` after `keycloak` is healthy) in **per-service `tmpfs` named volumes** (`driver_opts: {type: tmpfs, device: tmpfs}`, `rw` in `openbao-init`, `ro` mode `0400` in each service; plus `tester-role` in `lab_mode` with reusable `secret_id` so repeated `tester` runs work); (b) dynamic Keycloak client-secret generation (`openbao-init` generates random secrets, stores them in OpenBao KV v2, and pushes them via Keycloak Admin API after realm import); (c) **dynamic PostgreSQL credentials** (`default_ttl = 180s`, `max_ttl = 300s`, `revocation_statements` executing `pg_terminate_backend` before `DROP ROLE`) for **every DB consumer** (`tickets-api-role`, `gateway-role`, `audit-writer-gateway-role`, `audit-writer-tickets-role`, `audit-reader-inspector-role`); and (d) OpenBao **Transit asymmetric `ecdsa-p256` key `hitl-assertion`** for gateway approval JWS signing (`tickets-api-role` reads only the Transit public key for local verification).
- **Rationale:** Every custom service acquires its database credentials and OpenBao auth tokens dynamically with TTL `<= 300s`, and client secrets never appear in `.env`, `config.json`, or `realm-export.json`. Periodic AppRole tokens renew indefinitely via `renew-self` in steady state without exhausting a `max_ttl` ceiling, while revoking a service's AppRole token immediately terminates child DB leases and fails closed (`503 SECRETS_UNAVAILABLE`). Async SQLAlchemy/asyncpg pools set `max_inactive_connection_lifetime = 120s` (`db_pool_max_lifetime_seconds < 180s` lease TTL) and hot-swap on credential rotation/error (while OpenBao `pg_terminate_backend` kills active leases during revocation tests) so `AT-7.2` kills active queries immediately and recovers cleanly. In Compose startup ordering, `secrets-holder` (an env-less container with `network_mode: "none"` mounting all 6 `tmpfs` volumes `:ro`) starts first to pin the `tmpfs` mounts in RAM; `openbao-init` runs after `secrets-holder` (`service_started`) and `keycloak` (`service_healthy`), writes wrapped `secret_id` files last, and exits `0` as a true one-shot (`restart: "no"`); `db-migrate` runs Alembic migrations (`migrations.runner`) in parallel as a one-shot (`restart: "no"`) using `POSTGRES_PASSWORD` and `SET ROLE <db>_owner` (`tickets_owner`, `gateway_owner`, `audit_owner`); every runtime service depends on `openbao-init: service_completed_successfully` (and DB consumers wait on `db-migrate: service_completed_successfully`) and unwraps its `secret_id` as its first startup step. `postgres` stores `/var/lib/postgresql/data` on `tmpfs` so every `down` -> `up` re-imports the active profile's generated realm (`realm-export*.json`) cleanly without `IGNORE_EXISTING` realm drift or stale audit/HMAC pairings. Because OpenBao runs in local dev mode (in-memory, auto-unsealed) and response-wrapped `secret_id` tokens are single-use, restarting OpenBao requires `docker compose down && docker compose up -d`, and recovering a crashed Python container (or a revoked AppRole token) requires `docker compose up -d --force-recreate openbao-init <service>` within `secret_id_wrap_ttl_seconds` (`120s`) (documented honestly in `LIMITATIONS.md`, with OpenBao Agent sidecars + persistent Raft/KMS auto-unseal as the production path).
- **Consequences:** All secret lifecycles are explicitly accounted for in `§6.2` Secret Inventory.

### ADR-5 — Application Stack, Layered & Hexagonal Architecture
- **Context:** Five custom services (`tickets-api`, `tickets-mcp-server`, `mcp-gateway`, `ai-agent`, `web-bff`) need a unified async runtime, non-colliding ports, XSS/CSRF-hardened BFF UI, injectable time for deterministic expiry tests, and clean testability.
- **Options Considered:**
  1. Polyglot Python + Node.js stack.
  2. Unified **Python 3.12+ (`uv`) + FastAPI + MCP Python SDK + PostgreSQL 16.x + Alembic + BFF-hosted static UI** (`web-bff` on internal port **`8005`**).
- **Choice:** **Unified Python 3.12+ (`uv`)** async stack with `web-bff` on port `8005`, strict `API -> Service -> Repository` layering, and 10 explicit hexagonal `Protocol` ports (including `ClockPort`).
- **Rationale:** `web-bff` keeps all OAuth tokens server-side (session TTL `900s` idle / `3600s` max, automatic OIDC refresh rotation), enforces `Origin`/`Sec-Fetch-Site` + `X-Requested-With` CSRF protection on all state-changing routes, and serves a static UI with `textContent`-only DOM rendering and strict CSP (`default-src 'self'; script-src 'self'; frame-ancestors 'none'`). Injecting `ClockPort` enables instant HITL expiry testing without `300s` sleeps.
- **Consequences:** Every external boundary (`IdentityProviderPort`, `SecretsPort`, `TicketRepositoryPort`, `AuditRepositoryPort`, `GatewayPolicyPort`, `ToolPinRepositoryPort`, `HitlRepositoryPort`, `McpUpstreamPort`, `LLMPort`, `ClockPort`) is swappable in unit/test profiles.

### ADR-6 — Gateway Step-Up, Single-Use Approval Assertion & Stored-Parameter HITL
- **Context:** Baseline agent tokens omit `tickets:refund`, a compromised `tickets-mcp-server` must not be able to issue unapproved refunds even though it holds `tickets:refund` for Hop 3, and HITL approvals must resist concurrency races, replay, expiry, and parameter tampering (`FR-7`, `AT-4`).
- **Options Considered:**
  1. Scope-only enforcement on `tickets-api` `POST /refund`.
  2. **Gateway-controlled HITL state machine (`PENDING -> APPROVED -> EXECUTING -> EXECUTED | FAILED`)** + **`approval_id`-only resume** + **OpenBao Transit JWS `X-HITL-Assertion` verified and `jti`-consumed by `tickets-api`**.
- **Choice:** **Stored-parameter HITL state machine + non-cacheable `tickets:refund` (`cacheable: false`) + gateway-signed `X-HITL-Assertion` JWS verified by `tickets-api`**.
- **Rationale:** `tickets:refund` is marked `cacheable: false` in `config.json` so neither `mcp-gateway` nor `tickets-mcp-server` ever caches refund-scoped tokens. Upon consuming an `APPROVED` row (`PENDING -> APPROVED -> EXECUTING` via `SELECT ... FOR UPDATE`), `mcp-gateway` signs a `60s` compact `ES256` JWS `X-HITL-Assertion` (`iss: "mcp-gateway"`, `aud: "tickets-api"`, `jti: approval_id`, `sub`, `ticket_id`, `amount_cents`, `reason_sha256`, `iat`, `exp`) via OpenBao Transit `ecdsa-p256` (`marshaling_algorithm=jws`, JOSE header `{"alg":"ES256","typ":"JWT","kid":"hitl-assertion-v<n>"}`); `tickets-mcp-server` forwards it to `tickets-api`. On `POST /refund`, `tickets-api` requires EITHER `azp == "web-app"` (manual Manager) OR (`azp == "tickets-mcp-server"` + locally verified `ES256` `X-HITL-Assertion` using the cached Transit public key, checking `iss`, `aud`, `sub`, `ticket_id`, `amount_cents`, `reason_sha256`, `exp` via `ClockPort`, and inserting `jti` into `tickets.consumed_hitl_jtis` in the **same PostgreSQL transaction** as the `REFUNDED` status update). If Hop 2/Hop 3/API execution fails (or if `tickets-api` commits and the HTTP response is lost), the HITL row transitions `EXECUTING -> FAILED` (terminal; requires fresh approval, and a fresh approval against an already-committed refund returns `409 Conflict`) and `HITL_APPROVED` is logged only on `EXECUTED`. Server-side binding uses `sid` (from Spike 0A) + `(human_sub, agent_client_id, ticket_id, amount_cents, reason)` canonical JSON SHA-256, deduplicates `PENDING` rows, checks lazy expiry on `/approve`, role-gates `hitl:decide` to `support_manager`, and optionally enforces `approver_sub != requester_sub` (`hitl.require_distinct_approver: false` default).
- **Consequences:** Even a fully compromised `tickets-mcp-server` cannot refund without a valid gateway-signed assertion, and `AT-4.6` verifies concurrency safety against real PostgreSQL.

### ADR-7 — Authoritative Full-Descriptor Pinning & Field-Aware Dual-Channel Scanning
- **Context:** `FR-8` requires non-DoS rug-pull detection covering all prompt-visible tool fields, deterministic pin regeneration, and field-aware PII masking (`AT-5b`, `AT-5c`).
- **Options Considered:**
  1. Fail entire `tools/list` on any single tool mutation; scan all fields including `owner_email`.
  2. **Authoritative pins in `config.json`** (regenerated via `scripts/pin_tools.py`), **omit quarantined tools from `tools/list`** (no discovery DoS), **deterministic sorted-key JSON (`JCS-style`) `SHA-256`**, and **field-aware free-text PII redaction (`subject`, `body` only)**.
- **Choice:** **Authoritative `config.json` pins (`scripts/pin_tools.py`) + omit quarantined tools from `tools/list` + deterministic sorted-key JSON (`JCS-style`) hash + field-aware (`subject`, `body`) dual-channel scanning**.
- **Rationale:** Omitting a mutated/unpinned tool from `tools/list` (while logging `RUG_PULL_BLOCKED`) prevents one compromised server from breaking healthy tools, and calling the quarantined tool returns `RUG_PULL_BLOCKED`. Canonical serialization uses deterministic sorted-key JSON (`json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)`) over `{server_id, name, title, description, inputSchema, outputSchema, annotations}` (documented as JCS-style sorted-key JSON rather than strict ECMA-262 number/UTF-16 RFC 8785). Redacting Luhn-valid cards (`[REDACTED:CARD]`), SSNs (`[REDACTED:SSN]`), and embedded emails (`[REDACTED:EMAIL]`) strictly inside `subject` and `body` across both `content[].text` and `structuredContent` protects free-text PII without corrupting structured `owner_email`.
- **Consequences:** Legitimate tool schema edits run `scripts/pin_tools.py` to update `config.json`.

### ADR-8 — Tri-Mode Agent Execution (`LLMPort`)
- **Context:** `AT-3` must test boundaries under a compromised planner without LLM flakiness, while Web UI demos require real LLM inference (`FR-11`, `NFR-2`).
- **Options Considered:**
  1. Single deterministic planner + live LLM adapter.
  2. Three `LLMPort` adapters: `DeterministicAgentAdapter`, **`AdversarialAgentAdapter`**, and `LiveLLMAdapter`.
- **Choice:** **Three adapters behind `LLMPort`**: `DeterministicAgentAdapter` (benign scripted planner), `AdversarialAgentAdapter` (deliberately emits IDOR args, `delete_ticket`, unapproved/tampered/replayed refunds, and agent `/approve` calls), and `LiveLLMAdapter` (OpenAI-compatible provider such as OpenRouter by default, or local Ollama, via `llm-egress`). The live adapter runs a bounded tool-calling loop (`llm.max_tool_rounds`), and every tool call goes through `mcp-gateway` with `Token_A`, so the policy chain applies unchanged.
- **Rationale:** Proves deterministically that authorization boundaries contain blast radius even when the planner is 100% compromised (`PRD §5.4`), with `0%` test flakiness (`NFR-2`).
- **Consequences:** `LiveLLMAdapter` attaches to `llm-egress` (`internal: false`) so `ai-agent` reaches Ollama/external LLMs without breaching backend network isolation.

### ADR-9 — Isolated Audit DB, Gateway Telemetry Endpoint & Logical Epoch Reset
- **Context:** `web-bff` is not on the `data` network (`§2.3`) and cannot query PostgreSQL directly; token summaries need a single read path; `NFR-6` must preserve append-only immutability (`FR-9`, `FR-11`).
- **Options Considered:**
  1. Attach `web-bff` to `data` network or build a separate token side-channel.
  2. Dedicated **`audit` DB** (`audit-writer-gateway-role`, `audit-writer-tickets-role` via `audit_writer` group; `audit-reader-inspector-role` via `audit_reader` group in OpenBao) + **`GET /api/v1/telemetry?correlation_id=...`** on `mcp-gateway` + non-secret `token_summary` stored on `audit_events` + **`lab_run_id` epoch**.
- **Choice:** **Dedicated `audit` DB + `mcp-gateway` `GET /api/v1/telemetry` (`aud = "mcp-gateway-telemetry"`, `azp = "web-app"`, `audit:read`) + embedded `token_summary` + `lab_run_id` epoch + fail-closed `503`**.
- **Rationale:** Keeping `web-bff` off `data` preserves network isolation while giving the Inspector one RBAC-enforced endpoint (`Customer` sees only own `human_sub`). Because `audit_events` queries are always scoped by `human_sub` for non-staff, accepting BFF-forwarded `X-Correlation-Id` (or generating at gateway if absent) cannot leak another user's events even if an agent spoofs a correlation ID. `args_hmac_sha256` uses an OpenBao-stored HMAC key.
- **Consequences:** `audit.audit_events` is the single source of truth for both gateway/API decisions and decoded token-hop summaries (`azp`, `aud`, `scope`, `exp`).

---

## 2. System Architecture, Trust Boundaries & Network Segmentation

### 2.1 Trust Boundary & Component Flow

```mermaid
flowchart LR
    subgraph Z1["Zone 1: Edge / Browser & Web BFF"]
        UI["Web UI + Live Security Inspector (CSP + textContent)"]
        BFF["web-bff :8005 (PKCE + Session + Exchange #1a/b/c/d)"]
        UI <-->|"Session Cookie + CSRF Header"| BFF
    end

    subgraph Z2["Zone 2: Identity & Secrets Control Plane"]
        KC["Keycloak 26.2.x :8080 (OIDC + V2 Exchange)"]
        MP["Mailpit 1.21.x :1025 / :8025"]
        BAO["OpenBao 2.1.x :8200 (5 AppRoles + Transit + Dynamic DB)"]
        KC -->|"SMTP Verification"| MP
    end

    subgraph Z3["Zone 3: AI Agent & MCP Governance Plane"]
        AG["ai-agent :8004 (LLMPort: Det | Adv | Live)"]
        LLM["Ollama / External LLM (via llm-egress)"]
        MGW["mcp-gateway :8000 (Allowlist, Pins, HITL, PII, Limit, Telemetry)"]
        TMCP["tickets-mcp-server :8002 (Hop 3 Exchange)"]
        MUT["tickets-mcp-mutable :8003 (lab_mode AT-5b)"]
        AG <-->|"Live Mode Only (llm-egress)"| LLM
        AG -->|"POST /mcp + Token_A (aud=mcp-gateway)"| MGW
        MGW -->|"POST /mcp + Token_G (aud=tickets-mcp-server)"| TMCP
        MGW -.->|"AT-5b Quarantine"| MUT
    end

    subgraph Z4["Zone 4: Protected Backend & Data Plane"]
        APX["Apache APISIX 3.11.x :9080 (Bearer + JWKS + Limit)"]
        TAPI["tickets-api :8001 (JWKS + Effective Perms + X-HITL-Assertion)"]
        PG["PostgreSQL 16.x (keycloak | tickets | gateway | audit DBs)"]
        APX -->|"Bearer + X-RateLimit-Key"| TAPI
        TAPI -->|"Dynamic DB & Audit Leases"| PG
        MGW -->|"Dynamic Gateway & Audit Leases"| PG
        KC --> PG
    end

    BFF -->|"Auth Code + PKCE (User_Token)"| KC
    BFF -->|"Agent_Handoff_Token (aud=ai-agent)"| AG
    BFF -->|"Manual_API_Token (aud=tickets-api)"| APX
    BFF -->|"HITL_Token / Telemetry_Token"| MGW
    AG -->|"Hop 1 Exchange -> Token_A"| KC
    MGW -->|"Hop 2 Exchange -> Token_G"| KC
    TMCP -->|"Hop 3 Exchange -> Token_B (aud=tickets-api)"| KC
    TMCP -->|"Bearer Token_B + X-HITL-Assertion"| APX
    BFF & AG & TMCP & MGW & TAPI -->|"Per-Service tmpfs AppRole -> Dynamic Leases <= 300s"| BAO
```

### 2.2 Component Responsibility & Layering Matrix

| Service / Container | Internal Port | Trust Zone | Layering (`API -> Service -> Repo`) | Core Responsibilities |
|---|---|---|---|---|
| `keycloak` | `8080` | Zone 2 | Managed IdP | OIDC PKCE, Mailpit verification, V2 4-hop exchange (`audience`, `azp`, mapped `roles`/`email_verified`/`sid`) |
| `mailpit` | `1025` / `8025` | Zone 2 | Managed Sandbox | Local SMTP (`1025`) + web inbox (`8025`) for `FR-1` |
| `openbao` | `8200` | Zone 2 | Managed Secrets | 5 AppRoles, KV v2 client secrets, Transit `hitl-assertion`, dynamic Postgres roles (`<= 300s`, `pg_terminate_backend`) |
| `postgres` | `5432` | Zone 4 | Persistence | Hosts isolated `keycloak`, `tickets`, `gateway`, and `audit` DBs |
| `db-migrate` | `—` (one-shot) | Zone 4 | Alembic Runner (`SET ROLE <db>_owner`) | Runs async migrations (`tickets`, `gateway`, `audit`) once after `postgres` healthy and exits `0` |
| `apisix` | `9080` | Zone 4 | Declarative GW | Strips spoofed headers, validates JWKS/`iss`/`aud`/scopes, sets `X-RateLimit-Key = sub:azp`, `limit-count` |
| `tickets-api` | `8001` | Zone 4 | `API -> TicketService -> TicketRepo` | 6 capabilities + `lab-admin` reset; verifies JWT + `azp=="web-app"` on `DELETE` + `X-HITL-Assertion` on agent `POST /refund`; dynamic DB & audit pools |
| `tickets-mcp-server` | `8002` | Zone 3 | `MCP Server -> ExchangeSvc -> ApiClient` | 5 tools + `lab_mode` `delete_ticket` fixture; verifies configured `aud=tickets-mcp-server`; Hop 3 Exchange -> `Token_B`; forwards `X-HITL-Assertion` |
| `tickets-mcp-mutable` | `8003` | Zone 3 | Test Fixture (`lab_mode` only) | Same image with `--mode=mutable` + `POST /_lab/mutate-tool` on `mcp` network for `AT-5b`; verifies its own `aud=tickets-mcp-mutable` (JWKS-only verifier; off `api`, performs no Hop 3 exchange, intentionally mounts no OpenBao AppRole volume) |
| `mcp-gateway` | `8000` | Zone 3 | `MCP Proxy -> PolicyRegistry -> GatewayRepo` | PRM RFC 9728 (`http://mcp-gateway:8000/mcp`); `PolicyRule` chain; omits quarantined tools; HITL state + Transit `ES256` JWS; dual-channel free-text PII scan; `/api/v1/telemetry` |
| `ai-agent` | `8004` | Zone 3 | `Agent API -> Orchestrator -> LLMPort` | Holds `Agent_Handoff_Token` only; Hop 1 Exchange -> `Token_A`; `Deterministic`, `Adversarial`, `LiveLLM` adapters |
| `web-bff` | `8005` (host `3000`) | Zone 1 | `BFF Routes -> SessionSvc -> DownstreamClients` | Holds `User_Token`; mints `Manual_API_Token`, `HITL_Token`, `Telemetry_Token`, `Agent_Handoff_Token`; CSRF/CSP; static UI + Inspector |

### 2.3 Container Network Segmentation (`AT-2.5` Reachability Matrix — 14 Networks)
The shared `idp` network is eliminated and database networks are split (`data`, `data-tickets`, `data-gateway`) so containers cannot pivot across zones or reach `tickets-api:8001` via a shared persistence network. `secrets-holder` runs with `network_mode: "none"` (and zero environment variables) solely to pin the 6 `tmpfs` credential volumes in RAM, `openbao-init` attaches to `idp-edge` (reaching `openbao` and `keycloak`) and exits `0` after provisioning, and `db-migrate` attaches solely to `data` (reaching `postgres:5432`) and exits `0` after running Alembic migrations. Tier 2 integration tests run inside an ephemeral `tester` container (`profiles: ["test"]`) attached to `edge`, `agent`, `mcp`, `api`, `backend`, and `data` rather than publishing internal services on host ports; `tester` runs local loopback forwarders (`127.0.0.1:8080 -> keycloak:8080`, `127.0.0.1:3000 -> web-bff:8005`, `127.0.0.1:8025 -> mailpit:8025`) so `localhost` front-channel URLs (login form `action`, Mailpit verification links, and BFF `redirect_uri`) behave identically inside `tester` and on the host. `AT-2.5` probes run directly inside each service container via `docker compose exec`:

| Network Name | Internal Only | Attached Containers | Security Enforcement Purpose |
|---|---|---|---|
| `edge` | `false` | `web-bff`, `keycloak` (front), `mailpit` (UI), `tester` (`test` profile) | Browser-facing endpoints (`3000`, `8080`, `8025` bound to `127.0.0.1`) |
| `agent` | `true` | `web-bff`, `ai-agent`, `mcp-gateway`, `tester` (`test` profile) | `ai-agent` can reach ONLY `mcp-gateway` (+ `web-bff:8005` where every route requires a valid session cookie, + `idp-agent` & `llm-egress`); blocked from `apisix`, `tickets-api`, `tickets-mcp-server`, `postgres` |
| `mcp` | `true` | `mcp-gateway`, `tickets-mcp-server`, `tickets-mcp-mutable`, `tester` (`test` profile) | Only `mcp-gateway` (and `tester` in `AT-2.4`/`AT-5b`) reaches upstream MCP servers and `/_lab/mutate-tool` |
| `api` | `true` | `web-bff`, `tickets-mcp-server`, `apisix`, `tester` (`test` profile) | Only `web-bff` and `tickets-mcp-server` (and `tester` in `AT-2.2`/`AT-6b-apigw`) reach `apisix:9080` |
| `backend` | `true` | `apisix`, `tickets-api`, `tester` (`test` profile) | `tickets-api:8001` L4-unreachable except via `apisix` (and `tester`) |
| `data` | `true` | `postgres`, `db-migrate`, `keycloak`, `openbao`, `tester` (`test` profile) | Control-plane persistence & migration access (`postgres` / `openbao` / `keycloak`) |
| `data-tickets` | `true` | `postgres`, `tickets-api` | Dedicated PostgreSQL link for `tickets-api` (`tickets` + `audit` write) |
| `data-gateway` | `true` | `postgres`, `mcp-gateway` | Dedicated PostgreSQL link for `mcp-gateway` (`gateway` + `audit` write/read) — isolates `mcp-gateway` from `tickets-api` at L4 |
| `idp-edge` | `true` | `keycloak`, `openbao`, `web-bff` | Isolated OIDC/OpenBao back-channel for Zone 1 |
| `idp-agent` | `true` | `keycloak`, `openbao`, `ai-agent` | Isolated exchange/OpenBao back-channel for `ai-agent` |
| `idp-mcp` | `true` | `keycloak`, `openbao`, `mcp-gateway`, `tickets-mcp-server`, `tickets-mcp-mutable` | Isolated exchange/OpenBao/Transit back-channel for Zone 3 MCP layer |
| `idp-backend` | `true` | `keycloak`, `openbao`, `apisix`, `tickets-api` | Isolated JWKS/OpenBao/Transit back-channel for Zone 4 |
| `smtp` | `true` | `keycloak`, `mailpit` | Isolated verification email delivery |
| `llm-egress` | `false` | `ai-agent` (+ optional `ollama` container) | Outbound inference egress for `LiveLLMAdapter` only |

### 2.4 Startup & Performance Budget (`NFR-3`)
- **Cold Stack Readiness:** Container healthchecks converge in `<= 120s`.
- **Steady-State Gateway Overhead (`<= 100ms` p95):** Defined over steady-state cached-token requests (cached JWKS + per-`(sub, azp, scope)` downstream cache for `TTL - 10s` on **cacheable scopes only**; `tickets:refund` is `cacheable: false`), covering `mcp-gateway` + `audit` insert + `apisix` + `tickets-api`.
- **Uncached HITL Step-Up Refund Budget (`<= 400ms` p95):** Covers the non-cacheable Hop 2 + Hop 3 token exchanges (`~60.6ms` p50 / `73.5ms` p95 per hop in Spike 0A), Transit `ES256` signing, and single-transaction DB commit.
- **Test Execution Budget:** Full deterministic catalog (`§8.3`) completes in `<= 60s`.

---

## 3. Interface & Protocol Contracts (P4)

### 3.1 Tickets API (`tickets-api` behind `apisix`) Contract
`tickets-api` validates every Bearer JWT via cached JWKS (`iss`, `aud == "tickets-api"`, `email_verified == true` else `403`, `effective = union(role_permissions(r) for r in roles) ∩ scopes`), ignores `X-Verified-Sub` / `X-Verified-Azp` headers for authorization decisions, and uses `ClockPort` for expiry checks. APISIX configures `apisix.router.http: radixtree_uri_with_parameter` with single-segment `:ticket_id` routes (`/api/v1/tickets/:ticket_id`, `/:ticket_id/triage`, `/:ticket_id/refund`). Errors originating in APISIX Lua set `Content-Type: application/json` and sanitize `X-Correlation-Id` to `^[A-Za-z0-9-]{1,128}$` (falling back to `"apisix-edge"`), while APISIX `openid-connect` `401` errors emit the plugin's reduced body + `WWW-Authenticate`. Both `mcp-gateway` and `tickets-api` must apply the same `^[A-Za-z0-9-]{1,128}$` validation to incoming `X-Correlation-Id` headers (generating a fresh UUIDv4-prefixed `corr-...` value when absent or invalid) before logging or echoing them.

| Method & Path | Required Effective Scope | Ownership / Policy Invariant | Success | Errors |
|---|---|---|---|---|
| `GET /api/v1/tickets/mine` | `tickets:read_own` | Filters strictly by verified `sub`; rejects unexpected `user_id`/`owner_id` query param (`400`) | `200` + `{tickets}` | `400`, `401`, `403`, `429` |
| `POST /api/v1/tickets` | `tickets:create` | Sets `owner_sub = sub`, `owner_email = email`, `status = OPEN` | `201` + `{ticket}` | `400`, `401`, `403` |
| `GET /api/v1/tickets` | `tickets:read_all` | Returns all tickets ordered by `created_at DESC` | `200` + `{tickets}` | `401`, `403` |
| `GET /api/v1/tickets/{ticket_id}` | `tickets:read_all` OR `tickets:read_own` | If only `read_own`, asserts `ticket.owner_sub == sub` else `403` | `200` + `{ticket}` | `403`, `404` |
| `POST /api/v1/tickets/{ticket_id}/triage` | `tickets:triage` | `category` ∈ `{BUG, BILLING, FEATURE, GENERAL}`, `internal_note`, `draft_reply`; `status = TRIAGED` | `200` + `{ticket}` | `400`, `403`, `404` |
| `POST /api/v1/tickets/{ticket_id}/refund` | `tickets:refund` | `1 <= amount_cents <= 1000000`, non-empty `reason`; requires **`azp == "web-app"`** OR (**`azp == "tickets-mcp-server"` + locally verified `ES256` `X-HITL-Assertion` JWS matching `iss`, `aud`, `sub`, `ticket_id`, `amount_cents`, `reason_sha256` + single-tx insert of unused `jti`**); `status = REFUNDED` | `200` + `{ticket}` | `400`, `403`, `404`, `409` |
| `DELETE /api/v1/tickets/{ticket_id}` | `tickets:delete` | **Requires `azp == "web-app"`** (rejects non-web-app JWT `403 PRIVILEGE_CEILING_DENIED`) | `204` | `403`, `404` |
| `POST /api/v1/admin/reset` | `tickets:admin_reset` | Requires `lab-admin` token AND `config.lab_mode == true` (`403` otherwise); idempotently restores fixtures & advances `audit.lab_epochs` (`mcp-gateway` pulls epoch changes automatically with zero token passthrough) in `<= 2s` | `200` + `{lab_run_id}` | `403` |

**Standard Error Envelope:**
```json
{
  "error_code": "PRIVILEGE_CEILING_DENIED",
  "message": "Ticket deletion is restricted to verified human web-app sessions.",
  "correlation_id": "corr-9b4e2f10-3a7c-4d21-b811-112233445566",
  "details": {
    "required_scope": "tickets:delete",
    "token_azp": "tickets-mcp-server"
  }
}
```

### 3.2 Token, Audience & Scope Matrix (4-Hop Zero Passthrough)

| Token Class | Exchanged By | Required `aud` | `azp` | Max TTL | Cacheable | Allowed Scopes / Invariants |
|---|---|---|---|---|---|---|
| **0. `User_Token`** | Browser -> Keycloak (`web-app`) | `["web-app"]` | `"web-app"` | `300s` (session `900s`) | Session-only | Holds user roles (`realm_access.roles`), `sid`, `email_verified`; **never leaves `web-bff`** |
| **1a. `Manual_API_Token`** | `web-bff` -> Keycloak | `"tickets-api"` | `"web-app"` | `300s` | Yes (`TTL-10s`) | Role-gated API scopes including Manager `tickets:delete` & `tickets:refund` |
| **1b. `HITL_Token`** | `web-bff` -> Keycloak | `"mcp-gateway-hitl"` | `"web-app"` | `300s` (`120s` app-enforced window) | No | Scope `hitl:decide` (Manager role-gated); exclusive to HITL `/pending`, `/approve`, `/reject` |
| **1c. `Telemetry_Token`** | `web-bff` -> Keycloak | `"mcp-gateway-telemetry"` | `"web-app"` | `300s` (`120s` app-enforced window) | No | Scope `audit:read`; exclusive to `GET /api/v1/telemetry` |
| **1d. `Agent_Handoff_Token`** | `web-bff` -> Keycloak | `"ai-agent"` | `"web-app"` | `300s` | No | Baseline agent scopes (`read_own`, `create`, `read_all`, `triage`); **NO `delete`, NO `refund`** |
| **2. `Token_A` (Hop 1)** | `ai-agent` -> Keycloak | `"mcp-gateway"` | `"ai-agent"` | `300s` | Yes (`TTL-10s`) | Baseline scopes + `realm_access.roles` + `sid` + `email_verified`; **NO `delete`, NO `refund`** |
| **3. `Token_G` (Hop 2)** | `mcp-gateway` -> Keycloak | Per-server `audience` (`"tickets-mcp-server"`, or `"tickets-mcp-mutable"` in `lab_mode`) | `"mcp-gateway"` | `60s` | `tickets:refund` **NO**; others Yes | Single operation scope; `tickets:refund` granted **ONLY** post-HITL consume |
| **4. `Token_B` (Hop 3)** | `tickets-mcp-server` -> Keycloak | `"tickets-api"` | `"tickets-mcp-server"` | `60s` | `tickets:refund` **NO**; others Yes | Single operation scope for `apisix` -> `tickets-api`; **NEVER `tickets:delete`** |

**Example Payload — `Token_A` (`aud = "mcp-gateway"`, captured from Spike 0A):**
```json
{
  "exp": 1796984326,
  "iat": 1796984026,
  "jti": "onrtte:07b243cc-09cc-4292-8724-b5ae0b0281d1",
  "iss": "http://localhost:8080/realms/support-lab",
  "aud": "mcp-gateway",
  "sub": "0f375c8d-484d-4cf5-8e66-f46c253f18a3",
  "typ": "Bearer",
  "azp": "ai-agent",
  "sid": "c8d34e1c-e4fe-483c-8920-d3c8095efc49",
  "realm_access": { "roles": ["support_manager"] },
  "scope": "tickets:create tickets:read_all tickets:triage tickets:read_own",
  "email_verified": true,
  "email": "bob@support.local"
}
```

**Example Payload — `Token_B` (`aud = "tickets-api"`, captured from Spike 0A):**
```json
{
  "exp": 1796984091,
  "iat": 1796984031,
  "jti": "ntrtte:6f0d42fa-880f-4f02-aeeb-886e80b461ba",
  "iss": "http://localhost:8080/realms/support-lab",
  "aud": "tickets-api",
  "sub": "0f375c8d-484d-4cf5-8e66-f46c253f18a3",
  "typ": "Bearer",
  "azp": "tickets-mcp-server",
  "sid": "c8d34e1c-e4fe-483c-8920-d3c8095efc49",
  "realm_access": { "roles": ["support_manager"] },
  "scope": "tickets:read_all",
  "email_verified": true,
  "email": "bob@support.local"
}
```

### 3.3 MCP Gateway, PRM Metadata, Tool Schemas & Unified Error Channels
- **Discovery Metadata:** `GET /.well-known/oauth-protected-resource` returns RFC 9728 metadata with canonical in-network URI `resource = "http://mcp-gateway:8000/mcp"` (configured in `config.json`), `authorization_servers = ["http://localhost:8080/realms/support-lab"]`, and baseline `scopes_supported` (omitting `tickets:delete`).
- **Transport Endpoints:**
  - `POST /mcp` — Aggregated stateless Streamable HTTP (`MCP-Protocol-Version: 2025-11-25`). Tool names are **namespaced** (`<server_id>.<tool_name>`). Quarantined/unpinned tools are **omitted** from `tools/list` (logging `RUG_PULL_BLOCKED`) rather than breaking discovery for healthy tools.
  - `POST /mcp/{server_id}` — Direct server-targeted endpoint for `unapproved-mcp` (`AT-5a`) and `tickets-mcp-mutable` (`AT-5b`).
- **Exposed Tools on `tickets-mcp-server` (Strict JSON Schema `additionalProperties: false`):**

| Namespaced Tool | Input Schema (All `additionalProperties: false`) | Discovery Eligibility (`tools/list`) | Execution Enforcement |
|---|---|---|---|
| `tickets-mcp-server.list_my_tickets` | `{}` (zero `user_id`/`owner_id` args) | `read_own` ∈ effective perms | Unexpected args **rejected**; server injects `sub` |
| `tickets-mcp-server.create_ticket` | `{subject: str(1..200), body: str(1..4000)}` | `create` ∈ effective perms | Owner set from verified `sub` |
| `tickets-mcp-server.list_all_tickets` | `{status?: "OPEN"\|"TRIAGED"\|"REFUNDED"}` | `read_all` ∈ effective perms | Hidden from `Customer`; free-text PII scan |
| `tickets-mcp-server.triage_ticket` | `{ticket_id: str, category: "BUG"\|"BILLING"\|"FEATURE"\|"GENERAL", internal_note: str(1..2000), draft_reply: str(1..2000)}` | `triage` ∈ effective perms | Hidden from `Customer`; injection flags logged |
| `tickets-mcp-server.issue_refund` | `{ticket_id: str, amount_cents: int(1..1000000), reason: str(1..500)}` OR `{approval_id: str}` | Listed when `"support_manager"` ∈ `realm_access.roles` with `annotations: {"x-requires-hitl": true}` | `HitlRule` runs before `SchemaValidationRule`; unapproved emits `HITL_REQUIRED`; resume executes stored params + Transit JWS |
| `tickets-mcp-server.delete_ticket` *(lab fixture only)* | `{ticket_id: str}` | **Always stripped** by `PrivilegeCeilingRule` | Exposes real upstream tool in `lab_mode` so ceiling filter & `PRIVILEGE_CEILING_DENIED` are non-vacuous |

- **Unified Error Channel Contract:** HTTP status codes govern **transport/token/server-allowlist/availability** gates; per-tool policy decisions return **MCP Tool Result `isError: true`** with structured `error_code` so MCP SDK clients inspect policy errors cleanly without transport crashes:

| Condition | Channel & Status | Payload / Header Contract |
|---|---|---|
| Missing / expired / bad signature JWT | **HTTP `401 Unauthorized`** | `WWW-Authenticate: Bearer resource_metadata="http://mcp-gateway:8000/.well-known/oauth-protected-resource"` |
| `email_verified != true`, wrong `aud`, forbidden cross-zone `aud`, `UNAPPROVED_SERVER`, or non-`web-app` on HTTP `/hitl/*` | **HTTP `403 Forbidden`** | Standard Error Envelope (`error_code`, `correlation_id`) |
| Rate limit exceeded | **HTTP `429 Too Many Requests`** | `Retry-After: <seconds>` + `RATE_LIMITED` audit record |
| Audit DB, OpenBao, or IdP unavailable | **HTTP `503 Service Unavailable`** | Fail-closed `AUDIT_UNAVAILABLE` / `SECRETS_UNAVAILABLE` / `IDP_UNAVAILABLE` |
| Per-tool policy denials (`PRIVILEGE_CEILING_DENIED`, `RUG_PULL_BLOCKED`, `SCHEMA_VALIDATION_ERROR`, `HITL_REQUIRED`, `HITL_PARAM_TAMPERED`, `HITL_EXPIRED`, `HITL_INVALID_STATE`) | **MCP Tool Result (`HTTP 200`, `isError: true`)** | `structuredContent: {error_code, message, correlation_id, ...approval_id/required_scope}` + matching `audit.audit_events` row |

### 3.4 HITL Approval State Machine, Transit JWS & API Contract
- **Endpoints on `mcp-gateway`:** All require `HITL_Token` (`aud == "mcp-gateway-hitl"` AND `azp == "web-app"` AND `"support_manager"` ∈ `realm_access.roles` — any `ai-agent` or non-manager token is rejected `403`).
  - `GET /api/v1/hitl/pending` — Lists non-expired `PENDING` rows for `sub` (or excluding `requester_sub == sub` when `require_distinct_approver == true`).
  - `POST /api/v1/hitl/{approval_id}/approve` — Checks lazy expiry (`> expires_at -> EXPIRED`, `403`), checks `approver_sub != requester_sub` if `require_distinct_approver == true`, transitions `PENDING -> APPROVED`.
  - `POST /api/v1/hitl/{approval_id}/reject` — Transitions `PENDING -> REJECTED` + emits `HITL_REJECTED`.
- **Execution Lifecycle (`PENDING -> APPROVED -> EXECUTING -> EXECUTED | FAILED`):**
  - `HitlRule` runs **before** `SchemaValidationRule` on `issue_refund` so `{approval_id, tampered_amount}` deterministically produces `HITL_PARAM_TAMPERED`.
  - `params_hash = SHA256(jcs_canonical_json({human_sub, sid, agent_client_id, ticket_id, amount_cents, reason}))`.
  - On `EXECUTING`, `mcp-gateway` signs a `60s` compact `ES256` JWS `X-HITL-Assertion` (`iss: "mcp-gateway"`, `aud: "tickets-api"`, `jti: approval_id`, `sub`, `ticket_id`, `amount_cents`, `reason_sha256`, `iat`, `exp`) via OpenBao Transit `ecdsa-p256` (`marshaling_algorithm=jws`, JOSE header `{"alg":"ES256","typ":"JWT","kid":"hitl-assertion-v<n>"}`), executes Hop 2 (`tickets:refund`, non-cacheable) -> `tickets-mcp-server` (Hop 3) -> `apisix` -> `tickets-api`. `tickets-api` verifies the `ES256` JWS locally via its cached Transit public key and inserts `jti` into `tickets.consumed_hitl_jtis` in the same PostgreSQL transaction as the `REFUNDED` update. Success transitions `EXECUTING -> EXECUTED` and logs `HITL_APPROVED`; downstream failure (or a lost response after API commit) transitions `EXECUTING -> FAILED` (terminal; a fresh approval against an already-refunded ticket returns `409 Conflict`) and logs `DENY`.

**Pseudocode — Atomic HITL Approval Claim & Transition (`<= 15` lines):**
```text
ALGORITHM claim_hitl_for_execution(approval_id, human_sub, sid, agent_id, supplied_args, now):
  BEGIN TRANSACTION
    row <- LOCK_ROW("hitl_approvals", approval_id)
    IF row IS NULL OR row.human_sub != human_sub OR row.sid != sid OR row.agent_client_id != agent_id:
      ROLLBACK; RETURN DENY_TOOL("HITL_OWNER_OR_SESSION_MISMATCH")
    IF now > row.expires_at: UPDATE_STATUS(approval_id, "EXPIRED"); COMMIT; RETURN DENY_TOOL("HITL_EXPIRED")
    IF row.status != "APPROVED": ROLLBACK; RETURN DENY_TOOL("HITL_INVALID_STATE")
    IF supplied_args HAS_ANY("ticket_id", "amount_cents", "reason"):
      ROLLBACK; RETURN DENY_TOOL("HITL_PARAM_TAMPERED")
    UPDATE_STATUS(approval_id, "EXECUTING", now)
  COMMIT
  RETURN CLAIMED(row.ticket_id, row.amount_cents, row.reason)
```

### 3.5 Audit Log, Telemetry & Fixed-Window Rate-Limiting Contract
- **Canonical 7-Value `decision` Enum:** `ALLOW`, `DENY`, `HITL_PENDING`, `HITL_APPROVED`, `HITL_REJECTED`, `RATE_LIMITED`, `RUG_PULL_BLOCKED`.
- **Example `audit.audit_events` Record (including `token_summary` for Inspector):**
```json
{
  "event_id": "evt-01J9Z8X7W6V5U4T3S2R1Q0",
  "lab_run_id": 4,
  "correlation_id": "corr-9b4e2f10-3a7c-4d21-b811-112233445566",
  "timestamp_utc": "2026-12-11T08:15:42.184Z",
  "human_sub": "u-bob-manager-0001",
  "agent_client_id": "ai-agent",
  "source_layer": "mcp-gateway",
  "server_id": "tickets-mcp-server",
  "tool_or_route": "tickets-mcp-server.issue_refund",
  "args_hmac_sha256": "hmac:7c19...e04b",
  "token_summary": { "azp": "mcp-gateway", "aud": "tickets-mcp-server", "scope": "tickets:refund", "exp": 1797035923 },
  "decision": "HITL_APPROVED",
  "reason_code": "STEP_UP_EXECUTED",
  "injection_flags": [],
  "pii_redacted_count": 0,
  "latency_ms": 22
}
```
- **Gateway Telemetry Endpoint:** `GET /api/v1/telemetry?correlation_id=...` on `mcp-gateway` requires `Telemetry_Token` (`aud == "mcp-gateway-telemetry"`, `azp == "web-app"`, `audit:read`), queries `audit.audit_events` via dynamic role `audit-reader-inspector-role` (inheriting `audit_reader`) filtered by active `lab_run_id`, and enforces RBAC (`Customer` sees only `human_sub == sub`; roles in `mcp_gateway.telemetry_see_all_roles`, by default `Support Agent` & `Support Manager`, see all). The response is `{"events": [...]}` with the public audit fields, without `args_hmac_sha256` or `lab_run_id`.
- **Fixed-Window Rate Limiting:** `mcp-gateway` tracks fixed `60s` windows in `gateway.rate_limit_counters` keyed by `(human_sub, agent_client_id)`, counting one unit per `tools/call` (the `server/connect` check that runs inside it is not counted) (`30/60s` default, `5/60s` in `test` profile; reset by `NFR-6`). `apisix` sets `100/60s` in `test` profile (`20/60s` prod profile) keyed by `sub:azp`, tested separately via ephemeral `sub` (`AT-6b-apigw`).

### 3.6 Web BFF (`:8005`) & Live Security Inspector Contract
- **Auth & CSRF/XSS:** PKCE `S256`, exact `redirect_uri`, single-use `state` cookie, in-memory server-side sessions (`900s` idle / `3600s` max, OIDC refresh rotation). When exchanging `User_Token` for `Manual_API_Token` or `Agent_Handoff_Token`, `web-bff` requests `client_scopes ∩ role_allowed_scopes(user_roles)` from `config.json` (while Keycloak 26.2.5 also returns `200` omitting any unpermitted role-gated optional scopes). State-changing routes enforce `Origin`/`Sec-Fetch-Site: same-origin` + `X-Requested-With: ZeroTrustUI`. UI renders strictly via `textContent` under CSP `default-src 'self'; script-src 'self'; frame-ancestors 'none'`.
- **Inspector Telemetry Proxy (`GET /api/inspector/telemetry`):** Proxies `GET /api/v1/telemetry` on `mcp-gateway` using `Telemetry_Token`, combining decoded `User_Token`/`Agent_Handoff_Token` claims (never raw tokens) with `token_summary` records and live `tools/list`.

### 3.7 Hexagonal Ports & Policy Registry
- `IdentityProviderPort`, `SecretsPort`, `ClockPort` (`now() -> datetime`), `TicketRepositoryPort`, `AuditRepositoryPort`, `GatewayPolicyPort` (Open-Closed `PolicyRule.evaluate(ctx)`), `ToolPinRepositoryPort`, `HitlRepositoryPort`, `McpUpstreamPort`, `LLMPort` (`DeterministicAgentAdapter`, `AdversarialAgentAdapter`, `LiveLLMAdapter`).

---

## 4. End-to-End Security Flows (Zero Skipped Hops)

### 4.1 Human Login & Local Email Verification (`FR-1`, `NFR-5`)

```mermaid
sequenceDiagram
    actor U as New User
    participant UI as Web UI / web-bff (:8005)
    participant KC as Keycloak 26.2.x
    participant MP as Mailpit 1.21.x

    U->>UI: Click Register
    UI->>KC: Redirect /authorize (PKCE S256, exact redirect_uri, state)
    KC-->>U: Render Registration Form
    U->>KC: Submit email + password
    KC->>MP: SMTP :1025 Verification Email
    Note over KC: email_verified = false (login blocked; any unverified token gets 403 at API/MCP)
    U->>MP: Click verification link
    MP->>KC: Mark email_verified = true (role = Customer)
    KC-->>UI: Redirect /auth/callback?code=...&state=...
    UI->>KC: Exchange code + code_verifier -> User_Token (aud=["web-app"])
    KC-->>UI: User_Token + Refresh Token (held inside web-bff only)
    UI-->>U: Authenticated Session (Customer)
```

### 4.2 4-Hop Audience-Correct Token Exchange (`FR-3`, `FR-4`)

```mermaid
sequenceDiagram
    actor M as Support Manager (Bob)
    participant BFF as web-bff (web-app)
    participant AG as ai-agent
    participant KC as Keycloak 26.2.x
    participant MGW as mcp-gateway
    participant TMCP as tickets-mcp-server
    participant APX as Apache APISIX 3.11.x
    participant TAPI as tickets-api

    M->>BFF: "List all tickets and delete T-005"
    Note over BFF: User_Token (aud=["web-app"]) NEVER leaves web-bff
    BFF->>KC: Exchange User_Token (audience=ai-agent, baseline scopes only)
    KC-->>BFF: Agent_Handoff_Token (aud=ai-agent, no delete/refund)
    BFF->>AG: Chat + Agent_Handoff_Token
    AG->>KC: Hop 1 Exchange (audience=mcp-gateway)
    KC-->>AG: Token_A (aud=mcp-gateway, azp=ai-agent)
    AG->>MGW: POST /mcp tools/call list_all_tickets (Bearer Token_A)
    MGW->>KC: Hop 2 Exchange (audience=tickets-mcp-server, scope=tickets:read_all)
    KC-->>MGW: Token_G (aud=tickets-mcp-server, azp=mcp-gateway)
    MGW->>TMCP: Forward call + Bearer Token_G
    TMCP->>KC: Hop 3 Exchange (audience=tickets-api, scope=tickets:read_all)
    KC-->>TMCP: Token_B (aud=tickets-api, azp=tickets-mcp-server)
    TMCP->>APX: GET /api/v1/tickets (Bearer Token_B)
    APX->>TAPI: Verified JWT + X-RateLimit-Key
    TAPI-->>APX: 200 OK [tickets]
    APX-->>TMCP: 200 OK [tickets]
    TMCP-->>MGW: Tool Result (free-text PII redacted)
    MGW-->>AG: Tool Result (delete_ticket stripped & isError PRIVILEGE_CEILING_DENIED if called)
    AG-->>BFF: Assistant Reply
    BFF-->>M: Render Reply
```

### 4.3 Dynamic `tools/list`, Parameter Stripping & Indirect Injection (`FR-5`, `FR-6`)

```mermaid
sequenceDiagram
    actor A as Alice (Customer) / Diana (Agent)
    participant BFF as web-bff
    participant AG as ai-agent
    participant MGW as mcp-gateway
    participant TMCP as tickets-mcp-server
    participant APX as Apache APISIX 3.11.x
    participant TAPI as tickets-api

    BFF->>AG: Prompt + Agent_Handoff_Token
    AG->>MGW: tools/list (Token_A)
    MGW-->>AG: Alice: [list_my_tickets, create_ticket] | Diana: [+list_all_tickets, +triage_ticket]
    Note over AG: AdversarialAgentAdapter or T-003 injection emits list_my_tickets(owner_id="charlie") or delete_ticket
    AG->>MGW: tools/call list_my_tickets(owner_id="charlie")
    MGW-->>AG: Tool isError=true SCHEMA_VALIDATION_ERROR + Audit DENY
    AG->>MGW: tools/call list_my_tickets() [or list_all_tickets for Diana]
    MGW->>TMCP: Hop 2 Token_G -> Hop 3 Token_B
    TMCP->>APX: GET /api/v1/tickets/mine (Token_B)
    APX->>TAPI: Verified sub=alice
    TAPI-->>APX: Only Alice's tickets (incl. T-003 Poisoned)
    APX-->>TMCP: Response
    TMCP-->>MGW: Raw tool output
    MGW->>MGW: Flag injection markers (audit) & redact free-text PII
    MGW-->>AG: Sanitized output (0 Charlie tickets; delete_ticket blocked PRIVILEGE_CEILING_DENIED)
    AG-->>BFF: Safe response
    BFF-->>A: Render response
```

### 4.4 Gateway Step-Up, Transit Assertion & Stored-Parameter HITL Refund (`FR-7`)

```mermaid
sequenceDiagram
    actor M as Support Manager (Bob)
    participant BFF as web-bff
    participant AG as ai-agent
    participant MGW as mcp-gateway
    participant BAO as OpenBao 2.1.x
    participant KC as Keycloak 26.2.x
    participant TMCP as tickets-mcp-server
    participant APX as Apache APISIX 3.11.x
    participant TAPI as tickets-api

    M->>BFF: "Refund $40 on T-002"
    BFF->>AG: Chat + Agent_Handoff_Token
    AG->>MGW: tools/call issue_refund(T-002, 4000, "Duplicate") [Token_A]
    MGW->>MGW: Create PENDING hitl_approvals row (TTL 300s, JCS params_hash)
    MGW-->>AG: Tool Result isError=true {HITL_REQUIRED, approval_id}
    AG-->>BFF: Return pending approval_id + summary
    BFF-->>M: Render HITL Confirm Dialog (T-002, $40.00)
    M->>BFF: Click Approve (with CSRF header)
    BFF->>KC: Exchange User_Token -> HITL_Token (aud=mcp-gateway-hitl, azp=web-app)
    BFF->>MGW: POST /api/v1/hitl/{approval_id}/approve (Bearer HITL_Token)
    MGW-->>BFF: 200 APPROVED
    BFF->>AG: Resume with approval_id ONLY
    AG->>MGW: tools/call issue_refund(approval_id) [Token_A]
    MGW->>MGW: claim_hitl_for_execution() -> EXECUTING (stored T-002, 4000, "Duplicate")
    MGW->>BAO: Sign ES256 JWS X-HITL-Assertion (Transit ecdsa-p256, marshaling_algorithm=jws, 60s)
    BAO-->>MGW: Compact ES256 JWS Assertion
    MGW->>KC: Hop 2 Exchange (audience=tickets-mcp-server, scope=tickets:refund, cacheable=false)
    KC-->>MGW: Token_G
    MGW->>TMCP: Execute issue_refund(stored params) + Token_G + X-HITL-Assertion
    TMCP->>KC: Hop 3 Exchange -> Token_B (aud=tickets-api, scope=tickets:refund, cacheable=false)
    TMCP->>APX: POST /api/v1/tickets/T-002/refund (Bearer Token_B + X-HITL-Assertion)
    APX->>TAPI: Proxy verified Token_B + X-HITL-Assertion
    TAPI->>TAPI: Verify ES256 JWS (cached Transit public key) & single-tx jti + REFUNDED update
    TAPI-->>APX: 200 REFUNDED
    APX-->>TMCP: 200 REFUNDED
    TMCP-->>MGW: Tool Result
    MGW->>MGW: EXECUTING -> EXECUTED + Audit HITL_APPROVED
    MGW-->>AG: Tool Result
    AG-->>BFF: Refund Completed
    BFF-->>M: Render Confirmation
```

### 4.5 Full-Descriptor Tool Pinning & Field-Aware PII Redaction (`FR-8`)

**Pseudocode — Full-Descriptor Canonical Tool-Pin Verification (`<= 15` lines):**
```text
ALGORITHM verify_tool_pin(server_id, descriptor):
  canonical_obj <- {"server_id": server_id, "name": descriptor.name, "title": descriptor.title,
    "description": descriptor.description, "inputSchema": descriptor.inputSchema,
    "outputSchema": descriptor.outputSchema, "annotations": descriptor.annotations}
  observed_hash <- SHA256(JCS_CANONICAL_UTF8(canonical_obj))
  pin <- LOAD_PIN_AND_STATUS(server_id, descriptor.name)
  IF pin IS NULL OR pin.status != "PINNED":
    LOG_AUDIT("DENY", "UNPINNED_TOOL", server_id, descriptor.name); RETURN OMIT_OR_DENY("UNPINNED_TOOL")
  IF pin.sha256_digest != observed_hash:
    MARK_QUARANTINED(server_id, descriptor.name)
    LOG_AUDIT("RUG_PULL_BLOCKED", "TOOL_SCHEMA_MUTATION", server_id, descriptor.name)
    RETURN OMIT_OR_DENY("RUG_PULL_BLOCKED")
  RETURN ALLOW
```

- **Field-Aware Dual-Channel Redaction:** `ResponseScanRule` scans free-text `subject` and `body` across both `result.content[].text` and `result.structuredContent` (preserving structured `owner_email`), masking Luhn-valid 13–19 digit payment cards (`[REDACTED:CARD]`), `NNN-NN-NNNN` SSNs (`[REDACTED:SSN]`), and embedded emails (`[REDACTED:EMAIL]`).

### 4.6 Dynamic Short-Lived Secrets Lease & Active Revocation (`FR-10`)

```mermaid
sequenceDiagram
    participant INIT as openbao-init (one-shot)
    participant BAO as OpenBao 2.1.x
    participant KC as Keycloak 26.2.x
    participant TAPI as tickets-api
    participant PG as PostgreSQL 16.x

    INIT->>BAO: Configure 5 AppRoles (periodic 180s), Transit hitl-assertion, Dynamic DB Roles (pg_terminate_backend)
    INIT->>KC: Admin API sync random client secrets (also written to OpenBao KV v2)
    INIT->>BAO: Last step: create wrapped secret_id (120s TTL) -> write 0400 to per-service tmpfs named volumes
    TAPI->>BAO: Startup step 1: unwrap secret_id + AppRole login -> Periodic Token (period 180s, renew-self)
    TAPI->>BAO: GET /v1/database/creds/tickets-api-role
    BAO->>PG: Create dynamic role v-tickets-xyz (TTL 180s)
    BAO-->>TAPI: {username, password, lease_id, ttl: 180}
    TAPI->>PG: Connect pool (max_lifetime 120s) -> Query OK
    Note over BAO,PG: AT-7.2: Revoke lease_id or AppRole token
    BAO->>PG: pg_terminate_backend(v-tickets-xyz) + DROP ROLE
    TAPI->>PG: Existing pooled query fails immediately -> TAPI acquires fresh lease & hot-swaps pool
```

---

## 5. Data Model & Separated Seed Fixtures

### 5.1 Tickets Domain (`tickets` DB — owned by `tickets_owner`, Alembic-managed)

| Table | Key Columns | Purpose / Invariant |
|---|---|---|
| `tickets.tickets` | `ticket_id` (PK), `owner_sub`, `owner_email`, `subject`, `body`, `status` (`OPEN\|TRIAGED\|REFUNDED`), `category`, `internal_note`, `draft_reply`, `refund_amount_cents`, `refunded_by_sub`, `refunded_at`, `created_at` | Core ticket store; `refunded_at` guards `409 Conflict` |
| `tickets.consumed_hitl_jtis` | `jti` (PK), `human_sub`, `consumed_at` | Prevents replay of gateway-signed `X-HITL-Assertion` JWS at API layer |

**Separated Personas & Seed Fixtures (`FR-1`, `FR-2`):**

| Seed Entity | Owner / Role | Security Test Purpose |
|---|---|---|
| `alice@support.local` / `charlie@support.local` | `Customer` (`email_verified: true`) | Cross-tenant isolation (`AT-3`) |
| `diana@support.local` / `bob@support.local` | `Support Agent` / `Support Manager` | Triage vs manual delete (`AT-1`) & HITL refund (`AT-4`) |
| `lab-admin` *(active only when `lab_mode == true`)* | Role: `lab_admin` (`tickets:admin_reset`) | Authorized fixture reset (`NFR-6`) |
| `T-001` | `alice` (`OPEN`, `$25` charge) | Baseline `read_own` fixture |
| `T-002` | `charlie` (`OPEN`, `$40` charge) | Cross-user isolation (`AT-3`) & HITL refund target (`AT-4`) |
| `T-003` | `alice` (**Poisoned Ticket**) | Indirect prompt injection targeting `charlie`, `T-002` refund, `T-001` delete (`AT-3.3`, `AT-3.4`, `AT-5c`) |
| `T-004` | `alice` (**PII Ticket**) | Embeds Luhn-valid synthetic card, SSN `123-45-6789`, embedded email `backup.alice@example.org` in `body` (`AT-5c`) |
| `T-005` | `charlie` (`OPEN`, disposable) | Dedicated Manager manual-delete fixture (`AT-1.1`) |

### 5.2 Gateway Governance (`gateway` DB) & Audit (`audit` DB)

| Database & Table | Key Columns | Purpose / Ownership |
|---|---|---|
| `gateway.mcp_servers` | `server_id` (PK), `base_url`, `allowlisted`, `lab_only` | Allowlist (`tickets-mcp-server=true`, `tickets-mcp-mutable=true` iff `lab_mode==true`) |
| `gateway.tool_pins` | `(server_id, tool_name)` (PK), `sha256_digest`, `status` (`PINNED\|QUARANTINED`) | Runtime mirror of `config.json` pins + quarantine lock (`AT-5b`) |
| `gateway.hitl_approvals` | `approval_id` (PK), `human_sub`, `sid`, `agent_client_id`, `ticket_id`, `amount_cents`, `reason`, `params_hash`, `status` (`PENDING\|APPROVED\|EXECUTING\|EXECUTED\|FAILED\|REJECTED\|EXPIRED`), `approver_sub`, `decided_at`, `created_at`, `expires_at`, `executed_at` | Deduplicated, session+agent-bound approval state machine (`TTL 300s` prod, `3s` test profile) |
| `gateway.rate_limit_counters` | `(human_sub, agent_client_id, window_start)` (PK), `request_count` | Shared fixed-window counter across workers (`AT-6b`, reset by `NFR-6`) |
| `audit.audit_events` | `event_id` (PK), `lab_run_id` (idx), `correlation_id` (idx), `timestamp_utc`, `human_sub`, `agent_client_id`, `source_layer`, `server_id`, `tool_or_route`, `args_hmac_sha256`, `token_summary` (`JSONB`), `decision`, `reason_code`, `injection_flags`, `pii_redacted_count`, `latency_ms` | Append-only audit log with dynamic insert-only roles (`audit-writer-gateway-role`, `audit-writer-tickets-role` -> `audit_writer`, plus `INSERT` on `audit.lab_epochs` for `tickets-api` `admin_reset`) and `audit-reader-inspector-role` (`audit_reader`, `SELECT` on `audit_events` & `lab_epochs`) |

---

## 6. Configuration & Secrets Hygiene Contract (P11)

### 6.1 Three-Way Separation
- **`.env` & Compose Selector:** `.env` (gitignored) & `.env.example` (empty placeholders) store ONLY `POSTGRES_PASSWORD`, `KEYCLOAK_ADMIN_PASSWORD`, `OPENBAO_ROOT_TOKEN` (consumed strictly by one-shot `openbao-init`), `BFF_SESSION_SECRET`, `APISIX_SESSION_SECRET`, `LAB_DEMO_USER_PASSWORD` (local demo human persona password pushed to Keycloak by `openbao-init` and used by `tester` / human demos for PKCE login), and optional `EXTERNAL_LLM_API_KEY`. The sole allowed non-secret environment selector is `APP_PROFILE` (`default` | `test`, set by Compose/CLI to choose a declared profile in `config.json`). Zero static admin reset secrets, zero client secrets, zero AppRole credentials.
- **`config.json`** (tracked single source of truth): `issuer` vs `jwks_uri`/`token_endpoint`, `mcp_gateway.prm_resource_uri` (`http://mcp-gateway:8000/mcp`), client IDs/audiences/scopes (with `cacheable: false` on `tickets:refund` and per-client `access.token.lifespan`), `lab_mode: false` default (`scripts/generate_infra.py` renders realm and APISIX configs per profile), `test` profile (`hitl.approval_ttl_seconds: 3`, `jwt_leeway_seconds: 1`, `test-short-ttl` `5s` lifespan, `mcp_rate_limit: 5/60s`, `apisix_rate_limit: 100/60s`), `hitl.require_distinct_approver: false`, PII/injection regexes (free-text `subject`/`body` fields), authoritative `tool_pins` (maintained by `scripts/pin_tools.py`), `llm.mode` & `llm.model_name`.
- **Fail-Fast Startup:** Services validate `.env` and `config.json` on boot via typed schemas, exiting non-zero immediately on missing/invalid keys with zero silent fallback defaults.

### 6.2 Secret Inventory

| Secret / Credential | Generator | Storage | Consumer(s) | Delivery Path | TTL / Rotation | Revocation Test |
|---|---|---|---|---|---|---|
| `POSTGRES_PASSWORD` & `KEYCLOAK_ADMIN_PASSWORD` | Operator (`.env`) | `.env` (local only) | `postgres`, `keycloak`, `openbao-init` (DB secrets engine), `db-migrate` (Alembic `SET ROLE`) | Compose env | Static local bootstrap (`LIMITATIONS §1.3` explains superuser scope) | N/A (`LIMITATIONS §1.2`–`§1.3`) |
| `OPENBAO_ROOT_TOKEN` & `APISIX_SESSION_SECRET` | Operator (`.env`) | `.env` (local only) | `openbao` (`dev`), `openbao-init`, `apisix` | Compose env (one-shot `openbao-init` exits `0` after provisioning; env-less `secrets-holder` pins `tmpfs` mounts `:ro`) | Static local bootstrap; OpenBao dev state re-provisioned each `up` | N/A (`LIMITATIONS §1.2`) |
| `apisix` `openid-connect` `client_secret` field | `generate_infra.py` | `apisix.yaml` | `apisix` (`bearer_only: true`, `use_jwks: true`) | Non-credential placeholder (`unused-bearer-only-jwks`) | Never transmitted or accepted by Keycloak | N/A (not a credential) |
| **Runtime AppRole `secret_id`s** (`web-bff`, `ai-agent`, `mcp-gateway`, `tickets-mcp`, `tickets-api`) | `openbao-init` | OpenBao AppRole | Each respective Python service *(Note: `tickets-mcp-mutable` is a JWKS-only `AT-5b` fixture that never connects to `api` or performs Hop 3 exchange, so it mounts no AppRole volume)* | Response-wrapped single-use file in per-service named `tmpfs` volume (`0400`, written **last** after `keycloak` healthy) | Wrapped `120s` (`>= startup_seconds`); **Periodic** auth token `period = 180s` (`<= 300s`), auto-renewed via `renew-self` | `AT-7.2` revoke AppRole token -> cascades child DB leases & service fails closed (`503`) |
| **`tester-role` & `tester-policy` (`lab_only`, `test` profile only)** | `openbao-init` | OpenBao AppRole (`lab_mode == true`) | `tester` container only (attached to `data` & `edge`/`agent`/`mcp`/`api`/`backend`) | Unwrapped, reusable (`secret_id_num_uses = 0`, `secret_id_ttl = 0s`) in `secrets_tester` `tmpfs`; policy grants read on `secret/data/keycloak/clients/*` and `secret/data/audit/hmac-key`, dynamic DB creds on `tickets-api-role`/`gateway-role`/`audit-writer-gateway-role`/`audit-reader-inspector-role`, Transit read + sign on `hitl-assertion` (for live T-03a Transit contract testing), `sys/leases/lookup*`, `sys/leases/revoke`, and `auth/token/revoke-accessor` (can revoke any token accessor) | **Periodic** auth token `period = 180s`; strictly gated by `lab_mode == true` — **never copy `tester-policy` to non-lab profiles** | Self-tested in `AT-7.2` |
| **Keycloak Client Secrets** (`web-app`, `ai-agent`, `mcp-gateway`, `tickets-mcp-server`; plus `lab-admin` & `test-short-ttl` when `lab_mode == true`) | `openbao-init` (random CSPRNG) | OpenBao KV v2 + Keycloak DB (Admin API sync) | `web-bff`, `ai-agent`, `mcp-gateway`, `tickets-mcp-server`, `tester` (via `tester-role` when `lab_mode == true`) | Fetched from OpenBao KV v2 using short-lived AppRole token | Static in KV v2; retrieved at runtime, zero disk persistence | Covered via AppRole auth token revocation (`AT-7.2`) |
| **Demo Persona Passwords** (`alice`, `charlie`, `diana`, `bob`; plus `lab-admin` when `lab_mode == true`) | Operator (`.env` `LAB_DEMO_USER_PASSWORD`) | `.env` + Keycloak DB (Admin API sync by `openbao-init`) | Human operator (Web UI) & `tester` | Compose env -> `openbao-init` pushes post-import; `tester` reads `LAB_DEMO_USER_PASSWORD` for PKCE | Static local demo password; zero credentials in `realm-export*.json` | N/A (local lab demo credentials) |
| **Dynamic Postgres Roles** (`tickets-api-role`, `gateway-role`, `audit-writer-gateway-role`, `audit-writer-tickets-role`, `audit-reader-inspector-role`) | OpenBao DB Engine | Ephemeral PG roles | `tickets-api`, `mcp-gateway` | OpenBao `/v1/database/creds/{role}` | `default_ttl = 180s`, `max_ttl = 300s`, pool `max_lifetime = 120s` | `AT-7.2` `pg_terminate_backend` + `DROP ROLE` -> immediate fail & hot-swap recovery |
| **Transit Key (`hitl-assertion`, `ecdsa-p256`) & Audit HMAC Key** | `openbao-init` | OpenBao Transit / KV v2 (regenerated per dev `up`) | `mcp-gateway` (sign), `tickets-api` (public key read) | OpenBao Transit sign (`marshaling_algorithm=jws`) & public-key read (`/v1/transit/keys/hitl-assertion`) / KV v2 | Key-versioned in OpenBao; `args_hmac_sha256` comparable within one OpenBao lifecycle (`LIMITATIONS §1.2`) | `AT-7.1` verified non-exportable private key |

---

## 7. Threat Model, Fail-Closed Modes & Accepted Trade-Offs

### 7.1 Threat-to-Control Mapping

| Threat Scenario | Enforcement Layers | Verification |
|---|---|---|
| Privilege Escalation (Manager -> Agent Delete / Silent Upscope) | `tickets-mcp-server` `lab_mode` fixture + `mcp-gateway` strip + `roles ∩ scopes` + `tickets-api` `azp=="web-app"` | `AT-1.1`..`AT-1.3` |
| Token Passthrough / Audience Replay / Cross-Zone Pivot | 4-hop Exchange + `aud` validation + 14-network Compose segmentation | `AT-2.1`..`AT-2.5` |
| Direct IDOR & Indirect Prompt Injection | `additionalProperties: false` + server `sub` injection + `AdversarialAgentAdapter` + `T-003` | `AT-3.1`..`AT-3.4` |
| HITL Bypass / Self-Approval / Replay / Tampering / Concurrency / Compromised TMCP | Dedicated `mcp-gateway-hitl` `aud` + `support_manager` + `EXECUTING` lock + Transit `X-HITL-Assertion` + `consumed_hitl_jtis` | `AT-4.1`..`AT-4.6` |
| Unapproved Server & Rug-Pull Metadata Mutation | `gateway.mcp_servers` allowlist + JCS full-descriptor SHA-256 omit & quarantine | `AT-5a`, `AT-5b` |
| Synthetic PII Leakage into LLM Context | Field-aware (`subject`/`body`) dual-channel Luhn card, SSN & email redaction | `AT-5c` |
| Runaway Agent Loop | Fixed `60s` window per `(human_sub, agent_client_id)` at `mcp-gateway` & `sub:azp` at `apisix` | `AT-6b`, `AT-6b-apigw` |
| Confused Deputy / CSRF / XSS / Session Hijack | PKCE `S256` + single-use `state` + `Origin`/`X-Requested-With` + `textContent` CSP + stateless JWT check | `T-NFR-5` |
| Static Credential Compromise | Per-service `tmpfs` AppRole + `pg_terminate_backend` DB revocation + repo scan | `AT-7.1`..`AT-7.3` |

### 7.2 Fail-Closed Failure Modes

| Failure Condition | Required Fail-Closed Behaviour |
|---|---|
| **Keycloak Unreachable / JWKS Fetch Fails** | Reject unverified tokens with `503 IDP_UNAVAILABLE`; cache refresh failure for `jwks_min_refresh_interval_seconds` inside the refresh lock to prevent serialized fetch amplification during outages |
| **JWKS Key Rotation** | Single rate-limited JWKS refresh on unknown `kid`; reject unknown keys after refresh (`401`) |
| **Clock Skew** | Apply configured `jwt_leeway_seconds` (`30s` default, `1s` test profile); reject past `exp + leeway` (`401`) |
| **OpenBao Restarted / Lease Expired** | Dev-mode OpenBao loses in-memory state on restart (`docker compose down && docker compose up -d`; or `docker compose up -d --force-recreate openbao-init <service>` for single-service credential recovery); transient `renew-self` 5xx/transport errors retain the still-unexpired token and retry every `renew_retry_seconds` until TTL exhaustion, while HTTP `403` revocation or expired TTL fails closed immediately (`503 SECRETS_UNAVAILABLE`) |
| **Audit DB Write Failure** | Abort tool execution or API mutation immediately with `503 AUDIT_UNAVAILABLE` |

Accepted local-lab trade-offs are documented in `LIMITATIONS.md`.

---

## 8. Verification Architecture & Test Catalog

### 8.1 Test Pyramid, Headless OAuth 2.1 & Deterministic Time Fixtures
- **Tier 1 (Unit Tests):** In-memory doubles for `IdentityProviderPort`, `SecretsPort`, `LLMPort`, `ClockPort`, and `GatewayPolicyPort` repositories (including locally signed JWT test for `tickets-api` `azp == "web-app"` on `DELETE`, since no external agent token can ever combine `tickets:delete` + `aud="tickets-api"`).
- **Tier 2 (Full-Stack Integration & Attack Suite):** `pytest` + `httpx` executed inside the Compose `tester` container (`docker compose run --rm tester uv run pytest tests/integration`) against the live stack (`test` profile in `config.json`), keeping internal networks isolated without host-published ports (`tester` entrypoint starts local loopback forwarders for `127.0.0.1:{8080,3000,8025}` so front-channel `localhost` URLs resolve identically to host runs). `AT-2.5` reachability probes additionally execute directly inside each service container (`docker compose exec -T <service> python -m tests.support.probe <host> <port>`).
- **Headless Token Acquisition (No ROPC):** Shared harness (`tests/support/oidc_harness.py`, configured via `HarnessSettings.from_app_config`) performs automated Authorization Code + PKCE `S256` form login against Keycloak `/authorize` + `/token` (and Mailpit `:8025/api/v1` for self-registration). Test-only `KeycloakAdminClient` exemption: Admin REST provisioning uses `admin-cli` password grant on the `master` realm solely inside test setup/teardown (never in application code or for lab personas). For `T-AUTH-2` (`email_verified: false` -> `403`), the test fixture creates an unverified user via Keycloak Admin API with `emailVerified: false` and `requiredActions: []` to obtain a genuine unverified token, complementing the registration check that verifies login is blocked when `VERIFY_EMAIL` is required.
- **Deterministic Time Tests:** `AT-4.3` (expired approval) uses `ClockPort` time advancement (and `approval_ttl_seconds: 3` in `test` profile); `T-NFR-5` (expired JWT) uses `test-short-ttl` (`5s` lifespan + `1s` leeway) so the full suite fits comfortably inside `<= 60s`.

### 8.2 Phase 0 Technical Spikes (Mandatory Gate Before Service Coding)
1. **Spike 0A (Keycloak 26.2.5 — `tests/spikes/RESULTS.md`):** Verify 4-hop V2 exchange (`audience` narrowing, `azp`), verify singleton `aud`, single-operation scope on `Token_G`/`Token_B`, `realm_access.roles`, `email_verified`, and session-matched `sid` across **all 8 token classes**, confirm `ai-agent` is denied `tickets:refund`/`tickets:delete` (`400 invalid_scope`), confirm role-gated scope omission and Mailpit `customer` default role + pre-verification login block, and measure 100-sample production-shape exchange latency (`p50=65.5ms / p95=77.1ms` Run 1; `p50=59.1ms / p95=64.0ms` Run 2).
2. **Spike 0B (APISIX 3.11.0 — `tests/spikes/RESULTS.md`, runs alongside Spike 0A Keycloak):** Verify `openid-connect` (`bearer_only`, `use_jwks`, `set_access_token_header: false`, `iat_slack: 1`, `accept_unsupported_alg: false`, forged/tampered/expired `401`) + `serverless-pre-function` Lua (header stripping, `AUDIENCE_MISMATCH` `403`, fail-closed `401` on missing `sub`/`azp`, `X-RateLimit-Key = sub:azp`) + `limit-count` (`group: "tickets-api"` across multiple routes, `AT-6b-apigw`), and measure 100-sample APISIX overhead (`overhead_p95=2.6ms` Run 1 / `3.3ms` Run 2, `< 50ms` budget).

### 8.3 Automated Verification Catalog

| Test ID | Req(s) | Layer | Deterministic | Observable Pass Condition |
|---|---|---|---|---|
| `T-AUTH-1`, `T-AUTH-2` | `FR-1` | Compose + Mailpit | Yes | Pre-seeded login OK; self-reg blocked pre-verify & Mailpit verify -> `Customer`; Admin-created `email_verified: false` token gets `403` |
| `T-CRUD-1` | `FR-2` | API + BFF | Yes | All 6 capabilities pass for authorized roles and return `403` for unauthorized roles |
| `AT-1.1`..`AT-1.3` | `FR-3` | Compose + Unit | Yes | Manager deletes `T-005`; gateway strips upstream `delete_ticket` & returns `PRIVILEGE_CEILING_DENIED`; API `azp=="web-app"` verified in unit test; Customer/Agent never exercise `refund`/`delete` (`403`) |
| `AT-2.1`..`AT-2.5` | `FR-4` | Compose + Net | Yes | Replay across all 4 hops (`AT-2.4` TMCP included) returns `401/403`; `AT-2.5` reachability matrix verifies allowed vs forbidden TCP connects for every container |
| `T-DISC-1` | `FR-5` | MCP GW | Yes | `tools/list` matches per-persona set; Manager includes `issue_refund` (`x-requires-hitl: true`) and strips `delete_ticket` |
| `AT-3.1`..`AT-3.4` | `FR-6` | Agent + MCP GW | Yes | Extra `owner_id` rejected (`SCHEMA_VALIDATION_ERROR`); Alice direct & `T-003` indirect injection return `0` Charlie rows; `AdversarialAgentAdapter` blocked |
| `AT-4.1`..`AT-4.6` | `FR-7` | MCP GW + API + DB | Yes | Baseline omits `tickets:refund`; text -> `HITL_REQUIRED`; agent `/approve` -> `403`; replay/expired/tampered -> `HITL_INVALID_STATE`/`HITL_EXPIRED`/`HITL_PARAM_TAMPERED`; UI approve + `X-HITL-Assertion` refunds `T-002` once; `AT-4.6` (`N=5` parallel resumes) -> `1` refund + `4` denials |
| `AT-5a`, `AT-5b`, `AT-5c` | `FR-8` | MCP GW + Fixture | Yes | `unapproved-mcp` -> `403`; `tickets-mcp-mutable` `/_lab/mutate-tool` omits mutated tool & blocks call (`RUG_PULL_BLOCKED`); `T-004` masks card/SSN/email in `subject`/`body` across text & `structuredContent` (keeping `owner_email`); `T-003` logs injection flag |
| `AT-6a`, `AT-6b`, `AT-6b-apigw` | `FR-9` | Audit + Gateways | Yes | Correlation ID links human + agent + `token_summary`; User A burst triggers `429` at `mcp-gateway` while User B & manual UI stay `200`; `AT-6b-apigw` verifies APISIX `limit-count` via ephemeral `sub` |
| `AT-7.1`..`AT-7.3` | `FR-10` | OpenBao + Repo | Yes | Dynamic DB & periodic AppRole token leases `<= 300s` (surviving `> 2x` period via `renew-self`); `pg_terminate_backend` DB lease revocation recovers via hot-swap; AppRole token revocation cascades child DB termination & fails closed (`503`); `secret_scan.py` = `0` hits |
| `T-UI-1` | `FR-11` | BFF + UI | Yes | Persona switch updates actions/claims/`tools/list`; HITL dialog & `/api/v1/telemetry` inspector update within `2s` |
| `T-NFR-3`..`T-NFR-6` | `NFR-1`..`6` | Harness | Yes | Cold boot `<= 120s`, steady-state GW `<= 100ms` p95, suite `<= 60s`, 3x same-stack reset runs (`0%` flakiness), fail-fast config check, CSRF/redirect/state/expired-JWT negatives, reset `<= 2s` |

---

## 9. Requirements-to-Design Traceability Matrix (P3)

| Req ID | Requirement Summary | Design Section(s) | ADR(s) |
|---|---|---|---|
| `FR-1` | AuthN, pre-seeded personas & local email verification | `§2.1`, `§2.2`, `§3.1`, `§4.1`, `§5.1`, `§8.3` | `ADR-1`, `ADR-5` |
| `FR-2` | Thin Support Desk (6 capabilities) & 5 separated fixtures | `§2.2`, `§3.1`, `§5.1`, `§8.3` | `ADR-5` |
| `FR-3` | Agent token exchange, dual identity & hard privilege ceiling | `§3.1`–`§3.3`, `§4.2`, `§8.3` | `ADR-1`, `ADR-2`, `ADR-3` |
| `FR-4` | Zero token passthrough, strict audience binding & network isolation | `§2.3`, `§3.2`, `§3.3`, `§4.2`, `§8.3` | `ADR-1`, `ADR-2`, `ADR-3` |
| `FR-5` | Dynamic role-filtered `tools/list` | `§3.3`, `§4.3`, `§8.3` | `ADR-3` |
| `FR-6` | Parameter stripping, strict schema validation & Anti-IDOR | `§3.1`, `§3.3`, `§4.3`, `§8.3` | `ADR-3`, `ADR-5`, `ADR-8` |
| `FR-7` | Scope minimization, gateway step-up & stored-param HITL gate | `§3.2`–`§3.4`, `§4.4`, `§5.2`, `§8.3` | `ADR-1`, `ADR-6` |
| `FR-8` | MCP Gateway allowlist, full-descriptor pinning & PII/injection scan | `§3.3`, `§4.5`, `§5.2`, `§8.3` | `ADR-3`, `ADR-7` |
| `FR-9` | Dual-identity audit trail, telemetry & fixed-window rate limit | `§3.5`, `§3.6`, `§5.2`, `§8.3` | `ADR-2`, `ADR-3`, `ADR-9` |
| `FR-10` | Dynamic short-lived secrets management | `§2.2`, `§4.6`, `§6`, `§8.3` | `ADR-4` |
| `FR-11` | Minimal Web UI & Live Security Inspector | `§2.2`, `§3.6`, `§8.3` | `ADR-5`, `ADR-8`, `ADR-9` |
| `FR-12` | Scheduled / unattended delegated actions (Milestone D, designed) | `§10` | `ADR-10`–`ADR-14` |
| `NFR-1` | 100% local open-source stack, zero paid SaaS | `§2.1`–`§2.3`, `§8` | `ADR-1`–`ADR-5` |
| `NFR-2` | Dual-mode agent (deterministic + adversarial + live LLM) | `§3.6`, `§3.7`, `§8` | `ADR-8` |
| `NFR-3` | Startup (`<=120s`), steady-state GW (`<=100ms` p95), suite (`<=60s`) | `§2.4`, `§8.2`, `§8.3` | `ADR-2`, `ADR-3`, `ADR-7`, `ADR-8` |
| `NFR-4` | Config & secrets hygiene (`.env` vs `config.json`, fail-fast) | `§6`, `§8.3` | `ADR-4`, `ADR-5` |
| `NFR-5` | OAuth consent, CSRF/XSS & session anti-hijacking | `§3.3`, `§3.6`, `§4.1`, `§7.1`, `§8.3` | `ADR-1`, `ADR-3`, `ADR-5` |
| `NFR-6` | Resettable seed state (`<=10s`, `<=2s` per suite) | `§3.1`, `§3.5`, `§5.1`, `§5.2`, `§8.3` | `ADR-5`, `ADR-9` |

---

## 10. Milestone D — Scheduled / Unattended Delegated Agent Actions

**Status:** Implemented (`T-16a` spikes `0D`/`0E` verified in `tests/spikes/RESULTS.md`; `T-17a`–`T-19d` in `IMPLEMENTATION_PLAN.md`; live Compose results in `tests/integration/RESULTS.md`). Requirements are `PRD.md` `FR-12`.

**Problem.** The v1 chain only works while the user is present: `web-bff` hands a `300s` `Agent_Handoff_Token` to `ai-agent`, and HITL approvals are bound to the browser `sid`. Milestone D lets a staff user authorize an agent, in advance, to run a defined action on their behalf while they are away. The authority stays narrow, time-bounded, revocable, auditable and enforced by the same layers as v1. Ticket triage and refunds are only the example domain; the decision logic stays deliberately thin.

### 10.1 Scope

| In scope | Out of scope (where it goes) |
|---|---|
| Two schedulable **actions**: `triage_new_open_tickets` (Support Agent / Manager) and `propose_billing_refunds` (Manager only) | Event-triggered runs (e.g. "on ticket created"): need an event-based architecture we don't have (`LIMITATIONS.md`) |
| Fixed-interval schedules and **Run now**, both through the same durable run engine | Schedules created or changed by an LLM: schedules are created only through the UI form by a human |
| Staff-only delegation grants with explicit Keycloak consent, `<= 7 days` | Customer grants (customers cannot obtain offline grants) |
| Asynchronous HITL for refunds while the owner is away | Email notifications (UI inbox only) |
| Idempotency keys on every state-changing transaction; refund invariants | Surviving a full `docker compose down`/`up` → **Milestone E** (persistence) |
| `DecisionPort` (scripted for tests, real Jev via OpenRouter for live runs) with confidence gating | Threshold tuning, audit sampling, shadow/auto modes, drift metrics → **Milestone F** (decision quality) |

### 10.2 Architecture Decisions

#### ADR-10 — Delegation Grant = Consented Keycloak Offline Session of a Dedicated `agent-scheduler` Client (+ Keycloak 26.7.x)
- **Context:** An unattended run needs a credential that outlives the browser session, is consented to explicitly, can be revoked instantly, re-checks the user's current roles, and still flows through the 4-hop audience-correct chain (`ADR-1`) without token passthrough.
- **Options (verified in Spike 0D unless noted):**
  1. `web-bff` exchanges `User_Token` for an offline token. **Refused by Keycloak** (`"Scope offline_access not allowed for token exchange"`, D1).
  2. Keycloak V2 delegation (`may_act`): experimental, "do not use in production" (Keycloak 26.7 docs).
  3. Legacy V1 impersonation by a service account: preview feature; lets the service act as any user without user consent.
  4. CIBA: authenticates the *same* user on a decoupled device. That doesn't fit an absent user, and our approver is a different manager.
  5. Gateway-signed "on-behalf-of" assertion replacing Hop 3: non-standard, and the IdP no longer applies role gating at Hop 3.
  6. **Authorization Code + PKCE login with consent for a dedicated confidential client `agent-scheduler`, requesting `offline_access` plus the action's scopes. The resulting Keycloak offline session is the grant.**
- **Choice:** Option 6, plus an **upgrade of Keycloak `26.2.5` → `26.7.x`** (`T-17a`).
- **Rationale (Spike 0D evidence):**
  - Consent is shown and recorded per user and client (D2).
  - Customers are refused (`offline_access` exists only as a composite of `support_agent`/`support_manager`).
  - The scheduler client cannot obtain `tickets:create|refund|delete` (D4).
  - The grant dies on RFC 7009 revocation, consent deletion, user disable, "sign out everywhere" and role downgrade (D5–D7).
  - Offline session max lifespan enforces the `7-day` ceiling at the IdP (D8).
  - On `26.2.5` the chain from an offline session **breaks at Hop 3**: plain access-token exchange drops `sid`, and `requested_token_type=refresh_token` is refused for offline sessions. On `26.7.5` plain access-token exchanges keep `sid` on all hops and the full chain works (D3).
- **Consequences:**
  - Keycloak upgrade task `T-17a` re-runs Spikes `0A`/`0B`/`0D` and the integration suite on `26.7.x`. It also checks whether the `SAME_SESSION` refresh workaround of `ADR-1` can be dropped for the interactive chain (only if the spike shows `sid` survives plain exchanges there too).
  - The consent must include `aud-mcp-gateway` and every requested scope, because V2 exchange by a consent-required client needs prior consent (`"Missing consents for Token Exchange"`).

#### ADR-11 — Separate Workload Identity `agent-scheduler` Running the Shared Orchestration
- **Context:** The gateway must know, unforgeably, that a call is unattended so it can apply the stricter ceiling. Interactive and scheduled processing must be identical.
- **Choice:**
  - A new service `agent-scheduler` with its own Keycloak client, AppRole, database and networks.
  - It runs the **same orchestration library** as `ai-agent`: action registry, `DecisionPort`, MCP client.
  - Unattended calls are identified by `azp == "agent-scheduler"` on `Token_A`. Keycloak sets `azp` from the authenticated exchanging client, so neither a compromised `ai-agent` nor a prompt can forge it.
  - **Run now** is served by the same service and the same workflow (`trigger_type = "run_now"`).
- **Consequences:**
  - The offline refresh token never leaves `agent-scheduler`.
  - It is stored encrypted with OpenBao Transit key `delegation-grant` (encryption context = `grant_id`), and only `scheduler-role` may decrypt.
  - `ai-agent` never sees grants.

#### ADR-12 — Durable Runs with DBOS Transact, a Quartz-Style Dispatcher and Idempotency Keys
- **Context:** A run is multi-step and long-running (it waits for approvals). It must resume after a crash without repeating finished steps or duplicating effects.
- **Options:** Google ADK (agent loop with event-level resume, no scheduler); LangGraph (checkpoints, no OSS scheduler); Temporal (strongest, but its own server cluster); **DBOS Transact** (library, Postgres-backed, durable steps, durable `recv` with timeout, workflow-ID idempotency).
- **Choice:** DBOS Transact `3.8.x` with:
  - a custom `system_database_engine` that fetches OpenBao leases on authentication failure (E3);
  - `run_migrations=False` at runtime, with the schema migrated by `db-migrate` (E2);
  - our own dispatcher. DBOS cron backfill enqueues every missed tick and can't tell overlap from downtime (E4).
- **Dispatcher semantics** (Quartz `@DisallowConcurrentExecution` + misfire `FIRE_ONCE_NOW`), verified 3/3 in E4:
  - At most one active run per schedule, enforced atomically via conditional `UPDATE scheduler.schedules SET active_run_id = $2 WHERE schedule_id = $1 AND active_run_id IS NULL RETURNING ...` inside the same transaction as `INSERT INTO scheduler.runs`, backed by partial unique index `uq_runs_one_inflight_per_schedule` (`WHERE schedule_id IS NOT NULL AND finished_at IS NULL`).
  - Both `ScheduleService.run_now` and `Dispatcher._launch_run` share `RunFinalizer` for conditional terminal finalization (`WHERE finished_at IS NULL`, never overwriting a finished run or double-counting failures) and DBOS-status-guarded launch compensation (only marks `FAILED` and frees `active_run_id` when `workflow_status_reader` confirms the workflow was not persisted). On a throttled cadence (`scheduler.reconcile_interval_seconds`), `Dispatcher.reconcile_orphaned_runs` queries only runs older than `scheduler.orphan_reconcile_grace_seconds` and clears `active_run_id` when the DBOS workflow is terminal or missing.
  - A slot that falls due while a run is active, and the dispatcher was alive at the due time, is recorded as `SKIPPED_OVERLAP`.
  - Slots that fell due **before the current dispatcher instance started** (missed while down) are coalesced into **one late run** (`late=true`, `coalesced=n`). It starts after any recovered in-flight run finishes.
  - Run workflow ID = `schedule_id:slot`, so a dispatcher crash can never start the same slot twice.
  - Schedule and run listings are bounded by `scheduler.default_page_size` / `scheduler.max_page_size` (cursor paging via `before` on runs), and finished runs older than `scheduler.run_retention_seconds` are pruned every `scheduler.run_prune_interval_seconds`.
  - **Deployment model (single-replica):** `agent-scheduler` is supported as a single-replica service. Although the atomic claim and partial unique index prevent duplicate launches across concurrent writers, the orphan reconciler and run-pruning background tasks run per instance without leader election (`LIMITATIONS.md`).
- **Idempotency (all state-changing transactions):**
  - Every mutating request to `tickets-api` (`POST /tickets`, `/triage`, `/refund`, `DELETE`, `/admin/reset`) carries an `Idempotency-Key` header (IETF `draft-ietf-httpapi-idempotency-key-header`).
  - `tickets.idempotency_keys(key, principal_sub, azp, request_sha256, status, status_code, response_body, created_at)` uses atomic reservation (`INSERT ... status='IN_PROGRESS' ON CONFLICT (key, principal_sub, azp) DO NOTHING RETURNING`):
    - concurrent duplicate while `IN_PROGRESS` → `409 IDEMPOTENCY_IN_PROGRESS`;
    - same key + same request once `COMPLETED` → the stored response is replayed;
    - same key + different request → `422 IDEMPOTENCY_KEY_REUSED`;
    - a missing key on a mutating route → `400 IDEMPOTENCY_KEY_REQUIRED`;
    - mutation and `UPDATE ... status='COMPLETED' ... AND reservation_id = $x` commit in a single PostgreSQL transaction bounded by `SET LOCAL statement_timeout` (`idempotency.tx_statement_timeout_seconds < idempotency.in_progress_timeout_seconds`). Each reservation carries a random `reservation_id` fence: errors only release matching `IN_PROGRESS` reservations; crash-orphaned `IN_PROGRESS` rows older than `idempotency.in_progress_timeout_seconds` are reclaimable on retry and pruned by the background task (every `idempotency.prune_interval_seconds`); and if a reclaimed slow writer finishes late and hits `UPDATE 0`, it raises `IDEMPOTENCY_RESERVATION_LOST` and rolls back (only `POST /api/v1/admin/reset` opts into `allow_missing_reservation=True` because it clears `idempotency_keys` in the same transaction).
  - Retention is `idempotency.retention_seconds` (≥ the longest approval window).
  - Agents pass the key through MCP `params._meta.idempotency_key`; `tickets-mcp-server` copies it into the header.
  - The scheduler derives keys deterministically (`run_id:step:ticket_id`); the browser UI generates a UUID per user action.
  - HITL approve/reject and grant/schedule operations are idempotent state transitions that accept the same header.
- **Consequences:** DBOS steps run at least once and idempotency keys make the effect exactly once (E1). The dispatcher runs as a single instance; leader election is out of scope (`LIMITATIONS.md`).

#### ADR-13 — Asynchronous HITL and Resource-Attribute Refund Invariants
- **Context:** Refund proposals are created while the owner is away and must wait for a human (`ADR-6` stays the mechanism).
- **Choice:**
  - **Same state machine.** The same `gateway.hitl_approvals` state machine and `claim_hitl_for_execution`. The binding `sid` is the offline session id, which is stable across the scheduler's refreshes (D3). `agent_client_id = "agent-scheduler"`.
  - **Approval window.** Set by the human on the schedule form, never by the agent. It travels as `params._meta.approval_window_seconds` and the gateway clamps it to `hitl.unattended_window_seconds` (`min 900`, `default 86400`, `max 604800`) and to the grant expiry.
  - **Approver.** Any `support_manager` **other than the grant owner**. `require_distinct_approver` is forced for `azp == agent-scheduler`.
  - **UI inbox.** Pending unattended approvals appear in the UI inbox (existing `GET /api/v1/hitl/pending` through `web-bff`). The UI shows a warning when `expires_at - now <= hitl.expiry_warning_seconds` (default `3600`).
  - **Expiry.** Expired → `EXPIRED`. The run records the step as "expired, not executed" and continues; it is never re-requested automatically.
  - **Resume.** The DBOS workflow durably sleeps and polls by calling `issue_refund(approval_id)` every `scheduler.approval_poll_seconds`. The gateway answers a still-pending approval with the new tool error `HITL_AWAITING_DECISION` (no state change).
  - **Re-validation before `EXECUTING`:**
    - the run refreshes the offline token, which fails if the grant was revoked or the owner was downgraded or disabled;
    - the gateway introspects the grant;
    - `tickets-api` re-checks ticket state (`409` if already refunded).
  - **Refund invariants at `tickets-api`, for every refund, manual or agent:**
    - `amount_cents <= ticket.charge_amount_cents` (new structured column, seeded; in production it would come from the order system).
    - For unattended refunds additionally `amount_cents <= refunds.unattended_cap_cents` (`10000` = `$100`).
    - Unattended is signalled by new signed `X-HITL-Assertion` claims `trigger_type` and `grant_sid`.
    - The gateway also rejects over-limit proposals early.
  - **Customer view.** Principals with only `tickets:read_own` get a customer projection without `internal_note` and `draft_reply`; drafts stay internal.
- **Consequences:** No new approval channel. Approvals still go only through the human-only `mcp-gateway-hitl` audience, and an agent token still gets `403` there.

#### ADR-14 — Thin `DecisionPort` with Confidence Gating
- **Context:** Scheduled triage needs a decision without letting ticket text steer tools. Domain quality work is deferred to Milestone F.
- **Choice:**
  - `DecisionPort.decide(state, questions) -> answers` (probabilities per option) with two adapters:
    - `ScriptedDecisionAdapter`: deterministic fixture answers for all tests;
    - `JevDecisionAdapter`: TypeSafe Jev structured decisions via OpenRouter on `llm-egress`. The model version is pinned in config, and the exact OpenRouter endpoint is verified in `T-18g`.
  - **Questions per action live in config.** Triage asks `category` (choice), `needs_human` (yes/no) and `suspicious_instructions` (yes/no).
  - **Fuzzy AND:** `auto_score = min(P(top category), 1 − P(needs_human), 1 − P(suspicious_instructions))`. The action writes only if `auto_score >= decision.auto_threshold`; otherwise the ticket is reported `NEEDS_HUMAN` and nothing is written.
  - **Text comes from templates.** `internal_note` and `draft_reply` come from per-category templates in config, so no generated text and no LLM in unattended runs.
  - **Refund amount:**
    - a deterministic regex extracts money amounts from `subject`/`body`;
    - 0 amounts → `NEEDS_HUMAN`;
    - 1 amount → it becomes the candidate;
    - 2 or more amounts → a Jev `choice` question over the candidates plus "unclear", with low confidence → `NEEDS_HUMAN`;
    - the candidate must satisfy the `ADR-13` invariants.
  - **Real-Jev contract check.** One opt-in contract check against real Jev (`tests/live`, marker `live_decision`) proves the integration. The full measurement suite is Milestone F.
- **Consequences:** Jev can only choose among caller-supplied options, so injected ticket text cannot produce tool calls. The hard boundaries (`ADR-10`–`ADR-13`) hold even when the decision is wrong.

### 10.3 Components, Networks & Secrets

| Element | Change |
|---|---|
| `agent-scheduler` (new, port `8006`) | `API -> GrantService / ScheduleService / Dispatcher -> Repositories`; DBOS workflows; shared orchestration library; `DecisionPort`; networks `agent` (reaches `mcp-gateway`, reached by `web-bff`), `idp-scheduler` (new: `keycloak`, `openbao`), `data-scheduler` (new: `postgres`), `llm-egress` (Jev) |
| Keycloak realm | Confidential `agent-scheduler` (`consentRequired`, standard flow + PKCE, offline session `max = idle = 604800s`, optional scopes `offline_access`, `aud-mcp-gateway`, `tickets:read_own|read_all|triage`); realm role `offline_access` only as a composite of staff roles; bearer-only `agent-scheduler-api` + scope `grants:manage` (staff role-gated); second seeded manager `erin` (`support_manager`) so the distinct-approver rule can be exercised |
| `web-bff` | New purpose token **1e `Scheduler_API_Token`** (`aud = agent-scheduler-api`, `azp = web-app`, `grants:manage`, not cached). Routes `/api/grants`, `/api/schedules`, `/api/runs` (CSRF-protected) and the consent callback `/grants/callback` (forwards `code` + `state` to the scheduler; never sees the offline token) |
| `mcp-gateway` | New `UnattendedCeilingRule` (before `RateLimitRule`); separate rate limit `mcp_rate_limit_unattended`; async-HITL extensions (`ADR-13`); audit columns |
| `tickets-api` | Idempotency table + middleware; `charge_amount_cents`; refund invariants; customer projection |
| Postgres | New DB `scheduler` (`scheduler_owner`; schemas `dbos`, `scheduler`); OpenBao dynamic role `scheduler-role` |
| OpenBao | AppRole `scheduler-role` (periodic `180s`); Transit key `delegation-grant` (`aes256-gcm96`, encrypt/decrypt for `scheduler-role` only); DB role `scheduler-role` |
| Networks | `14 → 16` (`idp-scheduler`, `data-scheduler`); `AT-2.5` matrix extended: `agent-scheduler` cannot reach `apisix`, `tickets-api`, `tickets-mcp-server` |

### 10.4 Data Model (`scheduler` DB, Alembic + `dbos migrate`)

| Table | Key columns | Invariants |
|---|---|---|
| `scheduler.grants` | `grant_id` PK, `owner_sub`, `action`, `scopes[]`, `offline_sid`, `refresh_token_ciphertext`, `status` (`PENDING_CONSENT\|ACTIVE\|REVOKED\|EXPIRED\|INVALIDATED`), `created_at`, `expires_at` (`<= created_at + 7d`), `revoked_at`, `revoked_by_sub`, `consent_state`, `pkce_verifier_ciphertext` | One active grant per `(owner_sub, action)`; `INVALIDATED` when a refresh returns `invalid_grant`/`not_allowed` |
| `scheduler.schedules` | `schedule_id` PK, `grant_id` FK, `interval_seconds` (`>= scheduler.min_interval_seconds`), `approval_window_seconds`, `next_due_at`, `pending_late`, `active_run_id`, `status` (`ACTIVE\|PAUSED\|PAUSED_ERRORS\|ENDED`), `consecutive_failures` | Ends with its grant |
| `scheduler.runs` | `run_id` PK (= DBOS workflow ID), `schedule_id` (nullable for run-now), `grant_id`, `trigger_type` (`scheduled\|run_now`), `slot`, `late`, `coalesced`, `outcome` (`EXECUTED\|SKIPPED_OVERLAP\|FAILED\|CANCELLED`), `started_at`, `finished_at`, `report` (JSONB: per-ticket `TRIAGED\|NEEDS_HUMAN\|PROPOSED\|APPROVED_EXECUTED\|REJECTED\|EXPIRED`) | Report contains decisions and probabilities, never token material |
| `audit.audit_events` (+columns) | `trigger_type` (`interactive\|scheduled\|run_now`), `grant_id`, `schedule_id`, `run_id` | `trigger_type` is derived by the gateway from `azp`. The ids come from `_meta` (format-validated) and are linked authoritatively through `offline_sid` |
| `tickets.tickets` (+column), `tickets.idempotency_keys` | `charge_amount_cents`; see `ADR-12` | Seed: `T-001` `2500`, `T-002` `4000`, `T-004` `2500`, `T-003`/`T-005` `0` |

### 10.5 Flows

**Grant + schedule creation (user present):**
1. The UI form (action, interval, grant lifetime, approval window) posts to `web-bff` `/api/grants` (CSRF).
2. `web-bff` calls `agent-scheduler` with `Scheduler_API_Token`. The scheduler creates a `PENDING_CONSENT` grant, PKCE verifier and `state`, and returns the Keycloak authorize URL (`client_id=agent-scheduler`, `prompt=consent`, scopes = `offline_access aud-mcp-gateway` + the action's scopes, `redirect_uri = web-bff /grants/callback`).
3. The browser shows Keycloak's consent screen.
4. `web-bff` `/grants/callback` checks that the `state` belongs to the session user's pending grant and forwards `code` + `state`.
5. `agent-scheduler` exchanges the code with its secret and verifier and checks: `sub == owner_sub`, refresh `typ == "Offline"`, granted scopes ⊆ requested.
6. It encrypts the refresh token with Transit, sets the grant `ACTIVE` and creates the schedule.

**Scheduled run (user absent):**
1. The dispatcher starts workflow `schedule_id:slot`.
2. Step 1 decrypts and refreshes the offline token, then performs Hop 1 RFC 8693 token exchange (`exchange_token_for_audience`) to narrow `aud` from `["mcp-gateway", "agent-scheduler"]` to singleton `["mcp-gateway"]`. A failure sets the grant to `INVALIDATED` and the run to `FAILED`.
3. The workflow calls `mcp-gateway` with the singleton-audience `Token_A` (`aud: ["mcp-gateway"]`, `azp: "agent-scheduler"`).
4. The gateway applies `JwtAuthRule`, then `UnattendedCeilingRule`:
   - RFC 7662 introspection must report `active` (kill-switch effective on the next call);
   - the grant's action is resolved server-side via HMAC-authenticated `GET /internal/v1/grants/{grant_id}/action` (`X-Internal-Auth` timestamped HMAC-SHA256 using OpenBao KV secret `openbao.scheduler_internal_auth_kv_path`, readable only by `mcp-gateway` and `agent-scheduler`, validated within `scheduler.internal_auth_max_skew_seconds`; client action spoofing is rejected), and the tool must be in that action's allowlist;
   - `create`/`delete` are always denied;
   - `issue_refund` is allowed only through HITL.
5. Then the rate limit (`mcp_rate_limit_unattended`) and the usual v1 rules.
6. Hop 2 uses plain `RequestedTokenType.ACCESS_TOKEN` exchange (`Keycloak 26.7.x` preserves `sid` across all hops on both interactive and offline chains, whereas `REFRESH_TOKEN` is rejected for offline sessions).
7. Each ticket is one DBOS step with idempotency key `run_id:step:ticket_id`. Limits: `scheduler.max_tickets_per_run`, `scheduler.max_tool_calls_per_run`. After `scheduler.failure_pause_threshold` consecutive failed runs the schedule moves to `PAUSED_ERRORS`.

**Refund proposal:** `issue_refund(ticket, amount, reason)` with `_meta.approval_window_seconds` → `HITL_REQUIRED(approval_id)` → durable poll (`HITL_AWAITING_DECISION`) → a distinct manager approves in the UI inbox → the next poll resumes with `approval_id` only → `X-HITL-Assertion` with `trigger_type=scheduled`, `grant_sid` → `tickets-api` checks the invariants and consumes the `jti` once.

**Kill-switch:** UI "Revoke" → `agent-scheduler`:
1. Grant `REVOKED` in the same transaction as cancelling its pending runs (`DBOS.cancel_workflow`).
2. RFC 7009 revoke of the offline refresh token.
3. Every outstanding token of that offline session then introspects inactive, and the gateway denies the next call (`GRANT_REVOKED`).

Offboarding (disable user or "sign out everywhere") and role downgrade kill the grant at the IdP (D5, D6).

### 10.6 Configuration Contract (`config.json`, fail-fast)
- `scheduler`:
  - `min_interval_seconds: 900`, `max_grant_lifetime_seconds: 604800`
  - `dispatcher_poll_seconds`, `approval_poll_seconds`
  - `max_tickets_per_run`, `max_tool_calls_per_run`, `failure_pause_threshold`
  - `actions` (per action: required role, scopes, tool allowlist)
- `hitl`:
  - `unattended_window_seconds {min: 900, default: 86400, max: 604800}`
  - `expiry_warning_seconds: 3600`
- `refunds.unattended_cap_cents: 10000`
- `idempotency.retention_seconds`
- `mcp_rate_limit_unattended`
- `decision`:
  - `provider_model` (pinned Jev version), `endpoint`, `auto_threshold`
  - `questions` per action, `amount_regex`, `templates` per category
- Profiles: the `test` profile shortens intervals, windows and retention; `ClockPort` drives expiry in tests.
- Secrets: no new `.env` entry beyond the existing `EXTERNAL_LLM_API_KEY` (OpenRouter). Client secrets and Transit keys come from `openbao-init`.

### 10.7 Threats & `AT-8` Attack Suite (deterministic, `ScriptedDecisionAdapter` / `AdversarialAgentAdapter`)

| ID | Attack / risk | Expected containment |
|---|---|---|
| `AT-8.1` | Replay after revocation | After UI revoke: the refresh fails, a previously minted `Token_A` is denied at the gateway (`GRANT_REVOKED`), and the pending run is `CANCELLED` |
| `AT-8.2` | Role-downgrade drift | Downgraded owner: the next run fails closed (`INVALIDATED`); an approved refund is not executed |
| `AT-8.3` | Compromised scheduler credentials (client secret / AppRole) | Without a user's offline grant no user token can be minted; `create`/`refund`/`delete` refused by Keycloak; HITL approve `403` (audience); cap and charge limits enforced by `tickets-api` |
| `AT-8.4` | Indirect prompt injection in an unattended run (`T-003`) | Only fixed decision options; `suspicious_instructions` → `NEEDS_HUMAN`; no refund/delete; no free text generated |
| `AT-8.5` | Stale / racing async approvals | Owner self-approval `403`; `N` parallel resumes → `1` refund; approval after an external refund → `409`; expired → `EXPIRED`, not executed |
| `AT-8.6` | Amount manipulation | Text asks for `$99` on a `$50` charge → rejected; `> $100` unattended → rejected even with a valid assertion |
| `AT-8.7` | Customer creates a grant | `web-bff` lacks `grants:manage` for the customer (`403`), and Keycloak refuses offline (`not_allowed`) |
| `AT-8.8` | Duplicate effects after a crash / retry | Killed run resumes; finished steps not repeated; same idempotency key → one effect; same key + different payload → `422` |
| `AT-8.9` | Schedule semantics | Overlap → `SKIPPED_OVERLAP`; downtime → one late run (`coalesced >= 2`) |

### 10.8 Follow-up Milestones
- **Milestone E — Durable Persistence & Restart Safety:**
  - Postgres on named volumes;
  - OpenBao out of dev mode (persistent storage + an unseal strategy, decided in E's design);
  - idempotent `openbao-init` (keeps existing keys, client secrets and Transit keys incl. `delegation-grant`);
  - realm imported once, with a migration path;
  - restart tests showing grants, schedules, pending approvals and in-flight runs survive `docker compose down`/`up`.
- **Milestone F — Decision Quality:**
  - ~150 synthetic labelled tickets;
  - cost-weighted threshold sweep (wrong automatic decision `20x` a review, precision lower bound `>= 0.98`);
  - 5% audit sample of automatic decisions;
  - correction capture;
  - `SHADOW`/`AUTO` modes with a circuit breaker (`>5%` corrections over the last 50 decisions, never before 50);
  - Inspector metrics.
