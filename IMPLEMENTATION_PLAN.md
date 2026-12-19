# Implementation Plan: ZeroTrustMCPGateway

**Document Altitude:** `IN WHAT ORDER, VERIFIED HOW` only (P1, P3, P5). Product requirements live in `PRD.md`; architecture, contracts, and ADRs live in `DESIGN.md`; accepted local-lab trade-offs live in `LIMITATIONS.md`.  
**Total Effort:** `26` v1 tasks (`96.5h` nominal / ~`100–120h` realistic human-engineer baseline across **Phase 0 Spikes** and **Milestones A, B, and C** — task estimates predict human engineering time rather than AI-assisted runs), plus **Milestone D** (implemented: spikes, design, and `T-17a`–`T-19d`, `~56h` estimate in 15 tasks), and planned **Milestone E** (persistence) and **Milestone F** (decision quality).  
**Execution Environment Note:** Python unit tests and Phase 0 spikes run from repository root via `uv run pytest` (`-m spike` for spikes). On a fresh clone, enable repo hooks once via `git config core.hooksPath .githooks` (runs `scripts/secret_scan.py` and `scripts/generate_infra.py --check` on commit). Tier 2 full-stack integration tests run inside the Compose `tester` container (`docker compose run --rm tester uv run pytest tests/integration`). Container commands run via `docker compose` natively on Linux/macOS or inside your WSL2 Docker distro (e.g., `wsl -d <WSL_DISTRO> -- ...`) on Windows without machine-specific paths.

---

## 1. Planned Repository Layout (Paths Only)

```text
.
├── .env.example
├── .gitignore
├── config.json
├── docker-compose.yml
├── pyproject.toml
├── README.md
├── scripts/
│   ├── generate_infra.py
│   ├── openbao_init.py
│   ├── pin_tools.py
│   ├── reset_lab.py
│   └── secret_scan.py
├── infra/
│   ├── docker/ (Dockerfile.python, Dockerfile.keycloak)
│   ├── postgres/init-dbs.sql
│   ├── keycloak/ (realm-export.json, realm-export.test.json)
│   └── apisix/ (config.yaml, apisix.yaml, apisix.test.yaml)
├── migrations/
│   ├── __init__.py
│   ├── base_env.py
│   ├── runner.py
│   ├── tickets/
│   ├── gateway/
│   └── audit/
├── src/
│   ├── shared/ (config.py, schemas.py, ports.py, errors.py, jwt_auth.py, openbao_shapes.py, openbao_client.py, audit_client.py)
│   ├── tickets_api/ (main.py, routes.py, service.py, repository.py, seed.py)
│   ├── tickets_mcp_server/ (main.py, tools.py, api_client.py)
│   ├── mcp_gateway/ (main.py, proxy.py, policy_registry.py, hitl_routes.py, telemetry_routes.py, repository.py, rules/)
│   ├── ai_agent/ (main.py, orchestrator.py, mcp_client.py, adapters/)
│   └── web_bff/ (main.py, auth_routes.py, api_routes.py, session_store.py, static/)
└── tests/
    ├── support/ (oidc_harness.py, clocks.py, probe.py, tester_entrypoint.py)
    ├── spikes/ (compose.spike.yml, apisix-config.yaml, render_spike_configs.py, spike_config.json, conftest.py, test_spike_0a_keycloak.py, test_spike_0b_apisix.py)
    ├── unit/ (test_config.py, test_infra_generator.py, test_openbao_roles.py, test_openbao_init.py, test_compose_and_forwarder.py, test_jwt_auth.py, test_openbao_client.py, test_audit_client.py, test_tickets_service.py, test_mcp_server.py, test_policy_rules.py, test_pii_and_pins.py, test_hitl_state.py, test_agent_adapters.py, test_web_bff.py)
    └── integration/ (conftest.py, test_harness_smoke.py, test_realm_conformance.py, test_shared_adapters_contract.py, test_migrations_and_audit.py, test_walking_skeleton.py, test_auth_and_crud.py, test_at1_*.py, test_at2_*.py, test_at3_*.py, test_at4_*.py, test_at5_*.py, test_at6_*.py, test_at7_*.py, test_ui_inspector.py, test_nfr_suite.py)
```

---

## 2. Milestone & Dependency Graph

```mermaid
flowchart TD
    subgraph P0["Phase 0: Parallel Spikes"]
        T00a["T-00a: Keycloak 26.2.x V2"]
        T00b["T-00b: APISIX 3.11.x (reuses KC)"]
        T00a -.->|"KC healthy"| T00b
    end

    subgraph MA["Milestone A: Walking Skeleton + AT-1..AT-3"]
        T01["T-01: Config & Ports"] --> T02a["T-02a: Infra Gen"]
        T02a --> T02b1["T-02b-1: PG Init & OpenBao Roles"]
        T02b1 --> T02b2["T-02b-2: KC Secret Sync & tmpfs"]
        T02b2 --> T02c["T-02c: 12-Net Compose + tester"]
        T02c --> T03a["T-03a: JWT & OpenBao Client"]
        T02c --> T03b["T-03b: Audit & Alembic"]
        T03a & T03b --> T04["T-04: tickets-api"]
        T04 --> T05a["T-05a: tickets-mcp-server"]
        T05a --> T05b1["T-05b-1: GW & Agent Skeletons"]
        T05b1 --> T05b2["T-05b-2: BFF & Walking Skeleton"]
        T05b2 --> T06a["T-06a: GW Core Policy Rules"]
        T05b2 --> T07a["T-07a: Adapters & Probe"]
        T06a & T07a --> T08a["T-08a: Milestone A Tests & README"]
    end

    subgraph MB["Milestone B: HITL Step-Up & MCP Governance"]
        T09a["T-09a: HITL State & Routes"] --> T09b["T-09b: Transit JWS & HitlRule"]
        T08a --> T09a & T10a["T-10a: PRM, Namespacing & Pinning"]
        T10a --> T10b["T-10b: Free-Text Dual PII Scan"]
        T09b & T10b --> T11["T-11: AT-4 & AT-5 Suite"]
    end

    subgraph MC["Milestone C: Telemetry, Rate Limit, UI & NFRs"]
        T11 --> T12["T-12: Telemetry, Limit & LiveLLM"]
        T12 --> T13a["T-13a: web-bff Full Auth & CSRF"]
        T13a --> T13b["T-13b: Static UI & Inspector"]
        T13b --> T14["T-14: AT-6 & AT-7 Suite"]
        T14 --> T15["T-15: T-UI-1, NFRs & Final README"]
    end

    subgraph MD["Milestone D: Scheduled / Unattended Agent Actions (Implemented)"]
        T15 --> T16a["T-16a: Spikes 0D/0E (done)"]
        T16a --> T16b["T-16b: PRD FR-12 + ADR-10..14 (done)"]
        T16b --> T16c["T-16c: Contract freeze + AT-8 (done)"]
        T16c --> T17a["T-17a: Keycloak 26.7.5 upgrade (done)"]
        T17a --> T17b["T-17b..T-17d: Realm/infra, idempotency, refund invariants (done)"]
        T17b --> T18a["T-18a..T-18g: Gateway rules, async HITL, agent-scheduler, grants, dispatcher, actions, Jev (done)"]
        T18a --> T19a["T-19a..T-19d: BFF, UI, AT-8 suite, docs (done)"]
    end
    subgraph ME["Milestone E: Persistence (Planned)"]
        T19a --> T20["T-20a..T-20d: Volumes, OpenBao storage/unseal, restart tests"]
    end
    subgraph MF["Milestone F: Decision Quality (Planned)"]
        T19a --> T21["Eval set, threshold sweep, shadow/auto, monitoring"]
    end

    T00a & T00b --> T01
```

---

## 3. Ordered Task Breakdown (`T-00a` – `T-15`)

### Phase 0 — Technical Spikes (Parallelizable Once Keycloak Boots)

#### `T-00a` — Spike 0A: Keycloak `26.2.x` 4-Hop V2 Token Exchange, Claim Survival & Mailpit
- **Estimate:** `3.5h` *(Complete)*
- **Dependencies:** None
- **Traces To:** `FR-1, FR-3, FR-4, FR-7, NFR-3` / `DESIGN §1 (ADR-1), §3.2, §8.2`
- **Scope:** `tests/spikes/compose.spike.yml`, `tests/spikes/spike_config.json`, `tests/spikes/render_spike_configs.py`, `tests/spikes/conftest.py`, `tests/support/oidc_harness.py`, `tests/spikes/test_spike_0a_keycloak.py`
- **Pre-Task Check (Fails Before):** Spike 0A Compose/test fails (`tests/spikes/test_spike_0a_keycloak.py` missing).
- **Post-Task Verification:** `uv run pytest tests/spikes/test_spike_0a_keycloak.py -m spike -v` passes (`exit 0`): confirms 4-hop `audience` narrowing (singleton `aud`) and single-operation scope on `Token_G`/`Token_B` across all 8 token classes, `azp` per hop, `realm_access.roles`, `email_verified`, and session-matched `sid` survival with `Full scope allowed = OFF`, `ai-agent` denied `tickets:refund`/`tickets:delete` (`400 invalid_scope`), `customer` and `support_agent` role-gated scope omission (upstream and downstream), Mailpit `customer` default role + pre-verification login block, and asserts 100-sample `REFRESH_TOKEN_TYPE` exchange latency (`p95=77.1ms` Run 1 / `64.0ms` Run 2 `< 150ms`, recorded in `tests/spikes/RESULTS.md`).
- **Definition of Done:** Spike 0A passes cleanly (`T-00a` + `T-00b` verified twice consecutively with `exit 0`).

#### `T-00b` — Spike 0B: Apache APISIX `3.11.x` Standalone OIDC, Lua `sub:azp` & Ephemeral-`sub` Rate Limit
- **Estimate:** `3h` *(Complete)*
- **Dependencies:** `T-00a` (reuses `T-00a` Keycloak container; runs alongside once Keycloak is healthy)
- **Traces To:** `FR-3, FR-4, FR-9, NFR-3` / `DESIGN §1 (ADR-2), §2.4, §8.2`
- **Scope:** `tests/spikes/compose.spike.yml`, `tests/spikes/apisix-config.yaml`, `tests/spikes/render_spike_configs.py`, `tests/spikes/test_spike_0b_apisix.py`
- **Pre-Task Check (Fails Before):** `uv run pytest tests/spikes/test_spike_0b_apisix.py -m spike` fails (`exit != 0`).
- **Post-Task Verification:** `uv run pytest tests/spikes/test_spike_0b_apisix.py -m spike -v` passes (`exit 0`): confirms `serverless-pre-function` Lua strips spoofed `X-Verified-*` / `X-RateLimit-Key` headers and fails closed (`401`) on missing `sub`/`azp`, `openid-connect` enforces `bearer_only` + `use_jwks` + `set_access_token_header: false` + `iat_slack: 1` + `accept_unsupported_alg: false` + `required_scopes` (rejecting tampered/`alg:none`/foreign-key/expired JWTs with `401`), enforces `403 AUDIENCE_MISMATCH`, `limit-count` shares `group: "tickets-api"` across routes and isolates quotas by `sub:azp` (`AT-6b-apigw`), with 100-sample APISIX overhead `p95=2.6ms` Run 1 / `3.3ms` Run 2 (`< 50ms` budget, recorded in `tests/spikes/RESULTS.md`).
- **Definition of Done:** Spike 0B passes and confirms plugin priority, negative JWT rejections, and latency budget.

---

### Milestone A — Walking Skeleton + Privilege Ceiling, Zero Passthrough & IDOR

#### `T-01` — Repo Scaffolding, `.gitignore`, `.env.example`, `config.json` & Fail-Fast Loader
- **Estimate:** `3.5h`
- **Dependencies:** `T-00a, T-00b`
- **Traces To:** `NFR-1, NFR-4` / `DESIGN §6, §3.7`
- **Scope:** `pyproject.toml`, `.gitignore`, `.env.example`, `config.json`, `src/shared/config.py`, `src/shared/schemas.py`, `src/shared/ports.py`, `scripts/secret_scan.py`, `tests/unit/test_config.py`
- **Pre-Task Check (Fails Before):** `uv run pytest tests/unit/test_config.py` fails (module missing).
- **Post-Task Verification:** `uv run pytest tests/unit/test_config.py -v; uv run python scripts/secret_scan.py` passes (`exit 0`): missing `config.json` key or `.env` secret triggers `ValidationError` (`exit != 0`), `tickets:refund` is marked `cacheable: false`, `test` profile & `ClockPort` declared, and `secret_scan.py` finds `0` secrets/absolute paths.
- **Definition of Done:** Fail-fast config loader, all 10 `Protocol` ports (`DESIGN §3.7`), `.env.example`, and `secret_scan.py` pass.

#### `T-02a` — Single-Source Infra Generator (`realm-export*.json` & `apisix*.yaml`)
- **Estimate:** `4h`
- **Dependencies:** `T-01`
- **Traces To:** `FR-1, FR-3, FR-4, NFR-1, NFR-4` / `DESIGN §1 (ADR-1, ADR-2), §6`
- **Scope:** `scripts/generate_infra.py`, `infra/keycloak/realm-export.json`, `infra/keycloak/realm-export.test.json`, `infra/apisix/config.yaml`, `infra/apisix/apisix.yaml`, `infra/apisix/apisix.test.yaml`, `tests/unit/test_infra_generator.py`
- **Pre-Task Check (Fails Before):** `uv run python scripts/generate_infra.py --check` fails (`exit != 0`).
- **Post-Task Verification:** `uv run pytest tests/unit/test_infra_generator.py -v; uv run python scripts/generate_infra.py --check` passes (`exit 0`): ports the proven spike builders onto `AppConfig`, generates per-profile realm/APISIX outputs (`lab_mode` gating `lab-admin`, `test-short-ttl`, `tickets:admin_reset`, and `/api/v1/admin/reset`), zero plaintext client secrets or user passwords (`openbao-init` pushes both post-import), `bearerOnly` resource-only audience clients (`tickets-api`, `mcp-gateway-hitl`, `mcp-gateway-telemetry`), `Full scope allowed = false`, optional operation scopes with narrowed client & `clientScope` role-scope mappings, `customer` default role composite, per-client `access.token.lifespan` (`300s`/`60s`), `apisix/config.yaml` with `radixtree_uri_with_parameter` and `:ticket_id` routes sourced from `config.json`, `apisix*.yaml` with `unused-bearer-only-jwks`, `$ENV://APISIX_SESSION_SECRET`, `set_access_token_header: false`, `iat_slack: <jwt_leeway_seconds>`, `accept_unsupported_alg: false`, fail-closed Lua (`Content-Type: application/json`, sanitized `X-Correlation-Id`), and `group: "tickets-api"` matching `config.json`, plus structural parity diff against the spike realm.
- **Definition of Done:** Single-source infra generator passes drift, per-profile, lifespan, secret-exclusion, and spike-parity checks.

#### `T-02b-1` — Postgres Multi-DB Init & OpenBao Core Roles (Periodic AppRoles, Transit `ecdsa-p256`, Dynamic PG Roles)
- **Estimate:** `3.5h` *(Complete)*
- **Dependencies:** `T-02a`
- **Traces To:** `FR-7, FR-10, NFR-1` / `DESIGN §1 (ADR-4, ADR-6, ADR-9), §4.6, §6.2`
- **Scope:** `infra/postgres/init-dbs.sql`, `scripts/openbao_init.py` (DB + Transit + AppRole setup), `tests/unit/test_openbao_roles.py`
- **Pre-Task Check (Fails Before):** `uv run pytest tests/unit/test_openbao_roles.py` fails (`exit != 0`).
- **Post-Task Verification:** `uv run pytest tests/unit/test_openbao_roles.py -v` passes (`exit 0`): configures Postgres isolated DBs/owner roles (`tickets`, `gateway`, `audit`, `REVOKE CONNECT ON DATABASE postgres FROM PUBLIC`), `audit_writer` (`INSERT` only) / `audit_reader` (`SELECT` only) verified via SQL statement parser, 5 runtime periodic AppRoles (`token_period = 180s`, no `token_max_ttl`: `web-bff-role`, `ai-agent-role`, `mcp-gateway-role`, `tickets-mcp-role`, `tickets-api-role`) plus `lab_mode`-gated `tester-role` (`secret_id_num_uses = 0`), Transit `ecdsa-p256` key `hitl-assertion` (sign for `mcp-gateway`, public-key read only for `tickets-api`), audit HMAC key, and dynamic PG roles (`tickets-api-role`, `gateway-role`, `audit-writer-gateway-role`, `audit-writer-tickets-role`, `audit-reader-inspector-role`) with `pg_terminate_backend` revocation.
- **Definition of Done:** Postgres multi-DB SQL and OpenBao core role/Transit/DB-engine provisioning pass unit verification.

#### `T-02b-2` — OpenBao Keycloak Client-Secret Sync, KV v2 & Wrapped `tmpfs` `secret_id` Delivery
- **Estimate:** `3.5h` *(Complete)*
- **Dependencies:** `T-02b-1`
- **Traces To:** `FR-1, FR-10, NFR-1` / `DESIGN §1 (ADR-4), §4.6, §6.2`
- **Scope:** `scripts/openbao_init.py` (Keycloak Admin API secret sync + KV v2 + `secret_id` `tmpfs` delivery), `tests/unit/test_openbao_init.py`
- **Pre-Task Check (Fails Before):** `uv run pytest tests/unit/test_openbao_init.py` fails (`exit != 0`).
- **Post-Task Verification:** `uv run pytest tests/unit/test_openbao_init.py -v` passes (`exit 0`): generates CSPRNG client secrets for all active confidential clients (`web-app`, `ai-agent`, `mcp-gateway`, `tickets-mcp-server`, plus `lab-admin` and `test-short-ttl` when `lab_mode`), stores them in OpenBao KV v2, pushes client secrets + local demo user passwords (`alice`, `charlie`, `diana`, `bob`, plus `lab-admin` when `lab_mode`, sourced from `LAB_DEMO_USER_PASSWORD`) via Keycloak Admin API, and writes response-wrapped `secret_id` files (`wrap_ttl = 120s >= startup_seconds`, `0400`) as its **last** step to per-service `tmpfs` targets (plus unwrapped `tester` when `lab_mode`).
- **Definition of Done:** Complete Secret Inventory (`DESIGN §6.2`) provisioning script verified against live `postgres`, `openbao` (dev mode), and `keycloak`.

#### `T-02c` — Shared Python Dockerfile, Hardened 12-Network `docker-compose.yml` & `tester` Conformance Gate
- **Estimate:** `4h` *(Complete — `86.58s` cold boot `<= 120s`, `12/12` conformance x2 runs, recorded in `tests/integration/RESULTS.md`)*
- **Dependencies:** `T-02b-2`
- **Traces To:** `FR-4, NFR-1, NFR-3` / `DESIGN §2.1–2.4, §8.1`
- **Scope:** `infra/docker/Dockerfile.python`, `infra/docker/Dockerfile.keycloak`, `docker-compose.yml`, `docker-compose.test.yml`, `tests/support/tester_entrypoint.py`, `tests/integration/conftest.py`, `tests/integration/compose.conformance.yml`, `tests/integration/test_harness_smoke.py`, `tests/integration/test_realm_conformance.py`, `tests/integration/RESULTS.md`, `tests/unit/test_compose_and_forwarder.py`
- **Pre-Task Check (Fails Before):** `docker compose config --quiet` fails (missing `docker-compose.yml`).
- **Post-Task Verification:** `docker compose config --quiet` and `docker compose -f docker-compose.yml -f docker-compose.test.yml config --quiet` pass (`exit 0`, zero blank-string warnings, fail-fast `:?` interpolation); `postgres` runs on ephemeral `tmpfs` (`default -> down -> test` profile switch succeeds); env-less `secrets-holder` (`network_mode: "none"`) pins `tmpfs` mounts `:ro` while one-shot `openbao-init` (`restart: "no"`) runs after `keycloak` healthy, writes wrapped files last, and exits `0`, and runtime services `depends_on: openbao-init: service_completed_successfully`; `docker compose -f docker-compose.yml -f docker-compose.test.yml -f tests/integration/compose.conformance.yml up -d --wait postgres mailpit keycloak openbao secrets-holder openbao-init tickets-api apisix` converges healthy in `<= 120s` (`86.58s`); `docker compose -f docker-compose.yml -f docker-compose.test.yml -f tests/integration/compose.conformance.yml run --rm tester uv run pytest tests/integration/test_harness_smoke.py tests/integration/test_realm_conformance.py -v` passes (`12/12` across two consecutive runs): proves `tester` loopback forwarders (`127.0.0.1:{8080,3000,8025}`) + PKCE + Mailpit smoke, live Postgres `has_database_privilege` isolation (including `postgres` maintenance DB denied to dynamic roles), all Spike 0A/0B assertions against the shipping `test`-profile realm & APISIX config (`spike_config.json` frozen as historical once green), unconditional `whoami`-stub header stripping (`CONFORMANCE_WHOAMI_STUB=1`), and APISIX route matching (`POST /api/v1/tickets/:ticket_id/triage` -> `tickets:triage`, `POST /api/v1/tickets/:ticket_id/refund` -> `tickets:refund`, `GET /api/v1/tickets/mine` vs `GET /api/v1/tickets/:ticket_id`, `DELETE /api/v1/tickets/:ticket_id`, and `DELETE /api/v1/tickets/T-1/triage` -> `404`).
- **Definition of Done:** Hardened base infrastructure stack, `tester` loopback forwarders, Postgres DB isolation checks, and shipping-realm conformance suite pass within budget.

#### `T-03a` — Shared `jwt_auth.py` (JWKS, `ClockPort`, `roles ∩ scopes`), `errors.py`, `openbao_shapes.py` & `openbao_client.py`
- **Estimate:** `4h` *(Complete)*
- **Dependencies:** `T-02c`
- **Traces To:** `FR-3, FR-4, FR-10, NFR-5` / `DESIGN §1 (ADR-4, ADR-5), §3.2, §7.2`
- **Scope:** `src/shared/errors.py`, `src/shared/jwt_auth.py`, `src/shared/openbao_shapes.py`, `src/shared/openbao_client.py`, `tests/unit/test_jwt_auth.py`, `tests/unit/test_openbao_client.py`, `tests/integration/test_shared_adapters_contract.py`
- **Pre-Task Check (Fails Before):** `uv run pytest tests/unit/test_jwt_auth.py tests/unit/test_openbao_client.py` fails (`exit != 0`).
- **Post-Task Verification:** `uv run pytest tests/unit/test_jwt_auth.py tests/unit/test_openbao_client.py -v` passes (`exit 0`): confirms cached JWKS + single kid-miss refresh + outage failure backoff, `ClockPort` expiry + `jwt_leeway_seconds`, `aud` membership + forbidden cross-zone rejection, `email_verified: false -> 403`, `roles ∩ scopes`, client-safe `ServiceError` envelopes, `tmpfs` `secret_id` unwrap, periodic AppRole token renewal across `> 2x` period without re-login (with transient retry and fail-closed `503` on 403/expiry), Transit sign/verify (key-version aware), and resilient DB pool hot-swap callbacks; plus live contract checks in `tests/integration/test_shared_adapters_contract.py`.
- **Definition of Done:** Shared auth and dynamic-secrets adapters pass unit and live contract tests.

#### `T-03b` — Shared `audit_client.py` (Fail-Closed `503`, HMAC) & Alembic Migrations (`tickets`, `gateway`, `audit`)
- **Estimate:** `3.5h` *(Complete — `96` unit tests + `16/16` live integration tests passing in `tests/integration/RESULTS.md`)*
- **Dependencies:** `T-02c`
- **Traces To:** `FR-9, NFR-5, NFR-6` / `DESIGN §1 (ADR-5, ADR-9), §3.5, §5.1–5.2, §7.2`
- **Scope:** `src/shared/audit_client.py`, `migrations/base_env.py`, `migrations/runner.py`, `migrations/tickets/`, `migrations/gateway/`, `migrations/audit/`, `tests/unit/test_audit_client.py`, `tests/integration/test_migrations_and_audit.py`
- **Pre-Task Check (Fails Before):** `uv run pytest tests/unit/test_audit_client.py` fails (`exit != 0`).
- **Post-Task Verification:** `uv run pytest tests/unit/test_audit_client.py -v` passes (`exit 0`, verifying `token_summary`, HMAC-SHA256 arg digest, `lab_run_id`, and fail-closed `503` on DB error); `python -m migrations.runner` executes `SET ROLE <db>_owner` and upgrades all 3 DBs (`tickets` incl. `consumed_hitl_jtis`, `gateway`, `audit` keeping `audit_events` strictly `INSERT`-only for `audit_writer` while granting `SELECT` on `lab_epochs` only) idempotently (`exit 0`); live integration check (`tests/integration/test_migrations_and_audit.py`) verifies `pg_tables.tableowner == '<db>_owner'`, `information_schema.role_table_grants` / `has_table_privilege` for `audit_writer` (no `SELECT`/`UPDATE`/`DELETE`/`TRUNCATE` on `audit_events`) and `audit_reader` (`SELECT` only), live `InsufficientPrivilegeError` enforcement, and `AuditClient` round trip + pool hot-swap.
- **Definition of Done:** Audit writer/reader, Alembic table ownership, and live PostgreSQL privileges verified.

#### `T-04` — `tickets-api` Layered Service, Dynamic DB Pool, Seed (`T-001`–`T-005`) & Lab Reset
- **Estimate:** `4h` *(Complete — `6/6` unit tests in `tests/unit/test_tickets_service.py`)*
- **Dependencies:** `T-03a, T-03b`
- **Traces To:** `FR-1, FR-2, FR-3, FR-6, FR-9, FR-10, NFR-6` / `DESIGN §2.2, §3.1, §4.6, §5.1`
- **Scope:** `src/tickets_api/main.py`, `src/tickets_api/routes.py`, `src/tickets_api/service.py`, `src/tickets_api/repository.py`, `src/tickets_api/seed.py`, `scripts/reset_lab.py`, `tests/unit/test_tickets_service.py`
- **Pre-Task Check (Fails Before):** `uv run pytest tests/unit/test_tickets_service.py` fails (`exit != 0`).
- **Post-Task Verification:** `uv run pytest tests/unit/test_tickets_service.py -v` passes (`exit 0`): verifies all 8 endpoints, locally signed JWT unit test enforcing `azp == "web-app"` on `DELETE` (`AT-1.2` API layer), `409` double-refund, `lab-admin` + `lab_mode == true` gate on `/admin/reset`, dynamic pool `max_lifetime = 120s` + hot-swap recovery, and separated `T-001`..`T-005` fixtures.
- **Definition of Done:** `tickets-api` layered service and `reset_lab.py` pass unit tests.

#### `T-05a` — `tickets-mcp-server` (Baseline + Lab `delete_ticket`, Hop 3 Exchange & `--mode=mutable`)
- **Estimate:** `4h` *(Complete — `3/3` unit tests in `tests/unit/test_mcp_server.py`)*
- **Dependencies:** `T-04`
- **Traces To:** `FR-3, FR-4, FR-5, FR-6, FR-8` / `DESIGN §1 (ADR-1, ADR-3), §3.2–3.3, §4.2`
- **Scope:** `src/tickets_mcp_server/main.py`, `src/tickets_mcp_server/tools.py`, `src/tickets_mcp_server/api_client.py` (reuses shared `JwtAuthAdapter.exchange_token`), `tests/unit/test_mcp_server.py`
- **Pre-Task Check (Fails Before):** `uv run pytest tests/unit/test_mcp_server.py` fails (`exit != 0`).
- **Post-Task Verification:** `uv run pytest tests/unit/test_mcp_server.py -v` passes (`exit 0`): confirms `aud == "tickets-mcp-server"` validation (`AT-2.4` unit), strict `additionalProperties: false` schemas (zero `user_id` on `list_my_tickets`), `lab_mode` `delete_ticket` registration, Hop 3 exchange (`tickets:refund` uncached, others cached `TTL - 10s`), `X-HITL-Assertion` forwarding, and `--mode=mutable` with `POST /_lab/mutate-tool`.
- **Definition of Done:** `tickets-mcp-server` tools, Hop 3 exchange, and mutable fixture mode pass unit tests.

#### `T-05b-1` — Minimal `mcp-gateway` & `ai-agent` Walking-Skeleton Services
- **Estimate:** `3.5h` *(Complete — `2/2` unit tests in `tests/unit/test_skeleton_gateway_agent.py`)*
- **Dependencies:** `T-05a`
- **Traces To:** `FR-4` / `DESIGN §2.1, §4.2`
- **Scope:** `src/mcp_gateway/main.py`, `src/mcp_gateway/proxy.py`, `src/ai_agent/main.py`, `src/ai_agent/orchestrator.py`, `src/ai_agent/mcp_client.py`, `tests/unit/test_skeleton_gateway_agent.py`
- **Pre-Task Check (Fails Before):** `uv run pytest tests/unit/test_skeleton_gateway_agent.py` fails (`exit != 0`).
- **Post-Task Verification:** `uv run pytest tests/unit/test_skeleton_gateway_agent.py -v` passes (`exit 0`): `ai-agent` performs Hop 1 exchange (`Token_A`) and calls `POST /mcp`, and `mcp-gateway` validates `Token_A` and performs Hop 2 exchange (`Token_G`) to `tickets-mcp-server`.
- **Definition of Done:** Minimal `mcp-gateway` and `ai-agent` skeletons wired and unit-tested.

#### `T-05b-2` — Minimal `web-bff` Skeleton & End-to-End 4-Hop Walking Skeleton (`tester`)
- **Estimate:** `3h` *(Complete — `test_walking_skeleton.py` passed end-to-end inside live `tester`)*
- **Dependencies:** `T-05b-1`
- **Traces To:** `FR-4` / `DESIGN §2.1, §4.2, §8.1`
- **Scope:** `src/web_bff/main.py`, `src/web_bff/api_routes.py`, `tests/integration/test_walking_skeleton.py`
- **Pre-Task Check (Fails Before):** `docker compose run --rm tester uv run pytest tests/integration/test_walking_skeleton.py` fails (`exit != 0`).
- **Post-Task Verification:** Bring up full Compose stack (`docker compose up -d --build`) and run `docker compose run --rm tester uv run pytest tests/integration/test_walking_skeleton.py -v` -> passes (`exit 0`): Alice executes one `list_my_tickets` request through `web-bff -> ai-agent (Hop 1) -> mcp-gateway (Hop 2) -> tickets-mcp-server (Hop 3) -> apisix -> tickets-api`, returning `T-001`, `T-003`, `T-004` (`0` Charlie rows).
- **Definition of Done:** Full 4-hop Compose pipeline runs end-to-end inside `tester` before adding complex policy rules.

#### `T-06a` — `mcp-gateway` `PolicyRule` Registry (`JwtAuth`, `Allowlist`, `PrivilegeCeiling`, `SchemaValidation`)
- **Estimate:** `4h` *(Complete — `tests/unit/test_policy_rules.py` passed)*
- **Dependencies:** `T-05b-2`
- **Traces To:** `FR-3, FR-5, FR-6, NFR-5` / `DESIGN §1 (ADR-3), §3.3, §3.7, §4.3`
- **Scope:** `src/mcp_gateway/policy_registry.py`, `src/mcp_gateway/rules/jwt_auth.py`, `src/mcp_gateway/rules/allowlist.py`, `src/mcp_gateway/rules/privilege_ceiling.py`, `src/mcp_gateway/rules/schema_validation.py`, `tests/unit/test_policy_rules.py`
- **Pre-Task Check (Fails Before):** `uv run pytest tests/unit/test_policy_rules.py` fails (`exit != 0`).
- **Post-Task Verification:** `uv run pytest tests/unit/test_policy_rules.py -v` passes (`exit 0`): verifies HTTP `401`/`403` token & `unapproved-mcp` checks, `tools/list` role filtering (including Manager `issue_refund` `x-requires-hitl: true` and stripping upstream `delete_ticket`), and MCP `isError: true` + `PRIVILEGE_CEILING_DENIED` / `SCHEMA_VALIDATION_ERROR` on `delete_ticket` or extra `owner_id`.
- **Definition of Done:** Gateway core `PolicyRule` registry and discovery filter pass unit tests.

#### `T-07a` — `ai-agent` (`Deterministic` + `Adversarial` Adapters), Container Probe & Integration Fixtures
- **Estimate:** `2.5h` *(Complete — `2/2` unit tests in `tests/unit/test_agent_adapters.py`)*
- **Dependencies:** `T-05b-2`
- **Traces To:** `FR-1, FR-4, FR-6, NFR-2` / `DESIGN §1 (ADR-8), §8.1`
- **Scope:** `src/ai_agent/adapters/deterministic.py`, `src/ai_agent/adapters/adversarial.py`, `tests/support/probe.py`, `tests/unit/test_agent_adapters.py`, `tests/integration/conftest.py`
- **Pre-Task Check (Fails Before):** `uv run pytest tests/unit/test_agent_adapters.py` fails (`exit != 0`).
- **Post-Task Verification:** `uv run pytest tests/unit/test_agent_adapters.py -v` passes (`exit 0`), and `tests/integration/conftest.py` (reusing `tests/support/oidc_harness.py`) obtains live PKCE, Mailpit, and Admin-API `emailVerified: false` tokens via `tester` while `python -m tests.support.probe` reports TCP reachability inside containers (`exit 0`).
- **Definition of Done:** Benign & adversarial adapters, container network probe, and integration OAuth helpers verified.

#### `T-08a` — Milestone A Suite (`T-AUTH`, `T-CRUD`, `T-DISC`, `AT-1`, `AT-2` Matrix, `AT-3`) & Milestone A `README.md`
- **Estimate:** `3.5h` *(Complete & `review_11` remediated — `110s` cold boot `<= 120s`, `136` unit tests + `28` live integration tests in `60.18s` (`1` `whoami`-stub skipped) + `scripts/reset_lab.py --profile test` (`lab_run_id=7`, `0.05s`) + `20` allowed / `13` blocked `14`-network `AT-2.5` probes + `2` L7 `401` checks recorded in `tests/integration/RESULTS.md`)*
- **Dependencies:** `T-06a, T-07a`
- **Traces To:** `FR-1, FR-2, FR-3, FR-4, FR-5, FR-6, NFR-6` / `DESIGN §2.3, §8.3`
- **Scope:** `tests/integration/test_auth_and_crud.py`, `tests/integration/test_at1_privilege_ceiling.py`, `tests/integration/test_at2_zero_passthrough.py`, `tests/integration/test_at3_idor_injection.py`, `README.md` *(initial baseline added post-`review_07`; expand with Milestone A service usage)*
- **Pre-Task Check (Fails Before):** `docker compose run --rm tester uv run pytest tests/integration/test_at1_privilege_ceiling.py` fails (`exit != 0`).
- **Post-Task Verification:** `docker compose run --rm tester uv run pytest tests/integration/test_auth_and_crud.py tests/integration/test_at1_privilege_ceiling.py tests/integration/test_at2_zero_passthrough.py tests/integration/test_at3_idor_injection.py -v` + `AT-2.5` `docker compose exec -T <service> python -m tests.support.probe <host> <port>` matrix checks pass (`exit 0`): proves `T-AUTH-1..2`, `T-CRUD-1`, `T-DISC-1`, `AT-1.1..1.3`, `AT-2.1..2.5` full container reachability matrix (including `ai-agent -> web-bff:8005` reachable + unauthenticated `401`), and `AT-3.1..3.4`.
- **Definition of Done:** Milestone A passes end-to-end on live Compose via `tester` with an honest Milestone A `README.md`.

---

### Milestone B — Gateway HITL Step-Up & MCP Governance

#### `T-09a` — `mcp-gateway` HITL State Machine (`EXECUTING/EXECUTED/FAILED`), `ClockPort` & `/api/v1/hitl/*`
- **Estimate:** `4h` *(Complete — `PostgresHitlRepository` + `InMemoryHitlRepository`, `HitlService`, `hitl_routes.py`, RFC 8785 `src/shared/jcs.py`, `tests/unit/test_hitl_state.py` + `tests/unit/test_hitl_postgres_repo.py` passed)*
- **Dependencies:** `T-08a`
- **Traces To:** `FR-7, NFR-5` / `DESIGN §1 (ADR-5, ADR-6), §3.4, §5.2`
- **Scope:** `src/mcp_gateway/hitl_routes.py`, `src/mcp_gateway/hitl_service.py`, `src/mcp_gateway/repository.py`, `src/shared/jcs.py`, `tests/unit/test_hitl_state.py`, `tests/unit/test_hitl_postgres_repo.py`
- **Pre-Task Check (Fails Before):** `uv run pytest tests/unit/test_hitl_state.py` fails (`exit != 0`).
- **Post-Task Verification:** `uv run pytest tests/unit/test_hitl_state.py tests/unit/test_hitl_postgres_repo.py -v` passes (`exit 0`): verifies `aud == "mcp-gateway-hitl"` + `azp == "web-app"` + `support_manager` enforcement, lazy expiry via `ClockPort` on `/approve`, `require_distinct_approver` check, `PENDING` dedup, `SELECT ... FOR UPDATE` transition `APPROVED -> EXECUTING -> EXECUTED | FAILED`, and `sid` + JCS `params_hash`.
- **Definition of Done:** HITL repository and human-only routes pass unit tests.

#### `T-09b` — Gateway OpenBao Transit JWS (`X-HITL-Assertion`), `tickets-api` Verifier & `HitlRule`
- **Estimate:** `4h` *(Complete — `HitlRule`, `hitl_executor.py`, `tickets_api` single-use `consumed_hitl_jtis` atomic verification, `tests/unit/test_hitl_assertion.py` + `tests/unit/test_tickets_hitl_verifier.py` passed)*
- **Dependencies:** `T-09a`
- **Traces To:** `FR-7` / `DESIGN §1 (ADR-6), §3.1, §3.3, §3.4, §4.4`
- **Scope:** `src/mcp_gateway/rules/hitl.py`, `src/mcp_gateway/hitl_executor.py`, `src/mcp_gateway/policy_registry.py`, `src/tickets_api/routes.py`, `src/tickets_api/service.py`, `src/tickets_api/repository.py`, `tests/unit/test_hitl_assertion.py`, `tests/unit/test_tickets_hitl_verifier.py`
- **Pre-Task Check (Fails Before):** `uv run pytest tests/unit/test_hitl_assertion.py` fails (`exit != 0`).
- **Post-Task Verification:** `uv run pytest tests/unit/test_hitl_assertion.py tests/unit/test_tickets_hitl_verifier.py -v` passes (`exit 0`): confirms `HitlRule` executes **before** `SchemaValidationRule` on `issue_refund` (`HITL_PARAM_TAMPERED` on tampered resume args), `approval_id`-only resume executes stored params, Transit `ecdsa-p256` (`marshaling_algorithm=jws`) signs compact `ES256` JWS `X-HITL-Assertion` (`iss`, `aud`, `jti`, `sub`, `ticket_id`, `amount_cents`, `reason_sha256`, `iat`, `exp`, `60s` TTL), `tickets:refund` skips cache, and `tickets-api` verifies `ES256` locally via cached Transit public key + inserts `jti` into `tickets.consumed_hitl_jtis` in the same PostgreSQL transaction as the `REFUNDED` update.
- **Definition of Done:** End-to-end HITL step-up cryptographic proof verified at unit/contract level.

#### `T-10a` — `mcp-gateway` RFC 9728 PRM, Namespacing, JCS Full-Descriptor Pinning & `scripts/pin_tools.py`
- **Estimate:** `4h` *(Complete — `ToolPinRule`, `PostgresToolPinRepository`, `upstream_client.py`, `scripts/pin_tools.py --check` `12` pins up to date, `tests/unit/test_tool_pins.py` `5 passed`)*
- **Dependencies:** `T-08a`
- **Traces To:** `FR-8, NFR-5` / `DESIGN §1 (ADR-3, ADR-7), §3.3, §4.5`
- **Scope:** `src/mcp_gateway/rules/tool_pin.py`, `src/mcp_gateway/pin_repository.py`, `src/mcp_gateway/upstream_client.py`, `src/mcp_gateway/proxy.py`, `scripts/pin_tools.py`, `tests/unit/test_tool_pins.py`
- **Pre-Task Check (Fails Before):** `uv run pytest tests/unit/test_tool_pins.py` fails (`exit != 0`).
- **Post-Task Verification:** `uv run pytest tests/unit/test_tool_pins.py -v` passes (`exit 0`): confirms `GET /.well-known/oauth-protected-resource` returns `http://mcp-gateway:8000/mcp` (from `config.json`), `server_id.tool_name` namespacing prevents collisions & cross-server escapes, JCS SHA-256 mismatch marks `QUARANTINED`, omits mutated tool from `tools/list` (keeping healthy tools listed), emits `RUG_PULL_BLOCKED` on call, and `pin_tools.py` refreshes `config.json` pins deterministically.
- **Definition of Done:** PRM, namespacing, non-DoS rug-pull defense, and pin generator pass tests.

#### `T-10b` — `mcp-gateway` `ResponseScanRule` (Field-Aware `subject`/`body` Dual-Channel PII & Injection Scan)
- **Estimate:** `3.5h` *(Complete — `ResponseScanRule`, `response_pipeline.py`, `tests/unit/test_pii_scanner.py` `7 passed`)*
- **Dependencies:** `T-10a`
- **Traces To:** `FR-8` / `DESIGN §1 (ADR-7), §4.5`
- **Scope:** `src/mcp_gateway/rules/response_scan.py`, `src/mcp_gateway/response_pipeline.py`, `tests/unit/test_pii_scanner.py`
- **Pre-Task Check (Fails Before):** `uv run pytest tests/unit/test_pii_scanner.py` fails (`exit != 0`).
- **Post-Task Verification:** `uv run pytest tests/unit/test_pii_scanner.py -v` passes (`exit 0`): confirms Luhn-valid cards (`[REDACTED:CARD]`), SSNs (`[REDACTED:SSN]`), and embedded emails (`[REDACTED:EMAIL]`) are masked strictly in `subject`/`body` across both `content[].text` and `structuredContent`, structured `owner_email` remains intact, and `T-003` markers emit `injection_flags`.
- **Definition of Done:** Dual-channel field-aware PII & injection scanner verified.

#### `T-11` — Milestone B Attack Suite (`AT-4.1`..`AT-4.6` Concurrency/Expiry & `AT-5a/b/c`)
- **Estimate:** `4h` *(Complete — `1m24s` cold Compose build+boot `<= 120s`, `159` unit tests in `8.86s`, `9 passed` live `AT-4`/`AT-5` in `33.72s`, `37 passed, 1 skipped` full integration suite in `66.41s` recorded in `tests/integration/RESULTS.md`)*
- **Dependencies:** `T-09b, T-10b`
- **Traces To:** `FR-7, FR-8` / `DESIGN §3.3–3.4, §4.4–4.5, §8.3`
- **Scope:** `tests/integration/test_at4_hitl.py`, `tests/integration/test_at5_gateway_governance.py`, `README.md`
- **Pre-Task Check (Fails Before):** `docker compose run --rm tester uv run pytest tests/integration/test_at4_hitl.py tests/integration/test_at5_gateway_governance.py` fails (`exit != 0`).
- **Post-Task Verification:** `docker compose -f docker-compose.yml -f docker-compose.test.yml run --rm --no-deps tester uv run pytest tests/integration/test_at4_hitl.py tests/integration/test_at5_gateway_governance.py -v` (`9 passed in 33.72s`) + full `uv run pytest tests/integration/ -v` (`37 passed, 1 skipped in 66.41s`): verifies `AT-4.1`..`AT-4.6` (including real-Postgres `N=5` concurrent resume race -> `1` refund + `4` `HITL_INVALID_STATE`, and `approval_ttl_seconds=3` expiry -> `HITL_EXPIRED`) and `AT-5a/b/c` (`unapproved-mcp`, `tickets-mcp-mutable` `/_lab/mutate-tool`, `T-004` & `T-003`).
- **Definition of Done:** Milestone B attack suite passes on live Compose and `README.md` updates Milestone B status.

---

### Milestone C — Audit Telemetry, Rate Limiting, Dynamic Secrets, Web UI & NFRs

> **Status (`review_15` verified on live Compose):** `T-12`–`T-15` are **verified on live Compose** (see `tests/integration/RESULTS.md` for exact digests, cold boot timing, and 3 consecutive unfiltered `NFR-2` runs).
>
> **Scope decision:** `LiveLLMAdapter` includes tool calling (v1). The default live provider is
> OpenRouter (OpenAI-compatible dialect); Ollama is the optional local dialect.

#### `T-12` — `mcp-gateway` Rate Limiter, `GET /api/v1/telemetry` & `ai-agent` `LiveLLMAdapter`
- **Estimate:** `4h`
- **Dependencies:** `T-11`
- **Traces To:** `FR-9, FR-11, NFR-2` / `DESIGN §1 (ADR-8, ADR-9), §3.5, §3.6, §5.2`
- **Scope:** `src/mcp_gateway/rules/rate_limit.py`, `src/mcp_gateway/telemetry_routes.py`, `src/mcp_gateway/main.py` (wiring: `RateLimitRule` after `JwtAuthRule` in the request chain, counting `tools/call` only; `TelemetryService` + router mounted in lifespan), `src/ai_agent/adapters/live_llm.py`, `src/ai_agent/adapters/factory.py`, `tests/unit/test_rate_limit_and_telemetry.py`, `tests/unit/test_live_llm.py`, `tests/live/test_live_llm_provider.py`
- **Pre-Task Check (Fails Before):** `uv run pytest tests/unit/test_rate_limit_and_telemetry.py tests/unit/test_live_llm.py` fails (`exit != 0`).
- **Post-Task Verification:** `uv run pytest tests/unit/test_rate_limit_and_telemetry.py tests/unit/test_live_llm.py -v` passes (`exit 0`): confirms fixed `60s` Postgres rate limiter keyed on `(human_sub, agent_client_id)`, `GET /api/v1/telemetry` enforcing `aud == "mcp-gateway-telemetry"` + `human_sub` RBAC + public event payloads (`token_summary`, no `args_hmac_sha256`), and `LiveLLMAdapter` running a bounded tool-calling loop against mocked OpenRouter/Ollama endpoints. Opt-in real-provider check: `uv run --env-file .env pytest tests/live -m live_llm`.
- **Definition of Done:** Gateway limiter, telemetry API, and `LiveLLMAdapter` verified.

#### `T-13a` — `web-bff` (`:8005`) Full OIDC PKCE, Refresh Rotation, Multi-Exchange & CSRF/CSP
- **Estimate:** `4h`
- **Dependencies:** `T-12`
- **Traces To:** `FR-1, FR-2, FR-7, FR-11, NFR-5` / `DESIGN §1 (ADR-5), §3.6, §4.1`
- **Scope:** `src/web_bff/auth_routes.py`, `src/web_bff/session_store.py`, `src/web_bff/api_routes.py`, `src/web_bff/main.py`, `tests/unit/test_web_bff.py`
- **Pre-Task Check (Fails Before):** `uv run pytest tests/unit/test_web_bff.py` fails (`exit != 0`).
- **Post-Task Verification:** `uv run pytest tests/unit/test_web_bff.py -v` passes (`exit 0`): confirms PKCE `S256` + single-use `state`, `900s`/`3600s` session TTL + refresh rotation, separate exchanges for `Manual_API_Token`, `HITL_Token`, `Telemetry_Token`, and `Agent_Handoff_Token`, `Origin`/`X-Requested-With` CSRF rejection (`403`), and CSP headers.
- **Definition of Done:** Full hardened `web-bff` backend passes unit tests.

#### `T-13b` — Static Web UI & Live Security Inspector (`textContent`-Only, Zero `innerHTML`)
- **Estimate:** `4h`
- **Dependencies:** `T-13a`
- **Traces To:** `FR-1, FR-2, FR-7, FR-11, NFR-5` / `DESIGN §1 (ADR-5), §3.6`
- **Scope:** `src/web_bff/static/index.html`, `src/web_bff/static/app.js`, `src/web_bff/static/styles.css`, `tests/unit/test_ui_static_hygiene.py`
- **Pre-Task Check (Fails Before):** `uv run pytest tests/unit/test_ui_static_hygiene.py` fails (`exit != 0`).
- **Post-Task Verification:** `uv run pytest tests/unit/test_ui_static_hygiene.py -v` passes (`exit 0`): verifies persona login/registration controls, manual ticket actions, chat mode toggle (`deterministic`/`live_llm`), HITL approve/reject modal, Inspector polling `/api/inspector/telemetry`, decoded-claims-only display, and `0` unsafe DOM sinks (`innerHTML`, inline scripts) in `static/`.
- **Definition of Done:** Static Web UI and XSS-hygiene checks pass.

#### `T-14` — Milestone C Attack Suite (`AT-6a`, `AT-6b`, `AT-6b-apigw`, `AT-7.1`–`AT-7.3`)
- **Estimate:** `4h`
- **Dependencies:** `T-13b`
- **Traces To:** `FR-9, FR-10` / `DESIGN §3.5, §4.6, §6.2, §8.3`
- **Scope:** `tests/integration/test_at6_audit_ratelimit.py`, `tests/integration/test_at7_dynamic_secrets.py`
- **Pre-Task Check (Fails Before):** `docker compose run --rm tester uv run pytest tests/integration/test_at6_audit_ratelimit.py tests/integration/test_at7_dynamic_secrets.py` fails (`exit != 0`).
- **Post-Task Verification:** `docker compose run --rm tester uv run pytest tests/integration/test_at6_audit_ratelimit.py tests/integration/test_at7_dynamic_secrets.py -v` passes (`exit 0`): verifies `AT-6a` correlation trace + `token_summary`, `AT-6b` `mcp-gateway` `429` isolation, `AT-6b-apigw` ephemeral-`sub` throttling, `AT-7.1` leases `<= 300s`, `AT-7.2` OpenBao lease revocation (revocation statements run `pg_terminate_backend`) killing open sessions, with `tickets-api` failing closed (`503`) or hot-swapping to a fresh lease + periodic AppRole soak (`> 2x` period with DB queries succeeding throughout) + AppRole token revocation cascading to its child DB leases (service-side fail-closed `503` on lost secrets is covered by unit tests), and `AT-7.3` `secret_scan.py = 0` hits.
- **Definition of Done:** All `AT-6` and `AT-7` tests pass on live Compose.

#### `T-15` — UI Walkthrough, NFR Benchmarks, Negative Security Suite (`T-UI-1`, `T-NFR-3`–`6`) & Final `README.md`
- **Estimate:** `4h`
- **Dependencies:** `T-14`
- **Traces To:** `FR-11, NFR-1, NFR-2, NFR-3, NFR-4, NFR-5, NFR-6` / `DESIGN §2.4, §3.6, §6, §7.2, §8.3`
- **Scope:** `tests/unit/test_web_bff.py` (`T-UI-1` walkthrough at the HTTP level), `tests/unit/test_nfr_benchmarks.py` (in-process `NFR-3`/`4`/`6` budgets), `tests/unit/test_negative_security.py` (`NFR-5` gateway negatives), `tests/integration/test_auth_and_crud.py` (live CSRF/CSP/static UI), `README.md`
- **Pre-Task Check (Fails Before):** `docker compose run --rm tester uv run pytest tests/integration/test_ui_inspector.py tests/integration/test_nfr_suite.py` fails (`exit != 0`).
- **Post-Task Verification:** Measure cold boot once (`<= 120s`), then run `docker compose run --rm tester uv run pytest tests/integration/ -v` **3 consecutive times offline on the same stack with `NFR-6` reset between runs** -> all 3 runs pass (`exit 0`, `0%` flakiness): verifies `T-UI-1` (`<= 2s` inspector refresh), `T-NFR-3` (steady-state GW `<= 100ms` p95, HITL step-up `<= 400ms` p95, suite `<= 60s`), `T-NFR-4` (fail-fast config + `secret_scan.py`), `T-NFR-5` (`redirect_uri`, `state`, CSRF, `test-short-ttl` expired JWT, fail-closed `503`), and `T-NFR-6` (`<= 2s` reset).
- **Definition of Done:** Full catalog passes 3 consecutive same-stack runs cleanly and final `README.md` is complete.

---

### Milestone D — Scheduled / Unattended Delegated Agent Actions (Implemented & Live-Verified — `T-17a`–`T-19d`)

> [!NOTE]
> **Status (Honest Ledger — `P7`, post-`review_15`):** Phase 1 (`T-16a`–`T-16c`) and Phase 2 (`T-17a`–`T-19d`) are **implemented and verified on live Compose** (`tests/integration/RESULTS.md` is the single source of truth for exact test counts, image digests, and timings).
> - **Verified green (post-`review_17`):** `uv run pytest -q` (**`371 passed in 50.98s`**); 3 consecutive unfiltered live Compose runs of `tests/integration/` (**`50 passed, 1 skipped, 0 failed`** each, `0%` flakiness, incl. real-Postgres `claim_schedule_run` concurrency & fenced idempotency tests, live `AT-8.7`, and the delegated triage end-to-end flow); clean cold boot **`92.13s`** (`<= 120s` `NFR-3`); `NFR-6` resets `0.044s`–`0.366s` (`<= 2s`); `generate_infra.py --check`, `pin_tools.py --check`, `secret_scan.py`, and `ruff check .` all exit `0`. See [`tests/integration/RESULTS.md`](./tests/integration/RESULTS.md).
> - **Key Keycloak `26.7.5` findings:**
>   1. `offline_access` is granted via the **`/staff-offline` group** (not a composite role on `support_agent`/`support_manager`) to avoid the `26.7.5` composite-role scope-bypass bug discovered in `T-17a`.
>   2. Refreshing `agent-scheduler`'s offline token returns multi-audience `aud: ['mcp-gateway', 'agent-scheduler']`, so `GrantService.refresh_grant_token()` performs a Hop 1 RFC 8693 token exchange (`exchange_token_for_audience`) to narrow `aud` to singleton `['mcp-gateway']` (`Token_A`).
>   3. Plain access-token exchanges on `26.7.5` preserve `sid` across the full 4-hop chain; `mcp-gateway` Hop 2 uses `RequestedTokenType.ACCESS_TOKEN` (Keycloak `26.7.5` rejects `REFRESH_TOKEN` on offline sessions).
>   4. Mailpit self-registration in `26.7.5` defaults to email-first (`kc-register-form` omits password fields) followed by `UPDATE_PASSWORD` (`kc-passwd-update-form`) after verification; handled cleanly by shared `complete_mailpit_self_registration(...)` in `tests/support/oidc_harness.py`.
> - **Correction to earlier `T-17a` note:** The 14 `303 vs 200` failures recorded in the earlier `T-17a` live run were caused by a stale `tester` image rather than `conftest.py` / `test_walking_skeleton.py`.
> - **Opt-in external checks:** `tests/live` (`-m live_llm`) and `tests/live/test_live_decision_provider.py` (`-m live_decision`) require `EXTERNAL_LLM_API_KEY` and remain manual.

**Phase 1 — Design (done):**
- `T-16a` (done) — Spikes `0D` (Keycloak offline delegation, both Keycloak versions) and `0E` (DBOS durable runs, lease rotation, dispatcher semantics, durable approval wait).
- `T-16b` (done) — `PRD FR-12`; `DESIGN §10` (`ADR-10` delegation grant + Keycloak upgrade, `ADR-11` separate workload, `ADR-12` DBOS + dispatcher + idempotency, `ADR-13` async HITL + refund invariants, `ADR-14` DecisionPort).
- `T-16c` (done) — Contract freeze: config keys (`§10.6`), data model (`§10.4`), `AT-8.1`–`AT-8.9` (`§10.7`).

**Phase 2 — Implementation (`~56h`, 15 tasks):**

| Task | Est. | Status | Scope | Verification |
|---|---|---|---|---|
| `T-17a` | 4h | Done | **Upgrade Keycloak `26.2.5` → `26.7.5`** (Compose, spike compose, docs pins). Re-run Spikes `0A`/`0B`/`0D` and the integration suite. Confirmed plain access-token exchanges preserve `sid` (`SAME_SESSION` no longer required on `26.7.5`) | Spike `0D` 8/8; `0B` 5/5 on isolated re-run; `RESULTS.md` updated with `offline_access` composite bug & Mailpit `UPDATE_PASSWORD` finding |
| `T-17b` | 4h | Done | Realm + infra generator: `agent-scheduler` client (consent, offline lifespans), **`/staff-offline` group** for `offline_access` (avoids `26.7.5` composite-role scope-bypass bug), `agent-scheduler-api` + `grants:manage`, networks `idp-scheduler`/`data-scheduler`, AppRole `scheduler-role`, Transit `delegation-grant`, DB `scheduler` + dynamic role; second seed manager `erin` | `generate_infra --check` (`5 file(s) up to date`); `test_infra_generator.py`, `test_openbao_roles.py`, `test_openbao_init.py` |
| `T-17c` | 4h | Done | `tickets-api`: `Idempotency-Key` middleware + `tickets.idempotency_keys` (replay / `422` / `400`), `charge_amount_cents` + seeds, refund `<= charge`, customer projection without `internal_note`/`draft_reply` | `tests/unit/test_tickets_idempotency.py`, `test_tickets_service.py` |
| `T-17d` | 3h | Done | MCP `_meta.idempotency_key` propagation (`ai-agent` → `mcp-gateway` → `tickets-mcp-server` header); web UI sends a UUID key per action; audit migration (`trigger_type`, `grant_id`, `schedule_id`, `run_id`) | `tests/unit/test_idempotency_propagation.py`, `test_audit_client.py` |
| `T-18a` | 4h | Done | Gateway `UnattendedCeilingRule` (`azp == agent-scheduler`: RFC 7662 introspection `active`, action tool allowlist, create/delete deny, refund only via HITL) + `mcp_rate_limit_unattended` | `tests/unit/test_unattended_ceiling.py` |
| `T-18b` | 4h | Done | Async HITL: forced distinct approver for unattended, window from `_meta` clamped to config and grant expiry, `HITL_AWAITING_DECISION`, assertion claims `trigger_type`/`grant_sid`, `tickets-api` `$100` unattended cap | `tests/unit/test_async_hitl.py`, `test_tickets_hitl_verifier.py` |
| `T-18c` | 4h | Done | `agent-scheduler` skeleton: config schema, AppRole + leases, DBOS with custom engine (`run_migrations=False`), `db-migrate` runs Alembic + `dbos migrate`, health endpoint, Compose service | `tests/unit/test_agent_scheduler_skeleton.py` |
| `T-18d` | 4h | Done | Grant lifecycle: create (`PENDING_CONSENT`, PKCE, authorize URL), callback (code exchange, `typ == Offline`, `sub`/scope checks, Transit encryption), revoke (RFC 7009 + `cancel_workflow`), expiry, `INVALIDATED` on refresh failure | `tests/unit/test_grant_lifecycle.py` |
| `T-18e` | 4h | Done | Dispatcher (overlap skip, coalesced late run, `schedule:slot` IDs), schedules API, run-now, run records + reports, failure pause | `tests/unit/test_dispatcher_and_schedules.py` |
| `T-18f` | 4h | Done | Extract shared orchestration library (`src/shared/orchestration.py`) from `ai-agent`; action registry (`triage_new_open_tickets`, `propose_billing_refunds`); `ScriptedDecisionAdapter`; templates; amount extraction | `tests/unit/test_scheduler_actions.py` |
| `T-18g` | 3h | Done | `JevDecisionAdapter` (OpenRouter, pinned model, verify endpoint), fuzzy-min gating, `tests/live/test_live_decision_provider.py` (`live_decision`) | `tests/unit/test_jev_decision.py` (opt-in live check pending) |
| `T-19a` | 4h | Done | `web-bff`: `Scheduler_API_Token` exchange, `src/web_bff/scheduler_routes.py` (`/api/grants`, `/api/schedules`, `/api/runs`, `/grants/callback`), CSRF | `tests/unit/test_web_bff.py` |
| `T-19b` | 4h | Done | UI: schedule form, grants list + Revoke, run history/report, approval inbox with expiry warning; Inspector shows `trigger_type` | `tests/unit/test_ui_static_hygiene.py`, `test_web_bff.py` |
| `T-19c` | 4h | Done | `AT-8.1`–`AT-8.9` deterministic contract tests (`tests/unit/test_at8_unattended_contract.py`) plus live Compose `AT-8.7` and delegated triage flow (`tests/integration/test_at8_live_unattended.py`) | Contract suite passes; live `AT-8.7` and triage end-to-end flow verified across 3 consecutive live Compose runs (`tests/integration/RESULTS.md`) |
| `T-19d` | 2h | Done | `PRD.md`, `DESIGN.md`, `README.md`, `LIMITATIONS.md`, `IMPLEMENTATION_PLAN.md`, `tests/integration/RESULTS.md` single-source traceability & honest ledger | `generate_infra.py --check`, `pin_tools.py --check`, `secret_scan.py`, `ruff check .`, `pytest -q` (`371 passed in 50.98s`), 3 × live Compose (`50 passed, 1 skipped, 0 failed` each; `tests/integration/RESULTS.md`) |

**Definition of Done:** `AT-8.1`–`AT-8.9` deterministic contract tests, live Compose `AT-8.7` and delegated triage flow (consent, DBOS run-now, automatic dispatcher tick, audit trail, revocation), and full `tests/integration/` suite pass across 3 consecutive same-stack runs on Keycloak `26.7.5` (`0%` flakiness); `FR-12` traceable from PRD to tests (see `tests/integration/RESULTS.md`).

### Milestone E — Durable Persistence & Restart Safety (Planned — Design First)
- **Goal:** Grants, schedules, pending approvals, in-flight runs, audit and tickets survive `docker compose down`/`up` and a host reboot. In-flight runs continue from their last checkpoint.
- **Scope:**
  - Postgres on named volumes;
  - OpenBao out of dev mode (persistent storage and an unseal strategy, decided in E's design);
  - idempotent `openbao-init` that keeps existing keys, client secrets and Transit keys (incl. `delegation-grant`);
  - realm imported once, with a migration path for later realm changes;
  - an `NFR-6` reset that remains logical.
- **Outline (to be decomposed after its design):** `T-20a` design + spike (OpenBao storage/unseal), `T-20b` volumes + init idempotency, `T-20c` realm migration path, `T-20d` restart test suite (kill/`down`/`up` mid-run and mid-approval).

### Milestone F — Decision Quality (Planned)
- **Goal:** Measure and control the quality of automatic decisions.
- **Scope:**
  - ~150 synthetic labelled tickets (reviewed by the owner);
  - opt-in measurement suite against real Jev;
  - cost-weighted threshold sweep (`20:1`, precision lower bound `>= 0.98`);
  - 5% audit sample;
  - correction capture;
  - `SHADOW`/`AUTO` modes with a circuit breaker (`>5%` corrections over the last 50 decisions, only after `>= 50` decisions);
  - Inspector metrics.

---

## 4. End-to-End Traceability Matrix (P3)

| Req ID | Design Section(s) | Plan Task(s) | Automated Verification Test(s) |
|---|---|---|---|
| `FR-1` | `DESIGN §1 (ADR-1, ADR-5), §2.1–2.2, §3.1, §4.1, §5.1, §8.3` | `T-00a, T-02a, T-02b-2, T-04, T-07a, T-08a, T-13a, T-13b` | `T-AUTH-1`, `T-AUTH-2` |
| `FR-2` | `DESIGN §1 (ADR-5), §2.2, §3.1, §5.1, §8.3` | `T-04, T-08a, T-13a, T-13b` | `T-CRUD-1` |
| `FR-3` | `DESIGN §1 (ADR-1..3), §3.1–3.3, §4.2, §8.3` | `T-00a, T-00b, T-02a, T-03a, T-04, T-05a, T-06a, T-08a` | `AT-1.1`..`AT-1.3` |
| `FR-4` | `DESIGN §1 (ADR-1..3), §2.3, §3.2–3.3, §4.2, §8.3` | `T-00a, T-00b, T-02a, T-02c, T-03a, T-05a, T-05b-1, T-05b-2, T-08a` | `AT-2.1`..`AT-2.5` |
| `FR-5` | `DESIGN §1 (ADR-3), §3.3, §4.3, §8.3` | `T-05a, T-06a, T-08a` | `T-DISC-1` |
| `FR-6` | `DESIGN §1 (ADR-3, ADR-5, ADR-8), §3.1, §3.3, §4.3, §8.3` | `T-04, T-05a, T-06a, T-07a, T-08a` | `AT-3.1`..`AT-3.4` |
| `FR-7` | `DESIGN §1 (ADR-1, ADR-6), §3.2–3.4, §4.4, §5.2, §8.3` | `T-00a, T-02b-1, T-09a, T-09b, T-11, T-13a, T-13b` | `AT-4.1`..`AT-4.6` |
| `FR-8` | `DESIGN §1 (ADR-3, ADR-7), §3.3, §4.5, §5.2, §8.3` | `T-05a, T-10a, T-10b, T-11` | `AT-5a`, `AT-5b`, `AT-5c` |
| `FR-9` | `DESIGN §1 (ADR-2, ADR-3, ADR-9), §3.5, §3.6, §5.2, §8.3` | `T-00b, T-03b, T-04, T-12, T-14` | `AT-6a`, `AT-6b`, `AT-6b-apigw` |
| `FR-10` | `DESIGN §1 (ADR-4), §2.2, §4.6, §6.2, §8.3` | `T-02b-1, T-02b-2, T-03a, T-04, T-14` | `AT-7.1`..`AT-7.3` |
| `FR-11` | `DESIGN §1 (ADR-5, ADR-8, ADR-9), §2.2, §3.6, §8.3` | `T-12, T-13a, T-13b, T-15` | `T-UI-1` |
| `FR-12` | `DESIGN §10 (ADR-10..ADR-14)` | `T-16a`–`T-19d` | `tests/unit/test_at8_unattended_contract.py` (`AT-8.1`–`AT-8.9` contract) + `tests/integration/test_at8_live_unattended.py` (live `AT-8.7` + delegated triage flow), Spikes `0D`/`0E` |
| `NFR-1` | `DESIGN §2.1–2.3, §8` | `T-01, T-02a, T-02b-1, T-02b-2, T-02c, T-15` | `tests/integration/` (offline `tester` run) |
| `NFR-2` | `DESIGN §1 (ADR-8), §3.6–3.7, §8` | `T-07a, T-12, T-15` | `test_agent_adapters.py`, `3x` same-stack reset runs |
| `NFR-3` | `DESIGN §2.4, §8.2, §8.3` | `T-00a, T-00b, T-02c, T-15` | `T-NFR-3` |
| `NFR-4` | `DESIGN §6, §8.3` | `T-01, T-02a, T-15` | `test_config.py`, `secret_scan.py`, `T-NFR-4` |
| `NFR-5` | `DESIGN §3.3, §3.6, §4.1, §7.1, §8.3` | `T-03a, T-03b, T-06a, T-09a, T-10a, T-13a, T-13b, T-15` | `T-NFR-5` |
| `NFR-6` | `DESIGN §3.1, §3.5, §5.1–5.2, §8.3` | `T-03b, T-04, T-08a, T-15` | `T-NFR-6` |
