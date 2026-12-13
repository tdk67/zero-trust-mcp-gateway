# ZeroTrustMCPGateway

Enterprise AI agents connected via MCP inherit excessive human privileges, leak upstream tokens across hops, and fall victim to indirect prompt injection when perimeter auth is the only control. `ZeroTrustMCPGateway` is a 100% local, reproducible security engineering lab that enforces 4-hop OAuth 2.1 audience-bound token exchange, an Open-Closed MCP Governance Gateway, dynamic short-lived OpenBao secrets, and isolated PostgreSQL databases behind a thin Customer Support Desk.

> [!NOTE]
> **Current Milestone:** Phase 0 Spikes (`T-00a`–`T-00b`) and **Milestone A (`T-01`–`T-08a`)** are complete: all five services (`tickets-api`, `tickets-mcp-server`, `mcp-gateway`, `ai-agent`, `web-bff`), 4-hop token exchange, `PolicyRule` gateway enforcement (`JwtAuthRule`, `AllowlistRule`, `PrivilegeCeilingRule`, `SchemaValidationRule`), `Deterministic`/`Adversarial` agent adapters, `db-migrate` + `reset_lab.py`, and `T-AUTH`/`T-CRUD`/`T-DISC`/`AT-1`–`AT-3` integration gates are verified on the live stack. Milestone B (`T-09a`–`T-11`: HITL step-up + Transit JWS, tool pinning, dual-channel PII scan) and Milestone C (`T-12`–`T-15`: telemetry, rate limiting, `LiveLLMAdapter`, full Web UI & NFR suite) are planned next.

## Current Milestone Status

| Task Range | Scope | Status |
|---|---|---|
| `T-00a` – `T-00b` | Phase 0 Spikes: Keycloak `26.2.5` 4-hop V2 exchange + APISIX `3.11.0` OIDC/Lua (`tests/spikes/`) | **Complete** |
| `T-01` – `T-02a` | Fail-fast `config.json` loader, 10 hexagonal ports, `secret_scan.py`, `generate_infra.py` | **Complete** |
| `T-02b-1` – `T-02b-2` | Postgres multi-DB SQL (`init-dbs.sql`) & OpenBao provisioning / Keycloak sync / `tmpfs` delivery | **Complete** |
| `T-02c` | 12-network hardened Compose (expanded to 14 nets with `data-tickets` / `data-gateway`), `secrets-holder`, `openbao-init`, `tester` conformance | **Complete** |
| `T-03a` | Shared async `JwtAuthAdapter` (JWKS TTL/rate-limit/outage backoff, `ClockPort`, `roles∩scopes`, exchange), `OpenBaoClient` & typed `ServiceError`s | **Complete** |
| `T-03b` | Shared fail-closed `AuditClient` (`AuditRepositoryPort`, HMAC-SHA256, `lab_run_id`) & Alembic migrations (`tickets`, `gateway`, `audit` via `SET ROLE`) | **Complete** |
| `T-04` – `T-08a` | **Milestone A:** 5 Python services (`tickets-api`, `tickets-mcp-server`, `mcp-gateway`, `ai-agent`, `web-bff`), `PolicyRule` registry, `Deterministic`/`Adversarial` adapters, `reset_lab.py`, and `T-AUTH`/`T-CRUD`/`T-DISC`/`AT-1`–`AT-3` live suite (`136` unit + `28` integration + `AT-2.5` matrix) | **Complete** |
| `T-09a` – `T-15` | HITL Transit assertions, tool pinning, PII scan, telemetry, Web UI & Inspector, NFRs (`AT-4`–`AT-7`) | Planned |
| `T-16a` – `T-19` | **Milestone D (Post-v1 TODO):** Scheduled / unattended delegated agent actions (design-first after Milestone C) | TODO (Design First) |

---

## Design & Architecture

```mermaid
flowchart TD
    UI["Web UI + Security Inspector (Browser)"]
    BFF["Zone 1: web-bff (:8005 / host :3000)"]
    KC["Zone 2: Keycloak 26.2.5 (:8080) + Mailpit (:1025/:8025)"]
    BAO["Zone 2: OpenBao 2.1.0 (:8200) + one-shot openbao-init"]
    SH["secrets-holder (network_mode: none, tmpfs :ro)"]
    AG["Zone 3: ai-agent (:8004, Det / Adv / LiveLLM)"]
    MGW["Zone 3: mcp-gateway (:8000, PolicyRules + HITL + PII)"]
    TMCP["Zone 3: tickets-mcp-server (:8002)"]
    APX["Zone 4: Apache APISIX 3.11.0 (:9080)"]
    TAPI["Zone 4: tickets-api (:8001)"]
    PG["Zone 4: PostgreSQL 16 (tmpfs: keycloak/tickets/gateway/audit)"]
    UI -->|"Session Cookie + CSRF"| BFF
    BFF -->|"PKCE S256 (User_Token)"| KC
    BFF -->|"Agent_Handoff_Token"| AG
    BFF -->|"Manual_API_Token"| APX
    BFF -->|"HITL_Token / Telemetry_Token"| MGW
    AG -->|"Hop 1 Exchange (Token_A)"| KC
    AG -->|"POST /mcp + Token_A"| MGW
    MGW -->|"Hop 2 Exchange (Token_G)"| KC
    MGW -->|"POST /mcp + Token_G"| TMCP
    TMCP -->|"Hop 3 Exchange (Token_B)"| KC
    TMCP -->|"Bearer Token_B + X-HITL-Assertion"| APX
    APX -->|"Verified JWT + X-RateLimit-Key"| TAPI
    BAO -->|"tmpfs wrapped secret_id (0400)"| SH
    BAO -->|"Dynamic DB <=300s & Transit JWS"| MGW
    BAO -->|"Dynamic DB <=300s & Transit PubKey"| TAPI
    TAPI -->|"tickets & audit_writer"| PG
    MGW -->|"gateway & audit_writer/reader"| PG
    KC -->|"keycloak DB"| PG
```

| Component | Source / Infra Path | Responsibility |
|---|---|---|
| Shared config, ports, auth & audit | `src/shared/` | Fail-fast `config.json` loader (`APP_PROFILE`), 10 hexagonal `Protocol` ports, DTOs, `JwtAuthAdapter`, `OpenBaoClient`, `AuditClient`, `HotSwappableAsyncpgPool`, `TokenExchangeCache` |
| Tickets API | `src/tickets_api/` | Layered `API -> Service -> Repository`, 8 endpoints, `azp == "web-app"` delete gate, `T-001`–`T-005` separated fixtures, lab reset |
| Tickets MCP server | `src/tickets_mcp_server/` | Low-level MCP Streamable HTTP (`2025-11-25`), Hop 3 exchange (`Token_B`), strict `additionalProperties: false` schemas, `--mode=mutable` fixture |
| MCP Gateway | `src/mcp_gateway/` | Stateless MCP proxy, RFC 9728 PRM, Hop 2 exchange (`Token_G`), Open-Closed `PolicyRegistry` (`JwtAuth`, `Allowlist`, `PrivilegeCeiling`, `SchemaValidation`) |
| AI Agent & Web BFF | `src/ai_agent/`, `src/web_bff/` | `ai-agent` Hop 1 exchange (`Token_A`) + `Deterministic`/`Adversarial` adapters; `web-bff` PKCE login, server-side sessions, manual API & `/api/chat` proxy |
| Database migrations | `migrations/` | Alembic async migrations (`SET ROLE <db>_owner`) and unified `migrations.runner` for `tickets`, `gateway`, `audit` |
| Infra generator, bootstrap & reset | `scripts/` | Single-source `generate_infra.py`, `openbao_init.py`, `reset_lab.py`, `secret_scan.py` |
| Container & DB definitions | `infra/`, `docker-compose.yml`, `docker-compose.test.yml` | 14-network Compose topology (`data-tickets`/`data-gateway` DB isolation), `init-dbs.sql`, generated Keycloak & APISIX configs |
| Interactive 3D architecture demo | `demo/` (`index.html`, `vercel.json`) | Standalone Three.js 3D architecture & threat visualizer ready for local preview or zero-build static Vercel deployment |
| Test harness & conformance | `tests/support/`, `tests/unit/`, `tests/integration/` | Loopback TCP forwarder (`tester`), TCP `probe.py`, unit guards (`136`), Milestone A live integration suite (`28`) |

### Third-Party Components & Standards

| Component / Standard | Docs URL | What It Does | Why We Need It Here |
|---|---|---|---|
| **Keycloak `26.2.5`** | https://www.keycloak.org/documentation | Open-source OIDC / OAuth 2.1 Identity Provider (`IdP`) with RFC 8693 Token Exchange V2 and email workflows. | Authenticates personas (`PKCE`), enforces role-to-scope mappings, and performs 4-hop audience-narrowing token exchanges (`SAME_SESSION`) with zero passthrough. |
| **Apache APISIX `3.11.0`** | https://apisix.apache.org/docs/apisix/getting-started/ | Cloud-native API Gateway with `openid-connect` JWT validation, custom Lua hooks, and rate limiting. | Sits in front of `tickets-api` to verify JWT signatures via JWKS, enforce single-segment route scopes, strip spoofed headers, and rate-limit per `(sub, azp)`. |
| **OpenBao `2.1.0`** | https://openbao.org/docs/ | Community fork of HashiCorp Vault for dynamic secrets, AppRole auth, DB leases, and Transit cryptography. | Eliminates static DB/client secrets via per-service `tmpfs` AppRole delivery (`<= 300s` DB leases with `pg_terminate_backend` revocation) and signs/verifies `ES256` HITL assertions *(Milestone B)*. |
| **PostgreSQL `16`** | https://www.postgresql.org/docs/16/ | Relational SQL database with per-DB ownership and least-privilege group roles. | Isolates `keycloak`, `tickets`, `gateway`, and append-only `audit` databases with separate dynamic writer/reader roles. |
| **Mailpit `1.21.8`** | https://mailpit.axllent.org/docs/ | Local SMTP sink (`:1025`) and REST/Web inbox (`:8025`) for development email testing. | Captures Keycloak verification emails locally so self-registration & `email_verified` gating work 100% offline. |
| **MCP (`2025-11-25`) & Python SDK** | https://modelcontextprotocol.io/specification/2025-11-25 | Open protocol (`Streamable HTTP`) and official Python SDK (`mcp`) standardizing tool discovery and invocation. | Defines the agent-to-gateway (`POST /mcp`) and gateway-to-tool-server boundaries, schemas, error channels, and OAuth Protected Resource Metadata (`RFC 9728`). |
| **FastAPI & Uvicorn** | https://fastapi.tiangolo.com/ | Async Python ASGI web framework (`FastAPI`) and ASGI server (`Uvicorn`) using Pydantic validation. | Powers all five non-blocking backend microservices (`web-bff`, `ai-agent`, `mcp-gateway`, `tickets-mcp-server`, `tickets-api`). |
| **Alembic & `asyncpg`** | https://alembic.sqlalchemy.org/ | Schema migration tool (`Alembic`) and high-throughput async PostgreSQL driver (`asyncpg`). | Applies strict role-owned DDL (`SET ROLE <db>_owner`) across `tickets`, `gateway`, and `audit` DBs and powers hot-swappable DB pools. |
| **`uv` (`0.8+`)** | https://docs.astral.sh/uv/ | Fast Python package and lockfile (`uv.lock`) manager. | Guarantees reproducible dependency installation across local dev, runtime images, and the `tester` container. |
| **Ollama *(optional live LLM)*** | https://ollama.com/ | Local LLM inference server attached only on the `llm-egress` network *(Milestone C live mode)*. | Runs open-source models locally for interactive UI chat without adding third-party SaaS dependencies. |

### Glossary & Abbreviations

| Term / Abbreviation | Meaning & Role in This Repository |
|---|---|
| **`web-bff`** | **Web Backend-for-Frontend** (`src/web_bff/`, Zone 1): keeps OAuth tokens (`User_Token`, refresh token) strictly server-side behind `HttpOnly` session cookies and CSRF checks, exchanges into task-scoped tokens, and serves the static Web UI so raw bearer secrets never enter browser storage. |
| **`MCP`** | **Model Context Protocol** (`2025-11-25`): open protocol used between `ai-agent` (`AG`), `mcp-gateway` (`MGW`), and `tickets-mcp-server` (`TMCP`) over stateless Streamable HTTP (`POST /mcp`). |
| **`OAuth 2.1` / `OIDC`** | Authorization & OpenID Connect identity layer providing standard logins (`email`, `sub`, `email_verified`, `realm_access.roles`). |
| **`PKCE (S256)`** | **Proof Key for Code Exchange** (SHA-256 challenge): binds browser Authorization Code redirects to the initiating `web-bff` session. |
| **`RFC 8693` (Token Exchange)** | Standard OAuth grant used across Hops 1–3 (`Agent_Handoff_Token -> Token_A -> Token_G -> Token_B`) so every downstream service gets a separate, narrowly scoped, audience-bound JWT. |
| **`RFC 9728` (`PRM`)** | **OAuth Protected Resource Metadata** (`/.well-known/oauth-protected-resource`): lets MCP clients discover `mcp-gateway`'s canonical resource URI, issuer, and supported scopes. |
| **`JWT` / `JWKS` / `JWS`** | **JSON Web Token** / **JSON Web Key Set** / **JSON Web Signature**: signed tokens validated locally via cached Keycloak JWKS (`< 1ms`) plus OpenBao Transit `ES256` JWS proof (`X-HITL-Assertion`). |
| **`sub` / `azp` / `aud` / `sid` / `jti`** | Standard JWT claims: `sub` (human user ID), `azp` (authorized presenter / calling client ID), `aud` (intended target audience), `sid` (Keycloak login session ID), `jti` (unique single-use token/assertion ID). |
| **`JCS` (`RFC 8785`)** | **JSON Canonicalization Scheme**: deterministic JSON serialization used for hashing HITL parameters and tool descriptor baselines (`at-5b` anti-rug-pull pinning). |
| **`HITL`** | **Human-in-the-Loop**: out-of-band confirmation required from an authorized human via `web-bff` before high-risk actions (such as `issue_refund`) execute. |
| **`IDOR`** | **Insecure Direct Object Reference**: prevented by removing `user_id`/`owner_id` inputs from customer tool schemas and deriving `sub` strictly from verified JWTs. |
| **`RBAC`** | **Role-Based Access Control**: three personas (`customer`, `support_agent`, `support_manager`) intersected with token scopes (`roles ∩ scopes`). |
| **`AppRole` & `tmpfs`** | OpenBao workload authentication (`AppRole`) delivered via RAM-only temporary filesystems (`tmpfs`, mode `0400`) pinned by `secrets-holder`. |
| **`CSP` / `CSRF`** | **Content Security Policy** & **Cross-Site Request Forgery**: browser UI defenses (`textContent`-only rendering, `Origin` + `X-Requested-With` checks). |
| **`PII`** | **Personally Identifiable Information**: synthetic card numbers, SSNs, and embedded emails masked in free-text fields (`subject`, `body`) on MCP tool responses *(Milestone B)*. |
| **`ADR` / `FR` / `NFR` / `AT`** | **Architecture Decision Record** (`DESIGN.md`), **Functional / Non-Functional Requirement** (`PRD.md`), and **Attack Test** (`AT-1`–`AT-8`). |
| **Diagram Shorthands** | `BFF` = `web-bff`, `KC` = Keycloak, `BAO` = OpenBao, `SH` = `secrets-holder`, `AG` = `ai-agent`, `MGW` = `mcp-gateway`, `TMCP` = `tickets-mcp-server`, `APX` = Apache APISIX, `TAPI` = `tickets-api`, `PG` = PostgreSQL. |

For full ADRs, threat model, and protocol contracts, see [DESIGN.md](./DESIGN.md).

---

## How to Install

### Prerequisites

- **Python `>= 3.12`** and **`uv`** (`0.8+`)
- **Docker Engine + Docker Compose v2+** (native on Linux/macOS, or **WSL2** such as `Ubuntu-24.04` on Windows)
- **Git**

### Step-by-Step Setup

1. Enable repository commit hooks once on a fresh clone (runs `secret_scan.py`, `generate_infra.py --check`, and `ruff check`):

   ```bash
   git config core.hooksPath .githooks
   ```

2. Install Python dependencies into `.venv`:

   ```bash
   uv sync
   ```

3. Create `.env` from the empty template and populate **only** the keys needed for the commands you intend to run:

   ```bash
   cp .env.example .env
   ```

   | `.env` Key | Required For | Notes |
   |---|---|---|
   | `POSTGRES_PASSWORD` | Compose stack & T-02c conformance | Superuser bootstrap password for ephemeral `postgres` |
   | `KEYCLOAK_ADMIN_PASSWORD` | Compose stack, T-02c conformance & Phase 0 spikes | Bootstrap admin password (`admin` in `master` realm) |
   | `OPENBAO_ROOT_TOKEN` | Compose stack & T-02c conformance | Dev-mode root token passed to OpenBao & `openbao-init` |
   | `APISIX_SESSION_SECRET` | Compose stack, T-02c conformance & Phase 0 spikes | APISIX `openid-connect` session secret |
   | `BFF_SESSION_SECRET` | Compose stack (`docker compose config` / `web-bff`) | Required by Compose `${VAR:?...}` fail-fast check |
   | `LAB_DEMO_USER_PASSWORD` | Compose stack & T-02c conformance | Password pushed to pre-seeded personas (`alice`, `bob`, `charlie`, `diana`, `lab-admin`) |
   | `EXTERNAL_LLM_API_KEY` | Optional (Live external LLM mode only) | Leave empty for deterministic/local runs |
   | `SPIKE_*` (5 keys) | Phase 0 Spikes (`tests/spikes/`) only | Only needed if re-running historical Phase 0 spikes |

   To populate missing or blank local lab stack secrets cleanly with CSPRNG values without overwriting existing `.env` keys (such as `EXTERNAL_LLM_API_KEY` or `SPIKE_*`) or printing secrets:

   ```bash
   uv run python -c "import secrets; from pathlib import Path; p=Path('.env'); req={'POSTGRES_PASSWORD','KEYCLOAK_ADMIN_PASSWORD','OPENBAO_ROOT_TOKEN','BFF_SESSION_SECRET','APISIX_SESSION_SECRET','LAB_DEMO_USER_PASSWORD'}; lines=p.read_text(encoding='utf-8').splitlines() if p.exists() else []; out=[]; seen=set(); [out.append(l if '=' not in l or l.split('=',1)[0].strip() not in req or l.split('=',1)[1].strip() else f\"{l.split('=',1)[0].strip()}={secrets.token_urlsafe(24)}\") or seen.add(l.split('=',1)[0].strip()) for l in lines]; [out.append(f'{k}={secrets.token_urlsafe(24)}') for k in sorted(req-seen)]; p.write_text('\n'.join(out)+'\n', encoding='utf-8')"
   ```

---

## How to Use

### 1. Unit Tests & Static Hygiene Checks

Runs entirely locally with zero containers:

```bash
uv run pytest -v
uv run ruff check
uv run python scripts/secret_scan.py
uv run python scripts/generate_infra.py --check
```

If you edit `config.json`, regenerate the checked-in Keycloak and APISIX artifacts before committing:

```bash
uv run python scripts/generate_infra.py
```

### 2. Full Stack Startup & Milestone A Integration Suite (`T-04`–`T-08a`)

On Windows, run `docker compose` inside your WSL2 Docker distro (e.g., `wsl -d <WSL_DISTRO> -- ...`). Verify fail-fast `.env` validation first:

```bash
docker compose config --quiet
docker compose -f docker-compose.yml -f docker-compose.test.yml config --quiet
```

Boot the full `test`-profile stack (includes `db-migrate`, `openbao-init`, `tickets-api`, `tickets-mcp-server`, `tickets-mcp-mutable`, `mcp-gateway`, `ai-agent`, and `web-bff`), run the Milestone A live integration suite inside `tester`, optionally run an `NFR-6` reset via `scripts/reset_lab.py`, and tear down cleanly:

```bash
docker compose -f docker-compose.yml -f docker-compose.test.yml up -d --build --wait
docker compose -f docker-compose.yml -f docker-compose.test.yml build tester
docker compose -f docker-compose.yml -f docker-compose.test.yml run --rm -T tester uv run pytest \
  tests/integration/test_harness_smoke.py \
  tests/integration/test_realm_conformance.py \
  tests/integration/test_shared_adapters_contract.py \
  tests/integration/test_migrations_and_audit.py \
  tests/integration/test_walking_skeleton.py \
  tests/integration/test_auth_and_crud.py \
  tests/integration/test_at1_privilege_ceiling.py \
  tests/integration/test_at2_zero_passthrough.py \
  tests/integration/test_at3_idor_injection.py -v
docker compose -f docker-compose.yml -f docker-compose.test.yml run --rm -T tester uv run python scripts/reset_lab.py --profile test
docker compose -f docker-compose.yml -f docker-compose.test.yml down -v
```

To verify the `T-02c` `whoami` header-stripping check specifically against `compose.conformance.yml`:

```bash
docker compose -f docker-compose.yml -f docker-compose.test.yml -f tests/integration/compose.conformance.yml up -d --build --wait postgres mailpit keycloak openbao secrets-holder openbao-init tickets-api apisix
docker compose -f docker-compose.yml -f docker-compose.test.yml -f tests/integration/compose.conformance.yml run --rm -T tester uv run pytest tests/integration/test_realm_conformance.py -k whoami -v
docker compose -f docker-compose.yml -f docker-compose.test.yml -f tests/integration/compose.conformance.yml down -v
```

### 3. Ephemeral Postgres & Recovery Rules

- **Profile switching (`default` vs `test`):** `postgres` mounts `/var/lib/postgresql/data` on `tmpfs` so every `down` -> `up` re-imports the active profile's `realm-export*.json`, re-runs `init-dbs.sql`, and keeps `audit` rows synchronized with OpenBao's dev-mode HMAC/Transit keys (avoiding Keycloak `IGNORE_EXISTING` realm drift). Always run `docker compose down` (or `down -v`) when switching profiles.
- **Recovering a crashed service or revoked AppRole token:** Because `openbao-init` is a true one-shot container (`restart: "no"`) and runtime `secret_id` files are single-use with `wrap_ttl = 120s`, re-issue credentials and restart the service within `120s` via:

  ```bash
  docker compose up -d --force-recreate openbao-init <service>
  ```

### 4. Interactive 3D Architecture Demo (Local & Vercel)

Preview the interactive visualizer ([demo/index.html](./demo/index.html)) locally on any static HTTP server:

```bash
python -m http.server --directory demo 8088
```

Deploy to Vercel via CLI (zero build step, using [demo/vercel.json](./demo/vercel.json)) or import the repository in Vercel with Root Directory set to `demo`:

```bash
npx vercel --cwd demo --prod
```

### 5. Historical Phase 0 Spikes (Optional)

Requires the 5 `SPIKE_*` keys plus `KEYCLOAK_ADMIN_PASSWORD` and `APISIX_SESSION_SECRET` in `.env`:

```bash
uv run python tests/spikes/render_spike_configs.py
docker compose --env-file .env -f tests/spikes/compose.spike.yml up -d --wait
uv run pytest tests/spikes/ -m spike -v
docker compose --env-file .env -f tests/spikes/compose.spike.yml down -v
```

---

## TODO / Roadmap

- [x] **Milestone A (`T-03a`–`T-08a`):** Shared JWT/OpenBao/Audit clients, Alembic migrations, `tickets-api`, `tickets-mcp-server`, `mcp-gateway`, `ai-agent`, `web-bff` walking skeleton, and `AT-1`–`AT-3` suite
- [ ] **Milestone B (`T-09a`–`T-11`):** Stored-parameter HITL state machine + Transit `ES256` assertions, full-descriptor tool pinning, field-aware dual-channel PII scanning, and `AT-4`–`AT-5` suite
- [ ] **Milestone C (`T-12`–`T-15`):** Telemetry API, fixed-window rate limits, `LiveLLMAdapter`, full CSRF/XSS-hardened BFF + Live Security Inspector UI, `AT-6`–`AT-7`, and NFR benchmarks
- [ ] **Milestone D (`T-16a`–`T-19`, Post-v1 TODO):** Design-first track (`T-16a`–`T-16c`, `12h–16h`) + implementation (`~20h–28h`) for scheduled/unattended agent actions on behalf of absent users (offline delegation grants, revocation kill-switch, async HITL without `sid`, and `AT-8` attack suite)

---

## Further Documentation

- [PRD.md](./PRD.md) — Product requirements, personas, and acceptance criteria (`FR-1`–`FR-11`, `NFR-1`–`NFR-6`)
- [DESIGN.md](./DESIGN.md) — Architecture decision log, trust boundaries, protocol contracts, and secret inventory
- [IMPLEMENTATION_PLAN.md](./IMPLEMENTATION_PLAN.md) — Ordered task breakdown (`T-00a`–`T-19` across Milestones A–D)
- [LIMITATIONS.md](./LIMITATIONS.md) — Accepted local-lab trade-offs and deferred scope
- [tests/spikes/RESULTS.md](./tests/spikes/RESULTS.md) — Phase 0 spike latency and conformance records
- [tests/integration/RESULTS.md](./tests/integration/RESULTS.md) — Milestone A & `review_11` live integration verification records (`cold boot`, `28` tests, `AT-2.5` matrix)
