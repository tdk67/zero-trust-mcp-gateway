# ZeroTrustMCPGateway

Enterprise AI agents connected via MCP inherit excessive human privileges, leak upstream tokens across hops, and fall victim to indirect prompt injection when perimeter auth is the only control. **ZeroTrustMCPGateway** is a 100% local, reproducible security engineering lab that enforces 4-hop OAuth 2.1 audience-bound token exchange, an Open-Closed MCP Governance Gateway, dynamic short-lived OpenBao secrets, and isolated PostgreSQL databases behind a thin Customer Support Desk.

![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB)
![MCP 2025-11-25](https://img.shields.io/badge/MCP-2025--11--25-0EA5E9)
![Keycloak 26.7.5](https://img.shields.io/badge/Keycloak-26.7.5-4D4D4D)
![OpenBao 2.1.0](https://img.shields.io/badge/OpenBao-2.1.0-00A98F)
![Apache APISIX 3.11.0](https://img.shields.io/badge/Apache%20APISIX-3.11.0-E8433E)
![Milestone B](https://img.shields.io/badge/Milestone%20B-Verified-16A34A)

> [!TIP]
> **Explore First:** Open the interactive 3D architecture & threat-flow visualizer at [`demo/index.html`](./demo/index.html) (`python -m http.server --directory demo 8088`) before booting the full container stack. Scenarios 1–8 cover the interactive v1 flows; scenarios 9–11 cover the **Milestone D** unattended delegation flows (`agent-scheduler`, consented offline grants, durable scheduled triage, async second-manager refund approval, and `AT-8` containment cases). **Milestones A & B** are verified on live Compose; **Milestone C** and **Milestone D** (`T-17a`–`T-19c`) are implemented and verified in unit / deterministic integration tests (full live Compose re-verification for C/D is pending — see Status below).

---

## Design & Architecture

ZeroTrustMCPGateway isolates browser auth, AI orchestration, MCP governance, and backend APIs across four trust zones so no single prompt injection, leaked token, or compromised container can bypass downstream authorization:

```mermaid
flowchart TD
    UI["Web UI + Security Inspector (Browser)"]
    BFF["Zone 1: web-bff (:8005 / host :3000)"]
    KC["Zone 2: Keycloak 26.7.5 (:8080) + Mailpit (:1025/:8025)"]
    BAO["Zone 2: OpenBao 2.1.0 (:8200) + one-shot openbao-init"]
    SH["secrets-holder (network_mode: none, tmpfs :ro)"]
    AG["Zone 3: ai-agent (:8004, Det / Adv / LiveLLM)"]
    AS["Zone 3: agent-scheduler (:8006, Offline Grants / DBOS)"]
    MGW["Zone 3: mcp-gateway (:8000, PolicyRules + HITL + PII)"]
    TMCP["Zone 3: tickets-mcp-server (:8002)"]
    APX["Zone 4: Apache APISIX 3.11.0 (:9080)"]
    TAPI["Zone 4: tickets-api (:8001)"]
    PG["Zone 4: PostgreSQL 16 (tmpfs: keycloak/tickets/gateway/audit)"]
    UI -->|"Session Cookie + CSRF"| BFF
    BFF -->|"PKCE S256 (User_Token)"| KC
    BFF -->|"Agent_Handoff_Token"| AG
    BFF -->|"Scheduler_API_Token"| AS
    AS -->|"Offline Refresh -> Token_A"| KC
    AS -->|"POST /mcp + Token_A"| MGW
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

### Component Map

| Component | Responsibility | Source |
|---|---|---|
| **Web BFF** | PKCE `S256` login, server-side sessions with refresh rotation, manual API, `/api/chat`, HITL & Telemetry proxies, CSRF/CSP, static UI + Inspector | [`src/web_bff/`](./src/web_bff) |
| **AI Agent** | Hop 1 exchange (`Token_A`), MCP client pooling, `Deterministic` / `Adversarial` / `LiveLLM` adapters | [`src/ai_agent/`](./src/ai_agent) |
| **Agent Scheduler** | Unattended delegated runs (`:8006`): consented offline grants (`/staff-offline`), OpenBao Transit encryption, DBOS durable workflows, dispatcher, `Scripted` / `Jev` decision adapters | [`src/agent_scheduler/`](./src/agent_scheduler) |
| **MCP Gateway** | Stateless MCP Streamable HTTP proxy, RFC 9728 PRM, Hop 2 exchange (`Token_G`), Open-Closed `PolicyRegistry` | [`src/mcp_gateway/`](./src/mcp_gateway) |
| **Tickets MCP Server** | Low-level MCP tool server (`2025-11-25`), Hop 3 exchange (`Token_B`), strict `additionalProperties: false` schemas, `--mode=mutable` lab fixture | [`src/tickets_mcp_server/`](./src/tickets_mcp_server) |
| **Tickets API** | Layered `API -> Service -> Repository` REST API, 8 endpoints, `azp == "web-app"` delete gate, `T-001`–`T-005` separated fixtures | [`src/tickets_api/`](./src/tickets_api) |
| **Shared Security Runtime** | Fail-fast `config.json` loader (`APP_PROFILE`), 10 hexagonal `Protocol` ports, `JwtAuthAdapter`, `OpenBaoClient`, `AuditClient`, `HotSwappableAsyncpgPool`, `TokenExchangeCache` | [`src/shared/`](./src/shared) |
| **Database Migrations** | Async Alembic migrations (`SET ROLE <db>_owner`) and unified runner for isolated `tickets`, `gateway`, and `audit` DBs | [`migrations/`](./migrations) |
| **Automation & Hygiene** | Single-source `generate_infra.py`, `pin_tools.py`, `openbao_init.py`, `reset_lab.py`, and `secret_scan.py` | [`scripts/`](./scripts) |
| **Infrastructure & Topology** | 14-network Compose definition (`data-tickets`/`data-gateway` DB split), `init-dbs.sql`, generated Keycloak & APISIX configs | [`infra/`](./infra), [`docker-compose.yml`](./docker-compose.yml) |
| **3D Architecture Demo** | Standalone interactive Three.js architecture & threat visualizer configured for Vercel static hosting | [`demo/`](./demo) |
| **Verification Suite** | Container probe, loopback forwarder, unit tests (`159`), and live full-stack attack suite (`tests/integration/`) | [`tests/`](./tests) |

### Third-Party Components & Standards

| Component / Standard | Docs URL | What It Does | Why We Need It Here |
|---|---|---|---|
| **Keycloak `26.7.5`** | https://www.keycloak.org/documentation | Open-source OIDC / OAuth 2.1 Identity Provider (`IdP`) with RFC 8693 Token Exchange V2 and email workflows. | Authenticates personas (`PKCE`), enforces role-to-scope mappings via `/staff-offline` group for `offline_access` delegation (avoiding the `26.7.5` composite-role scope-bypass bug), and performs 4-hop audience-narrowing token exchanges (`sid` preserved across plain access-token exchanges — `SAME_SESSION` no longer required on `26.7.5`). |
| **Apache APISIX `3.11.0`** | https://apisix.apache.org/docs/apisix/getting-started/ | Cloud-native API Gateway with `openid-connect` JWT validation, custom Lua hooks, and rate limiting. | Sits in front of `tickets-api` to verify JWT signatures via JWKS, enforce single-segment route scopes, strip spoofed headers, and rate-limit per `(sub, azp)`. |
| **OpenBao `2.1.0`** | https://openbao.org/docs/ | Community fork of HashiCorp Vault for dynamic secrets, AppRole auth, DB leases, and Transit cryptography. | Eliminates static DB/client secrets via per-service `tmpfs` AppRole delivery (`<= 300s` DB leases with `pg_terminate_backend` revocation) and signs/verifies `ES256` HITL assertions *(Milestone B)*. |
| **PostgreSQL `16`** | https://www.postgresql.org/docs/16/ | Relational SQL database with per-DB ownership and least-privilege group roles. | Isolates `keycloak`, `tickets`, `gateway`, and append-only `audit` databases with separate dynamic writer/reader roles. |
| **Mailpit `1.21.8`** | https://mailpit.axllent.org/docs/ | Local SMTP sink (`:1025`) and REST/Web inbox (`:8025`) for development email testing. | Captures Keycloak verification emails locally so self-registration & `email_verified` gating work 100% offline. |
| **MCP (`2025-11-25`) & Python SDK** | https://modelcontextprotocol.io/specification/2025-11-25 | Open protocol (`Streamable HTTP`) and official Python SDK (`mcp`) standardizing tool discovery and invocation. | Defines the agent-to-gateway (`POST /mcp`) and gateway-to-tool-server boundaries, schemas, error channels, and OAuth Protected Resource Metadata (`RFC 9728`). |
| **FastAPI & Uvicorn** | https://fastapi.tiangolo.com/ | Async Python ASGI web framework (`FastAPI`) and ASGI server (`Uvicorn`) using Pydantic validation. | Powers all five non-blocking backend microservices (`web-bff`, `ai-agent`, `mcp-gateway`, `tickets-mcp-server`, `tickets-api`). |
| **Alembic & `asyncpg`** | https://alembic.sqlalchemy.org/ | Schema migration tool (`Alembic`) and high-throughput async PostgreSQL driver (`asyncpg`). | Applies strict role-owned DDL (`SET ROLE <db>_owner`) across `tickets`, `gateway`, and `audit` DBs and powers hot-swappable DB pools. |
| **`uv` (`0.8+`)** | https://docs.astral.sh/uv/ | Fast Python package and lockfile (`uv.lock`) manager. | Guarantees reproducible dependency installation across local dev, runtime images, and the `tester` container. |
| **OpenRouter *(optional live LLM)*** | https://openrouter.ai/ | OpenAI-compatible hosted model gateway, reached from `ai-agent` over the `llm-egress` network. | Default live-mode provider: no local GPU needed, tool-capable models, key kept in `.env`. |
| **Ollama *(optional live LLM)*** | https://ollama.com/ | Local LLM inference server attached only on the `llm-egress` network *(Milestone C live mode)*. | Runs open-source models locally for interactive UI chat without adding third-party SaaS dependencies. |

### Glossary & Abbreviations

| Term / Abbreviation | Meaning & Role in This Repository |
|---|---|
| **`web-bff`** | **Web Backend-for-Frontend** ([`src/web_bff/`](./src/web_bff), Zone 1): holds OAuth tokens (`User_Token`, refresh token) strictly server-side behind `HttpOnly` cookies and CSRF checks, exchanges into scoped downstream tokens, and serves the static UI so raw secrets never reach browser storage. |
| **`MCP`** | **Model Context Protocol** (`2025-11-25`): open protocol spoken between `ai-agent` (`AG`), `mcp-gateway` (`MGW`), and `tickets-mcp-server` (`TMCP`) over stateless Streamable HTTP (`POST /mcp`). |
| **`OAuth 2.1` / `OIDC`** | Authorization & OpenID Connect identity layer providing standard human authentication (`email`, `sub`, `email_verified`, `realm_access.roles`). |
| **`PKCE (S256)`** | **Proof Key for Code Exchange** (`SHA-256`): binds browser Authorization Code redirects to the initiating `web-bff` session. |
| **`RFC 8693` (Token Exchange)** | Standard OAuth grant used across Hops 1–3 (`Agent_Handoff_Token -> Token_A -> Token_G -> Token_B`) so every downstream service gets a separate, narrowly scoped, audience-bound JWT. |
| **`RFC 9728` (`PRM`)** | **OAuth Protected Resource Metadata** (`/.well-known/oauth-protected-resource`): advertises `mcp-gateway`'s canonical resource URI, issuer, and supported scopes. |
| **`JWT` / `JWKS` / `JWS`** | **JSON Web Token** / **JSON Web Key Set** / **JSON Web Signature**: signed tokens validated locally via cached Keycloak JWKS (`< 1ms`) plus OpenBao Transit `ES256` JWS proofs (`X-HITL-Assertion`). |
| **`sub` / `azp` / `aud` / `sid` / `jti`** | Standard JWT claims: `sub` (human user ID), `azp` (authorized presenter / calling client ID), `aud` (intended target audience), `sid` (Keycloak login session ID), `jti` (unique single-use assertion ID). |
| **`JCS-style`** | **Canonical Sorted-Key JSON Serialization**: deterministic compact JSON serialization (`allow_nan=False`) for hashing HITL parameters and tool descriptor baselines (anti-rug-pull pinning). |
| **`HITL`** | **Human-in-the-Loop**: out-of-band confirmation required from an authorized human before high-risk actions (such as `issue_refund`) execute *(interactive browser modal wired via `web-bff` in Milestone C)*. |
| **`IDOR`** | **Insecure Direct Object Reference**: blocked by removing `user_id`/`owner_id` inputs from customer tool schemas and deriving `sub` strictly from verified JWTs. |
| **`RBAC`** | **Role-Based Access Control**: three personas (`customer`, `support_agent`, `support_manager`) intersected with token scopes (`roles ∩ scopes`). |
| **`AppRole` & `tmpfs`** | OpenBao workload authentication (`AppRole`) delivered via RAM-only temporary filesystems (`tmpfs`, mode `0400`) pinned by `secrets-holder`. |
| **`CSP` / `CSRF`** | **Content Security Policy** & **Cross-Site Request Forgery**: browser UI defenses (`textContent`-only rendering, `Origin` + `X-Requested-With` validation). |
| **`PII`** | **Personally Identifiable Information**: synthetic card numbers, SSNs, and embedded emails masked in free-text fields (`subject`, `body`) on MCP tool responses *(Milestone B)*. |
| **`ADR` / `FR` / `NFR` / `AT`** | **Architecture Decision Record** ([DESIGN.md](./DESIGN.md)), **Functional / Non-Functional Requirement** ([PRD.md](./PRD.md)), and **Attack Test** (`AT-1`–`AT-8`). |
| **Diagram Shorthands** | `BFF` = `web-bff`, `KC` = Keycloak, `BAO` = OpenBao, `SH` = `secrets-holder`, `AG` = `ai-agent`, `MGW` = `mcp-gateway`, `TMCP` = `tickets-mcp-server`, `APX` = Apache APISIX, `TAPI` = `tickets-api`, `PG` = PostgreSQL. |

For full ADRs, threat model, and protocol contracts, see [DESIGN.md](./DESIGN.md).

---

## How to Install

### Prerequisites

- **Python `>= 3.12`** and **`uv`** (`0.8+`)
- **Docker Engine + Docker Compose v2+** (native on Linux/macOS, or inside a **WSL2** distro such as `Ubuntu-24.04` on Windows)
- **Git**

### Local Setup

```bash
git clone https://github.com/tdk67/zero-trust-mcp-gateway.git
cd zero-trust-mcp-gateway

# Enable repo pre-commit hooks (secret_scan.py, generate_infra.py --check, ruff check)
git config core.hooksPath .githooks

# Install Python dependencies into .venv
uv sync

# Copy the empty environment template and generate local CSPRNG lab secrets
cp .env.example .env
uv run python -c "import secrets; from pathlib import Path; p=Path('.env'); req={'POSTGRES_PASSWORD','KEYCLOAK_ADMIN_PASSWORD','OPENBAO_ROOT_TOKEN','BFF_SESSION_SECRET','APISIX_SESSION_SECRET','LAB_DEMO_USER_PASSWORD'}; lines=p.read_text(encoding='utf-8').splitlines() if p.exists() else []; out=[]; seen=set(); [out.append(l if '=' not in l or l.split('=',1)[0].strip() not in req or l.split('=',1)[1].strip() else f\"{l.split('=',1)[0].strip()}={secrets.token_urlsafe(24)}\") or seen.add(l.split('=',1)[0].strip()) for l in lines]; [out.append(f'{k}={secrets.token_urlsafe(24)}') for k in sorted(req-seen)]; p.write_text('\n'.join(out)+'\n', encoding='utf-8')"
```

<details>
<summary>Environment Variable Reference (<code>.env</code>)</summary>

| `.env` Key | Required For | Notes |
|---|---|---|
| `POSTGRES_PASSWORD` | Compose stack & T-02c conformance | Superuser bootstrap password for ephemeral `postgres` |
| `KEYCLOAK_ADMIN_PASSWORD` | Compose stack, T-02c conformance & Phase 0 spikes | Bootstrap admin password (`admin` in `master` realm) |
| `OPENBAO_ROOT_TOKEN` | Compose stack & T-02c conformance | Dev-mode root token passed to OpenBao & `openbao-init` |
| `APISIX_SESSION_SECRET` | Compose stack, T-02c conformance & Phase 0 spikes | APISIX `openid-connect` session secret |
| `BFF_SESSION_SECRET` | Compose stack (`docker compose config` / `web-bff`) | Required by Compose `${VAR:?...}` fail-fast validation |
| `LAB_DEMO_USER_PASSWORD` | Compose stack & T-02c conformance | Demo password set on pre-seeded personas (`alice`, `bob`, `charlie`, `diana`, `lab-admin`) |
| `EXTERNAL_LLM_API_KEY` | Optional (Live external LLM mode only) | Leave empty for deterministic/local runs |
| `SPIKE_*` (5 keys) | Phase 0 Spikes ([`tests/spikes/`](./tests/spikes)) only | Only needed when re-running historical Phase 0 spikes |

</details>

---

## How to Use

### 1. Explore the Interactive 3D Architecture Visualizer

Preview the standalone 3D architecture and attack-flow explorer locally (`demo/index.html` needs zero build step):

```bash
python -m http.server --directory demo 8088
```

Deploy `demo/` directly to Vercel with [`demo/vercel.json`](./demo/vercel.json) (`npx vercel --cwd demo --prod`), or import the repository in Vercel with **Root Directory** set to `demo`.

### 2. Run Unit Tests, Deterministic `AT-8` & Static Hygiene Checks

Runs locally with zero containers:

```bash
uv run pytest -v
uv run pytest tests/integration/test_at8_unattended_delegation.py -v
uv run ruff check
uv run python scripts/secret_scan.py
uv run python scripts/generate_infra.py --check
uv run python scripts/pin_tools.py --check
```

If you edit [`config.json`](./config.json), regenerate checked-in Keycloak and APISIX configs before committing:

```bash
uv run python scripts/generate_infra.py
```

### 3. Boot the Full Zero-Trust Stack & Run Live Attack Tests (`AT-1`–`AT-5`)

On Windows, run `docker compose` inside WSL2 (`wsl -d <WSL_DISTRO> -- ...`). First verify fail-fast `.env` validation:

```bash
docker compose config --quiet
docker compose -f docker-compose.yml -f docker-compose.test.yml config --quiet
```

Start the `test`-profile stack (includes `db-migrate`, `openbao-init`, `tickets-api`, `tickets-mcp-server`, `tickets-mcp-mutable`, `mcp-gateway`, `ai-agent`, and `web-bff`), run the 11-file integration suite inside `tester`, run a state reset (`NFR-6`), and tear down cleanly:

```bash
docker compose -f docker-compose.yml -f docker-compose.test.yml build tester
docker compose -f docker-compose.yml -f docker-compose.test.yml up -d --build --wait
docker compose -f docker-compose.yml -f docker-compose.test.yml run --rm --no-deps -T tester uv run pytest tests/integration/ -v
docker compose -f docker-compose.yml -f docker-compose.test.yml run --rm --no-deps -T tester uv run python scripts/reset_lab.py --profile test
docker compose -f docker-compose.yml -f docker-compose.test.yml down -v
```

<details>
<summary>Advanced Checks, Ephemeral Postgres Recovery &amp; Historical Phase 0 Spikes</summary>

- **APISIX `whoami` header-stripping conformance check:**
  ```bash
  docker compose -f docker-compose.yml -f docker-compose.test.yml -f tests/integration/compose.conformance.yml up -d --build --wait postgres mailpit keycloak openbao secrets-holder openbao-init tickets-api apisix
  docker compose -f docker-compose.yml -f docker-compose.test.yml -f tests/integration/compose.conformance.yml run --rm -T tester uv run pytest tests/integration/test_realm_conformance.py -k whoami -v
  docker compose -f docker-compose.yml -f docker-compose.test.yml -f tests/integration/compose.conformance.yml down -v
  ```
- **Profile switching (`default` vs `test`):** `postgres` mounts `/var/lib/postgresql/data` on `tmpfs` so every `down` -> `up` re-imports the active profile's `realm-export*.json`, re-runs `init-dbs.sql`, and keeps `audit` rows paired with OpenBao dev keys. Always run `docker compose down -v` when switching profiles.
- **Recovering a crashed container or revoked AppRole token:** Because `openbao-init` is one-shot (`restart: "no"`) and `secret_id` files are single-use (`wrap_ttl = 120s`), re-issue credentials and restart a service within `120s` via:
  ```bash
  docker compose up -d --force-recreate openbao-init <service>
  ```
- **Historical Phase 0 spikes (`SPIKE_*` keys required in `.env`):**
  ```bash
  uv run python tests/spikes/render_spike_configs.py
  docker compose --env-file .env -f tests/spikes/compose.spike.yml up -d --wait
  uv run pytest tests/spikes/ -m spike -v
  docker compose --env-file .env -f tests/spikes/compose.spike.yml down -v
  ```

</details>

### 4. Web UI & Live Security Inspector

Open `http://localhost:3000/` after `docker compose up -d --build --wait`. The `web-bff` serves the
static UI (strict CSP, no inline script, `textContent` rendering only), runs the PKCE `S256` login
and keeps every token server-side. The page shows:

- **Manual actions:** list, create, triage, refund and delete. Each control is shown only for the
  scopes your role allows, and the request goes through a per-operation `Manual_API_Token` via APISIX.
- **Agent chat:** `POST /api/chat` with mode `deterministic`, `live_llm` or `adversarial`. The BFF
  mints a fresh `Agent_Handoff_Token` per turn.
- **HITL approvals** (Support Manager): a refund opens a modal showing the stored ticket, amount, reason
  and requester. Approve and reject go through a fresh `HITL_Token`.
- **Inspector:** decoded `User_Token` and `Agent_Handoff_Token` claims, the role-filtered `tools/list` and
  the audit feed for the last correlation id. Polling uses `session.inspector_poll_interval_ms` with a
  fresh `Telemetry_Token`.

Every state-changing request needs `X-Requested-With: ZeroTrustUI` plus an allowed `Origin` (or
`Sec-Fetch-Site: same-origin`). Otherwise it is rejected with `403 CSRF_REJECTED`.

### 5. Live LLM Mode (OpenRouter, with tool calling)

The live adapter speaks the OpenAI-compatible chat-completions dialect (`provider` `openrouter` or
`openai`) and the Ollama `/api/chat` dialect (`provider` `ollama`). It runs a bounded tool-calling loop:

1. The model sees the role-filtered tools from the gateway's `tools/list`.
2. Each tool call it makes goes through `mcp-gateway` with `Token_A`, so the full policy chain,
   HITL and response scanning still apply.
3. Results and denials go back to the model, which answers within `llm.max_tool_rounds` rounds.
4. Results are truncated to `llm.tool_result_max_chars`.

1. Put your OpenRouter key in `.env` (never in `config.json`):
   ```bash
   EXTERNAL_LLM_API_KEY=sk-or-...
   ```
2. In [`config.json`](./config.json), set `"llm": {"live_enabled": true, ...}`. The shipped block already
   points to `https://openrouter.ai/api` with `anthropic/claude-haiku-5.5` and `api_key_env`
   `EXTERNAL_LLM_API_KEY`. With `live_enabled: true`, a missing key stops `ai-agent` at startup.
   `mode` stays `deterministic` (the default for chat turns that send no mode). The UI's `live_llm`
   option selects the live adapter for each turn.
3. Restart `ai-agent` and pick **live_llm** in the chat box.

Run the opt-in provider test from the host (real network call, a few cents at most):

```bash
uv run --env-file .env pytest tests/live -m live_llm -v
```

It fails rather than skips when `EXTERNAL_LLM_API_KEY` is missing. For a local model instead,
start `docker compose --profile live-llm up -d`, then set `provider` `ollama`, `base_url`
`http://ollama:11434`, `api_key_env` `null` and a tool-capable model.

---

## Status & Accepted Local-Lab Limitations

- **Current verification (post-Milestone D `T-19d`):** `337` unit tests pass with `uv run pytest -q` in `48.72s`, and `9/9` deterministic `AT-8` integration tests pass with `uv run pytest tests/integration/test_at8_unattended_delegation.py -v` in `4.26s`. There are `0` static-hygiene findings (`ruff check .`, `secret_scan.py`, `generate_infra.py --check`, `docker compose config --quiet`).
  - The full live Compose integration suite was run on Keycloak `26.7.5` in `T-17a` (`21 passed, 16 failed, 1 skipped` — 14 failures from a pre-existing Milestone C `303` vs `200` callback assertion mismatch in `conftest.py` / `test_walking_skeleton.py`, and 2 from the `26.7.5` Mailpit `UPDATE_PASSWORD` self-registration change; see [`LIMITATIONS.md`](./LIMITATIONS.md) and [`tests/integration/RESULTS.md`](./tests/integration/RESULTS.md)).
  - Live full-stack Compose soak for `AT-8` (3 consecutive runs), `tests/live` (`live_llm`), and `tests/live/test_live_decision_provider.py` (`live_decision`) remain pending / opt-in.
- **Localhost & Dev-Mode Ceilings:** Container traffic uses plaintext HTTP on `localhost` / internal Docker networks, OpenBao runs in dev mode (`bao server -dev`) with one-shot `openbao-init`, and `web-bff` keeps sessions in process memory.
- **Synchronous + Scheduled Delegation Model:** Interactive sessions run via `ai-agent` (`:8004`); unattended delegated runs execute via `agent-scheduler` (`:8006`) using consented Keycloak `26.7.5` offline grants (`/staff-offline` group), durable DBOS workflows, and `AT-8.1`–`AT-8.9` containment checks (`tests/integration/test_at8_unattended_delegation.py`). See [`LIMITATIONS.md`](./LIMITATIONS.md) for the full ceiling list and deferred items.

---

## TODO / Roadmap

- [x] **Milestone A (`T-03a`–`T-08a`):** Shared JWT/OpenBao/Audit clients, Alembic migrations, `tickets-api`, `tickets-mcp-server`, `mcp-gateway`, `ai-agent`, `web-bff` walking skeleton, and `AT-1`–`AT-3` suite
- [x] **Milestone B (`T-09a`–`T-11`):** Stored-parameter HITL state machine + Transit `ES256` assertions, full-descriptor tool pinning, field-aware dual-channel PII scanning, and `AT-4`–`AT-5` suite
- [ ] **Milestone C (`T-12`–`T-15`):** ~~Telemetry API, fixed-window rate limits, `LiveLLMAdapter`~~ (**`T-12` components implemented and unit-tested** — telemetry route, fixed-window rate limiter and `LiveLLMAdapter`; the rate limiter and telemetry API are now wired into `mcp-gateway` (`main.py`): `RateLimitRule` after `JwtAuthRule`, `GET /api/v1/telemetry` mounted), full CSRF/XSS-hardened BFF + Live Security Inspector UI, `AT-6`–`AT-7`, and NFR benchmarks
- [x] **Milestone D (`T-16a`–`T-19d`, implemented):** scheduled and "Run now" agent actions on behalf of absent staff users on Keycloak `26.7.5`. Covers consented offline grants (`/staff-offline` group), `agent-scheduler` (`:8006`), durable DBOS runs, `Idempotency-Key` replay protection, async second-manager refund approval, `$100` unattended cap, `JevDecisionAdapter` + `ScriptedDecisionAdapter`, BFF/UI schedule & approval views, and `AT-8.1`–`AT-8.9` (`tests/integration/test_at8_unattended_delegation.py`, deterministic suite passing). Live full-stack Compose soak for `AT-8` and opt-in `live_decision` run are pending.
- [ ] **Milestone E (planned):** persistence and restart safety (volumes, OpenBao storage/unseal, restart tests).
- [ ] **Milestone F (planned):** decision quality (evaluation set, threshold tuning, shadow/auto modes, monitoring).

---

## Further Documentation

- [PRD.md](./PRD.md) — Product requirements, personas, and acceptance criteria (`FR-1`–`FR-11`, `NFR-1`–`NFR-6`)
- [DESIGN.md](./DESIGN.md) — Architecture decision log, trust boundaries, protocol contracts, and secret inventory
- [IMPLEMENTATION_PLAN.md](./IMPLEMENTATION_PLAN.md) — Ordered task breakdown (`T-00a`–`T-19d` across Milestones A–D, plus planned E and F)
- [LIMITATIONS.md](./LIMITATIONS.md) — Accepted local-lab trade-offs and deferred scope
- [tests/spikes/RESULTS.md](./tests/spikes/RESULTS.md) — Phase 0 spike latency and conformance records
- [tests/integration/RESULTS.md](./tests/integration/RESULTS.md) — Milestones A & B live integration verification records
