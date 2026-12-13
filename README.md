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
| `T-02c` | 12-network hardened Compose, `secrets-holder`, one-shot `openbao-init`, `tester` conformance gate | **Complete** |
| `T-03a` | Shared async `JwtAuthAdapter` (JWKS TTL/rate-limit/outage backoff, `ClockPort`, `roles∩scopes`, exchange), `OpenBaoClient` & typed `ServiceError`s | **Complete** |
| `T-03b` | Shared fail-closed `AuditClient` (`AuditRepositoryPort`, HMAC-SHA256, `lab_run_id`) & Alembic migrations (`tickets`, `gateway`, `audit` via `SET ROLE`) | **Complete** |
| `T-04` – `T-08a` | **Milestone A:** 5 Python services (`tickets-api`, `tickets-mcp-server`, `mcp-gateway`, `ai-agent`, `web-bff`), `PolicyRule` registry, `Deterministic`/`Adversarial` adapters, `reset_lab.py`, and `T-AUTH`/`T-CRUD`/`T-DISC`/`AT-1`–`AT-3` live suite (`110` unit + `28` integration + `AT-2.5` matrix) | **Complete** |
| `T-09a` – `T-15` | HITL Transit assertions, tool pinning, PII scan, telemetry, Web UI & Inspector, NFRs (`AT-4`–`AT-7`) | Planned |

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
| Container & DB definitions | `infra/`, `docker-compose.yml`, `docker-compose.test.yml` | 12-network Compose topology, `init-dbs.sql`, generated Keycloak & APISIX configs |
| Test harness & conformance | `tests/support/`, `tests/unit/`, `tests/integration/` | Loopback TCP forwarder (`tester`), TCP `probe.py`, unit guards (`110`), Milestone A live integration suite (`28`) |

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

Boot the full `test`-profile stack (includes `db-migrate`, `openbao-init`, `tickets-api`, `tickets-mcp-server`, `mcp-gateway`, `ai-agent`, and `web-bff`), run the Milestone A live integration suite inside `tester`, optionally run an `NFR-6` reset via `scripts/reset_lab.py`, and tear down cleanly:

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

### 4. Historical Phase 0 Spikes (Optional)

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

---

## Further Documentation

- [PRD.md](./PRD.md) — Product requirements, personas, and acceptance criteria (`FR-1`–`FR-11`, `NFR-1`–`NFR-6`)
- [DESIGN.md](./DESIGN.md) — Architecture decision log, trust boundaries, protocol contracts, and secret inventory
- [IMPLEMENTATION_PLAN.md](./IMPLEMENTATION_PLAN.md) — Ordered task breakdown (`T-00a`–`T-15`)
- [LIMITATIONS.md](./LIMITATIONS.md) — Accepted local-lab trade-offs and deferred scope
- [tests/spikes/RESULTS.md](./tests/spikes/RESULTS.md) — Phase 0 spike latency and conformance records
- [tests/integration/RESULTS.md](./tests/integration/RESULTS.md) — T-02c shipping-realm conformance records
