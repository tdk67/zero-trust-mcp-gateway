# T-02c Shipping-Realm & Conformance Gate Results

**Recorded:** 2026-12-11 (post-`review_07` hardening)
**Environment:** Windows 11 + WSL2 (`Ubuntu-24.04`, Docker Engine `29.1.4`, Docker Compose `v5.0.1`)
**Stack Images:** `ztmcp-python:local` (shared runtime), `ztmcp-python-tester:local` (tester), `quay.io/keycloak/keycloak:26.7.5` (`--optimized`, upgraded from `26.2.5` in `T-17a`), `apache/apisix:3.11.0-debian`, `ghcr.io/openbao/openbao:2.1.0`, `postgres:16-alpine` (`tmpfs`), `axllent/mailpit:v1.21.8`, `traefik/whoami:v1.10` (`compose.conformance.yml` stub for `tickets-api` prior to `T-04`)

## Commands Executed

```bash
# Compose fail-fast validation (0 warnings) + empty-env failure check
docker compose config --quiet
docker compose -f docker-compose.yml -f docker-compose.test.yml config --quiet
docker compose --env-file /dev/null config --quiet   # exits 1: missing BFF_SESSION_SECRET

# H-1 profile-switch regression: default -> down (no -v) -> test
docker compose -p ztreview07 -f docker-compose.yml -f tests/integration/compose.conformance.yml up -d --build --wait postgres mailpit keycloak openbao secrets-holder openbao-init tickets-api apisix
docker compose -p ztreview07 down
docker compose -p ztreview07 -f docker-compose.yml -f docker-compose.test.yml -f tests/integration/compose.conformance.yml up -d --wait postgres mailpit keycloak openbao secrets-holder openbao-init tickets-api apisix

# M-3 live probe
docker compose -p ztreview07 ps -a openbao-init       # Exited (0)
docker compose -p ztreview07 exec -T secrets-holder env   # 0 bootstrap secrets

# Consecutive tester conformance runs
docker compose -p ztreview07 -f docker-compose.yml -f docker-compose.test.yml -f tests/integration/compose.conformance.yml build tester
docker compose -p ztreview07 -f docker-compose.yml -f docker-compose.test.yml -f tests/integration/compose.conformance.yml run --rm tester uv run pytest tests/integration/test_harness_smoke.py tests/integration/test_realm_conformance.py -v   # Run 1
docker compose -p ztreview07 -f docker-compose.yml -f docker-compose.test.yml -f tests/integration/compose.conformance.yml run --rm tester uv run pytest tests/integration/test_harness_smoke.py tests/integration/test_realm_conformance.py -v   # Run 2
docker compose -p ztreview07 -f docker-compose.yml -f docker-compose.test.yml -f tests/integration/compose.conformance.yml down -v
```

## Summary

| Check | Result | Timing / Evidence |
|---|---|---|
| Cold boot (`up -d --wait` on ephemeral `tmpfs` `postgres` + 8 conformance services) | **Passed (`<= 120s` `NFR-3` budget)** | **`86.58s`** |
| H-1 Profile switch (`default` -> `down` -> `test`) | **Passed** | Clean realm re-import; `openbao-init` exited `0` |
| M-3 Secret holder isolation | **Passed** | `openbao-init` `Exited (0)`; `secrets-holder env` holds zero bootstrap secrets |
| L-3 Single runtime image | **Passed** | Single `ztmcp-python:local` image + separate `ztmcp-python-tester:local` |
| `tester` Conformance Run 1 | **12 passed, 0 failed** | `24.14s` (`test_harness_smoke.py` + `test_realm_conformance.py`) |
| `tester` Conformance Run 2 (repeat on same stack) | **12 passed, 0 failed** | `16.67s` (proves `tmpfs` mounts & reusable `tester-role` persist across runs) |

---

## T-03a Live Contract Verification (`review_08` Follow-up)

**Recorded:** 2026-12-12

```bash
docker compose -p ztreview08 -f docker-compose.yml -f docker-compose.test.yml -f tests/integration/compose.conformance.yml up -d --build --wait postgres mailpit keycloak openbao secrets-holder openbao-init tickets-api apisix
docker compose -p ztreview08 -f docker-compose.yml -f docker-compose.test.yml -f tests/integration/compose.conformance.yml build tester
docker compose -p ztreview08 -f docker-compose.yml -f docker-compose.test.yml -f tests/integration/compose.conformance.yml run --rm tester uv run pytest tests/integration/test_harness_smoke.py tests/integration/test_realm_conformance.py tests/integration/test_shared_adapters_contract.py -v
docker compose -p ztreview08 -f docker-compose.yml -f docker-compose.test.yml -f tests/integration/compose.conformance.yml down -v
```

- **Result:** **14 passed, 0 failed** in `16.21s` (`12` conformance tests + `test_live_jwt_auth_adapter_verify_and_exchange` + `test_live_openbao_client_unwrap_login_renew_db_and_transit` verifying real Keycloak 26.2.5 Hop 1 exchange + JWKS encryption/signing key filtering + `roles ∩ scopes`, and real OpenBao 2.1.0 `sys/wrapping/unwrap`, AppRole login, `renew-self`/`lookup-self`, KV v2 read, dynamic PostgreSQL `SELECT 1`, Transit public-key PEM retrieval, and `sys/leases/revoke`).

---

## T-03a Remediation (`review_09`) & T-03b Live Verification (Alembic + PostgreSQL Privileges + `AuditClient`)

**Recorded:** 2026-12-12

```bash
docker compose -p ztt03b -f docker-compose.yml -f docker-compose.test.yml -f tests/integration/compose.conformance.yml up -d --wait postgres mailpit keycloak openbao secrets-holder openbao-init tickets-api apisix
(set -a && source <(tr -d "\r" < .env) && set +a && \
  docker compose -p ztt03b -f docker-compose.yml -f docker-compose.test.yml -f tests/integration/compose.conformance.yml run --rm --no-deps --entrypoint= -e POSTGRES_PASSWORD -e APP_PROFILE=test tester uv run python -m migrations.runner && \
  docker compose -p ztt03b -f docker-compose.yml -f docker-compose.test.yml -f tests/integration/compose.conformance.yml run --rm --no-deps --entrypoint= -e POSTGRES_PASSWORD -e APP_PROFILE=test tester uv run python -m migrations.runner)
docker compose -p ztt03b -f docker-compose.yml -f docker-compose.test.yml -f tests/integration/compose.conformance.yml run --rm tester uv run pytest tests/integration/test_harness_smoke.py tests/integration/test_realm_conformance.py tests/integration/test_shared_adapters_contract.py tests/integration/test_migrations_and_audit.py -v
docker compose -p ztt03b -f docker-compose.yml -f docker-compose.test.yml -f tests/integration/compose.conformance.yml down -v
```

- **Migrations:** Both runs of `python -m migrations.runner` exited `0` (`Alembic upgrade complete (profile=test, revision=head, databases=tickets,gateway,audit)`), proving clean DDL + idempotency across `tickets`, `gateway`, and `audit`.
- **Integration Suite Result:** **16 passed, 0 failed** in `24.42s`:
  - `12` T-02c shipping-realm & APISIX conformance tests;
  - `2` T-03a live contract tests, now including **live OpenBao 2.1.0 Transit ES256 `sign_hitl_jws` -> `get_transit_public_keys` -> `verify_hitl_jws` round trip**;
  - `2` T-03b live DB & audit tests verifying `pg_tables.tableowner == '<db>_owner'` across all 3 DBs, zero runtime access on `alembic_version`, `information_schema.role_table_grants` + `has_table_privilege` (`audit_writer` strictly `INSERT`-only on `audit_events` + `INSERT`/`SELECT` on `lab_epochs`; `audit_reader` `SELECT`-only), runtime `asyncpg.InsufficientPrivilegeError` denials, and `AuditClient` append/query/HMAC/`token_summary`/`lab_run_id` epoch isolation + `AsyncpgAuditPool.swap_lease()` rotation.

---

## Milestone A Full-Stack Verification & `review_11` Remediation (`T-04`–`T-08a`)

**Recorded:** 2026-12-13
**Environment:** Windows 11 + WSL2 (`Ubuntu-24.04`), full `test`-profile Compose stack (`postgres`, `mailpit`, `openbao`, `keycloak`, `secrets-holder`, `db-migrate`, `openbao-init`, `apisix`, `tickets-api`, `tickets-mcp-server`, `tickets-mcp-mutable`, `mcp-gateway`, `ai-agent`, `web-bff`, `tester`) over `14` Compose networks (`data-tickets` / `data-gateway` split)

### Summary

| Check | Result | Timing / Evidence |
|---|---|---|
| Full-stack cold boot (`up -d --wait` with parallel Python service startup + `/healthz`) | **Passed (`<= 120s` `NFR-3` budget)** | **`110s`** |
| Unit tests (`uv run pytest -v`) | **136 passed, 0 failed** | Covers `review_11` remediations (`H-1`–`H-2`, `M-1`–`M-5`, `L-1`–`L-8`, `N-1`–`N-7`), 14-network Compose topology, and split test suites |
| Live Integration Suite (`tester` across 9 integration files) | **28 passed, 1 skipped** (`CONFORMANCE_WHOAMI_STUB` skipped against real `tickets-api`) | `60.18s` (`T-AUTH-1..2`, `T-CRUD-1`, `T-DISC-1`, `AT-1.1..1.3`, `AT-2.1..2.4` + live `H-1` cross-audience rejection between `tickets-mcp-server` & `tickets-mcp-mutable`, `AT-3.1..3.4`, `T-02c`/`T-03a`/`T-03b` regressions) |
| Lab Reset CLI (`scripts/reset_lab.py --profile test`) | **Passed (`exit 0`)** | `Lab reset complete: lab_run_id=7 in 0.05s` |
| `AT-2.5` Container Reachability Matrix (`tests.support.probe`) | **20 allowed `REACHABLE` (`exit 0`), 13 forbidden `BLOCKED_OK` (`exit 1`), 2 L7 `401` blocks** | `ai-agent` blocked from `apisix:9080`, `tickets-api:8001`, `tickets-mcp-server:8002`, `postgres:5432`; `web-bff` blocked from `tickets-api:8001`, `postgres:5432`; `mcp-gateway` blocked from `apisix:9080` and `tickets-api:8001` at L4; `tickets-mcp-server` blocked from `tickets-api:8001`, `postgres:5432`; `tickets-api` blocked from `tickets-mcp-server:8002`, `ai-agent:8004`, `web-bff:8005`; unauthenticated `ai-agent -> web-bff:8005` and `web-bff -> tickets-mcp-server:8002` return `401` |
| Static hygiene (`ruff check`, `secret_scan.py`, `generate_infra.py --check`) | **Passed (`0` findings)** | Clean |

---

## Milestone B Full-Stack Verification (`T-09a`–`T-11`: HITL Step-Up & MCP Governance)

**Recorded:** 2026-12-14
**Environment:** Windows 11 + WSL2 (`Ubuntu-24.04`, Docker Engine `29.1.4`), full `test`-profile Compose stack (`docker-compose.yml` + `docker-compose.test.yml`)

### Commands Executed

```bash
docker compose -f docker-compose.yml -f docker-compose.test.yml build tester
docker compose -f docker-compose.yml -f docker-compose.test.yml up -d --build --wait
docker compose -f docker-compose.yml -f docker-compose.test.yml run --rm --no-deps tester uv run pytest tests/integration/test_at4_hitl.py tests/integration/test_at5_gateway_governance.py -v
docker compose -f docker-compose.yml -f docker-compose.test.yml run --rm --no-deps tester uv run pytest tests/integration/ -v
docker compose -f docker-compose.yml -f docker-compose.test.yml down -v
```

### Summary

| Check | Result | Timing / Evidence |
|---|---|---|
| Full-stack build & cold boot (`up -d --build --wait`) | **Passed (`<= 120s` `NFR-3` budget)** | **`1m24s` (`84s`)** across all Compose services + healthchecks |
| Unit tests (`uv run pytest tests/unit -q`) | **159 passed, 0 failed** | `8.86s` (`T-09a`, `T-09b`, `T-10a`, `T-10b` + Milestone A suite) |
| Live `AT-4` & `AT-5` Suite (`test_at4_hitl.py` + `test_at5_gateway_governance.py`) | **9 passed, 0 failed** | `33.72s` (`AT-4.1..AT-4.6` incl. real BFF `/api/chat` & Keycloak `400 invalid_scope`, `GET /api/v1/hitl/pending`, cross-owner `HITL_OWNER_MISMATCH` & cross-session `sid`, 3-field tampering, `PENDING` & `APPROVED` `3s`-TTL `HITL_EXPIRED`, `N=5` single-use race -> `1` refund / `4` `HITL_INVALID_STATE`, missing & versioned-`kid` forged `ES256` JWS `403`, and `AT-5a/b/c` `unapproved-mcp`, `tickets-mcp-mutable` `/_lab/mutate-tool`, `T-004` dual-channel PII masking & parsed JSONB `T-003` `injection_flags`) |
| Full Live Integration Suite (`tests/integration/ -v`, 11 test files) | **37 passed, 1 skipped** (`CONFORMANCE_WHOAMI_STUB` skipped against real `tickets-api`) | `66.41s` (zero regressions across Milestone A + Milestone B) |
| Static hygiene (`ruff check`, `secret_scan.py`, `generate_infra.py --check`, `pin_tools.py --check`) | **Passed (`0` findings)** | `5` infra files + `12` tool pins up to date |

---

## `review_12` Remediation Verification (Milestone B Hardening)

**Recorded:** 2026-12-14
**Environment:** Windows 11 + WSL2 (`Ubuntu-24.04`), full `test`-profile Compose stack (`docker-compose.yml` + `docker-compose.test.yml`)

### Commands Executed

```bash
uv run pytest tests/unit -v
uv run ruff check src tests scripts migrations
uv run python scripts/secret_scan.py
uv run python scripts/generate_infra.py --check
uv run python scripts/pin_tools.py --check
docker compose -f docker-compose.yml -f docker-compose.test.yml down -v
docker compose -f docker-compose.yml -f docker-compose.test.yml build tester
docker compose -f docker-compose.yml -f docker-compose.test.yml up -d --build --wait
docker compose -f docker-compose.yml -f docker-compose.test.yml run --rm --no-deps tester uv run pytest tests/integration/ -v
docker compose -f docker-compose.yml -f docker-compose.test.yml down -v
```

### Summary

| Check | Result | Timing / Evidence |
|---|---|---|
| Unit tests (`uv run pytest tests/unit -v`) | **177 passed, 0 failed** | `16.21s`; adds Probe P1 regression (50 × 4,000-char `"1 1 1 …"` bodies `< 1.0s`), scan-timeout `RESPONSE_SCAN_FAILED`, `max_response_bytes` `RESPONSE_TOO_LARGE`, tickets pagination `400 INVALID_PAGINATION`, stale `EXECUTING` → `FAILED` reap (in-memory + Postgres), fail-fast `create_app` without repos, unparseable Hop 2 JWT → `401 TOKEN_INVALID`, and `TokenExchangeCache` failed-future hygiene |
| Full Live Integration Suite (`tests/integration/ -v`) | **37 passed, 1 skipped** (`CONFORMANCE_WHOAMI_STUB` skipped against real `tickets-api`) | `49.70s` (zero regressions across Milestone A + Milestone B) |
| Static hygiene (`ruff check`, `secret_scan.py`, `generate_infra.py --check`, `pin_tools.py --check`) | **Passed (`0` findings)** | `5` infra files + `12` tool pins up to date |
| Runtime `assert` statements in `src/` | **0** | `Select-String '^\s*assert\b'` over `src/` |

---

## Task `T-17a` — Keycloak `26.7.5` Upgrade Integration Run

**Recorded:** 2026-12-18
**Environment:** Windows 11 + WSL2 (`Ubuntu-24.04`, Docker Engine `29.1.4`), full `test`-profile Compose stack (`docker-compose.yml` + `docker-compose.test.yml`) with `infra/docker/Dockerfile.keycloak` pinned to `quay.io/keycloak/keycloak:26.7.5`

### Commands Executed

```bash
wsl -d Ubuntu-24.04 -- docker compose build keycloak
wsl -d Ubuntu-24.04 -- docker compose -f docker-compose.yml -f docker-compose.test.yml up -d --build --wait
wsl -d Ubuntu-24.04 -- docker compose -f docker-compose.yml -f docker-compose.test.yml run --rm --no-deps tester uv run pytest tests/integration/ -v
wsl -d Ubuntu-24.04 -- docker compose -f docker-compose.yml -f docker-compose.test.yml down -v
```

### Summary

| Check | Result | Timing / Evidence |
|---|---|---|
| Keycloak `26.7.5` image build (`Dockerfile.keycloak`) | **Passed** | `zerotrustmcpgateway-keycloak:latest` built cleanly in `26s` |
| Full-stack build & cold boot (`up -d --build --wait`) | **Passed (`<= 120s` `NFR-3` budget)** | **`1m47s` (`107s`)** across all Compose services + healthchecks |
| Full Live Integration Suite (`tests/integration/ -v`, 38 items) | **21 passed, 16 failed, 1 skipped** (`CONFORMANCE_WHOAMI_STUB`) | `38.21s` — **all** `test_realm_conformance.py` (incl. `test_shipping_role_gated_scope_omission`), `test_shared_adapters_contract.py`, `test_migrations_and_audit.py`, `test_at5_gateway_governance.py`, and `test_at_4_2/4_4/4_5` passed |

### Failure Breakdown

- **14 / 16 failures (pre-existing Milestone C mismatch, unrelated to Keycloak `26.7.5`):** `web-bff` `/auth/callback` returns `303 See Other`, while `tests/integration/conftest.py:228` and `tests/integration/test_walking_skeleton.py:48` still assert `== 200` (`test_at_1_1..1_3`, `test_at_2_3`, `test_at_3_1..3_4`, `test_at_4_1/4_3/4_6`, `test_t_auth_1`, `test_t_crud_1`, `test_t_disc_1`, `test_alice_4hop_walking_skeleton_via_web_bff`).
- **2 / 16 failures (Keycloak `26.7.5` self-registration change):** `test_pkce_login_and_mailpit_self_registration_smoke` and `test_t_auth_2_mailpit_self_reg_and_unverified_token_403` fail after email verification because `26.7.5` sets `requiredActions=['UPDATE_PASSWORD']` and rejects the initial password on subsequent login (`Invalid username or password.`). See `tests/spikes/RESULTS.md` for full diagnostics.
