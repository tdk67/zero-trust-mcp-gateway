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

> **Correction (`review_15`):** The `14 / 16` `303 vs 200` failures recorded in `T-17a` above were caused by running a stale `ztmcp-python-tester:local` image rather than `conftest.py` or `test_walking_skeleton.py`. Both files passed without edits once `tester` was rebuilt.

---

## `review_15` Remediation & Full Milestones A–D Live Verification

**Recorded:** 2026-12-19
**Environment:** Windows 11 + WSL2 (`Ubuntu-24.04`, Docker Engine `29.1.4`), full `test`-profile Compose stack (`docker-compose.yml` + `docker-compose.test.yml`, 16 networks, Keycloak `26.7.5`, OpenBao `2.1.0`, Apache APISIX `3.11.0`, PostgreSQL `16` on `tmpfs`, Mailpit `1.21.8`)

### Image Digests

| Image | Digest |
|---|---|
| `ztmcp-python:local` | `sha256:85c376cc77ea157a0c98ff7de72e585415465af9818b08fce5cfc193e43577ac` |
| `ztmcp-python-tester:local` | `sha256:5715b4a1534128a356c90b5d59644b6c5f4daa7db9cf199d0057ca0afda1ed00` |

### Summary

| Check | Result | Timing / Evidence |
|---|---|---|
| Clean cold boot (`up -d --wait`, pre-built images) | **Passed (`<= 120s` `NFR-3`)** | **`86.67s`** (fresh Run 1 stack; prior boot on same images `74.91s`); all services healthy, `db-migrate` and `openbao-init` exited `0` |
| Pre-reset (`scripts/reset_lab.py --profile test`) | **Passed (`<= 2s` `NFR-6`)** | `lab_run_id=2` in **`0.397s`** |
| **Live Integration Run 1** (unfiltered, all 49 items) | **48 passed, 1 skipped, 0 failed** | **`441.43s` (`0:07:21`)** (`CONFORMANCE_WHOAMI_STUB` skipped against real `tickets-api`; includes intentional `> 2 * 180s` `AT-7.2b` AppRole renewal soak) |
| Reset 1 (`scripts/reset_lab.py --profile test`) | **Passed (`<= 2s` `NFR-6`)** | `lab_run_id=24` in **`0.037s`** |
| **Live Integration Run 2** (unfiltered, same stack) | **48 passed, 1 skipped, 0 failed** | **`446.31s` (`0:07:26`)** |
| Reset 2 (`scripts/reset_lab.py --profile test`) | **Passed (`<= 2s` `NFR-6`)** | `lab_run_id=46` in **`0.043s`** |
| **Live Integration Run 3** (unfiltered, same stack) | **48 passed, 1 skipped, 0 failed** | **`450.68s` (`0:07:30`)** — **`0%` flakiness across 3 consecutive runs (`NFR-2`)** |
| Host unit test suite (`uv run pytest -q`) | **358 passed, 0 failed** | **`52.11s`** (includes `tests/unit/test_at8_unattended_contract.py`, `test_nfr_benchmarks.py`, `test_pii_scanner.py`) |
| Static hygiene (`ruff check .`, `secret_scan.py`, `generate_infra.py --check`, `pin_tools.py --check`) | **Passed (`0` findings)** | `5` infra files + `12` tool pins up to date |

### Live Bugs Found & Fixed During Verification

1. **Alembic `version_num VARCHAR(32)` overflow:** Shortened `0002_milestone_d_idempotency_and_charge` (39 chars) → `0002_idempotency_and_charge` and `0002_nullable_inflight_run_outcome` (34 chars) → `0002_nullable_run_outcome`.
2. **Keycloak `26.7.5` email-first self-registration:** Added shared `complete_mailpit_self_registration(...)` helper in `tests/support/oidc_harness.py` handling `kc-register-form` without password inputs followed by `UPDATE_PASSWORD` (`kc-passwd-update-form`).
3. **Unattended Hop 1 & Hop 2 audience/token-type chain:** Added `KeycloakOfflineOidcClient.exchange_token_for_audience(...)` called by `GrantService.refresh_grant_token()` to narrow refreshed `agent-scheduler` tokens to singleton `aud: ["mcp-gateway"]`, and switched `mcp-gateway` Hop 2 (`src/mcp_gateway/proxy.py`) from `REFRESH_TOKEN` to `ACCESS_TOKEN` (supported on `26.7.5` across both interactive and offline chains).
4. **MCP `structuredContent` unwrapping in `agent-scheduler`:** Added `_unwrap_mcp_payload(...)` in `src/agent_scheduler/actions.py` so `extract_tickets` and `_interpret_refund_response` handle real MCP `CallToolResult` envelopes.
5. **Idempotency-Key propagation:** Defaulted `_meta.idempotency_key` to `hitl:{approval_id}` in `src/mcp_gateway/hitl_executor.py`, and added `Idempotency-Key` headers to mutating calls in `scripts/reset_lab.py` and integration tests (`conftest.py`, `test_auth_and_crud.py`, `test_at1_privilege_ceiling.py`, `test_at4_hitl.py`).
6. **OpenBao `2.1.0` `tester-policy` & async lease cascade:** Added `sudo` on `lab_only` lease/revoke paths in `scripts/openbao_policies.py`, switched `AT-7.1`/`7.2a`/`7.2c` and `test_postgres_database_isolation_and_dynamic_roles` to `fresh_openbao_login`, and added a `5s` bounded wait in `_assert_revoked(...)` (observed termination at `0.53s`).
7. **Test-profile rate-limit headroom & `.gitignore` in `tester` image:** Increased `profiles.test.rate_limits.mcp_gateway.count` and `mcp_rate_limit_unattended.requests_per_window` from `5` to `10` in `config.json`, updated `test_at_3_1` / `test_at_6a` stale assertions, and copied `.gitignore` into the `tester` stage of `infra/docker/Dockerfile.python`.

---

## `review_16` & `review_17` Remediation — Full Live Compose Verification

**Recorded:** 2026-12-19
**Environment:** Windows 11 + WSL2 (`Docker Engine 28.2.2`, `Docker Compose v2.36.2`), full `test`-profile Compose stack (`docker-compose.yml` + `docker-compose.test.yml`, 16 networks, Keycloak `26.7.5`, OpenBao `2.1.0`, Apache APISIX `3.11.0`, PostgreSQL `16` on `tmpfs`, Mailpit `1.21.8`)

### Image Digests

| Image | Digest |
|---|---|
| `ztmcp-python:local` | `sha256:17e6a81256aa96c915b3fa493169e10973e5cca4b9699574adf1e88746af85b7` |
| `ztmcp-python-tester:local` | `sha256:beaccbf0f9731a05c570a7d907cf7d2ad78abac70a813ebac1260198f37c0f26` |

### Summary

| Check | Result | Timing / Evidence |
|---|---|---|
| Clean cold boot (`down -v` then `up -d --wait`, pre-built images) | **Passed (`<= 120s` `NFR-3`)** | **`92.13s`**; all services healthy, `db-migrate` (`0003_one_inflight_run`, `0004_idempotency_fence`) and `openbao-init` (`internal/gateway-scheduler-key`, `scheduler-role` on `tester`) both exited `0` |
| Pre-reset (`scripts/reset_lab.py --profile test`) | **Passed (`<= 2s` `NFR-6`)** | `lab_run_id=2` in **`0.366s`** |
| **Live Integration Run 1** (unfiltered, all 51 items) | **50 passed, 1 skipped, 0 failed** | **`480.60s` (`0:08:00`)** (reset `lab_run_id=4` in **`0.046s`**; `CONFORMANCE_WHOAMI_STUB` skipped against real `tickets-api`) |
| **Live Integration Run 2** (unfiltered, same stack) | **50 passed, 1 skipped, 0 failed** | **`455.39s` (`0:07:35`)** (reset `lab_run_id=26` in **`0.044s`**) |
| **Live Integration Run 3** (unfiltered, same stack) | **50 passed, 1 skipped, 0 failed** | **`479.14s` (`0:07:59`)** (reset `lab_run_id=48` in **`0.054s`**) — **`0%` flakiness across 3 consecutive runs (`NFR-2`)** |
| New live Postgres tests (`test_postgres_concurrency_and_fencing.py`) | **2 / 2 passed × 3 runs** | Verified `claim_schedule_run` mutual exclusion (5 concurrent writers → 1 winner, 4 `ConflictError`, `uq_runs_one_inflight_per_schedule`) and fenced `IN_PROGRESS` reclaim rollback (`IDEMPOTENCY_RESERVATION_LOST`) on real PostgreSQL 16 |
| Live `AT-8` (`test_at8_live_unattended.py`) | **2 / 2 passed × 3 runs** | Verified `AT-8.7` and end-to-end delegated triage with HMAC-authenticated `/internal/v1/grants/{id}/action`, `RunFinalizer`, and tracked DBOS lease refresher |
| Host unit test suite (`uv run pytest -q`) | **371 passed, 0 failed** | **`50.98s`** |
| Static hygiene (`ruff check .`, `secret_scan.py`, `generate_infra.py --check`, `pin_tools.py --check`) | **Passed (`0` findings)** | `5` infra files + `12` tool pins up to date; `0` `.py` files > 800 lines |

### Notes

- On the very first boot after rebuilding (while pulling external base images), Keycloak logged `Bootstrap completed in 60.209000 seconds` (0.2s past its 60s healthcheck wait). The subsequent clean `down -v` + `up -d --wait` cold boot on pre-pulled/pre-built images passed in **`92.13s`** with exit code `0`.
