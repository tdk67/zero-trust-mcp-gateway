# Phase 0 Spike Verification Results

**Recorded:** 2026-12-11
**Environment:** Windows 11 + WSL2 (`Ubuntu-24.04`, Docker Engine `29.1.4`)
**Pinned Spike Images (`tests/spikes/compose.spike.yml`):**
- `quay.io/keycloak/keycloak:26.2.5` (`start-dev --import-realm`)
- `apache/apisix:3.11.0-debian` (standalone YAML)
- `axllent/mailpit:v1.21.8`
- `traefik/whoami:v1.10`

## Commands Executed

```bash
uv run python tests/spikes/render_spike_configs.py
docker compose --env-file .env -f tests/spikes/compose.spike.yml up -d --wait
uv run pytest tests/spikes/ -m spike -v -s   # Run 1
uv run pytest tests/spikes/ -m spike -v -s   # Run 2
docker compose --env-file .env -f tests/spikes/compose.spike.yml down -v
```

## Consecutive Run Summary

| Run | Result | Duration | Spike 0A Exchange Latency (`100` calls, `REFRESH_TOKEN_TYPE`) | Spike 0B APISIX Overhead (`100` samples) |
|---|---|---|---|---|
| **Run 1** | **12 passed, 0 failed** | `281.13s` | `p50=65.5ms`, `p95=77.1ms` (`< 150ms`) | `direct p50=2.4ms p95=3.9ms \| APISIX p50=4.4ms p95=6.5ms \| overhead_p95=2.6ms` (`< 50ms`) |
| **Run 2** | **12 passed, 0 failed** | `273.72s` | `p50=59.1ms`, `p95=64.0ms` (`< 150ms`) | `direct p50=2.2ms p95=3.5ms \| APISIX p50=4.3ms p95=6.8ms \| overhead_p95=3.3ms` (`< 50ms`) |

## Verified Assertions (Post-`review_04` Fixes)

- **Spike 0A (`tests/spikes/test_spike_0a_keycloak.py`):**
  - Pre-seeded login (`bob`) with unified `http://localhost:8080/realms/support-lab` issuer.
  - Full 8-token-class 4-hop Token Exchange V2 (`User_Token`, `Manual_API_Token`, `HITL_Token`, `Telemetry_Token`, `Agent_Handoff_Token`, `Token_A`, `Token_G`, `Token_B`) with singleton `aud`, single-operation scope on `Token_G`/`Token_B`, `azp` per hop, `realm_access.roles`, `email_verified`, and session-matched `sid`.
  - Hop 2 `tickets:refund` step-up for Manager and `ai-agent` `400 invalid_scope` denial on `tickets:refund` and `tickets:delete`.
  - `customer` (Alice) strict `200` on privileged-scope request yielding only `tickets:read_own` and `realm_access.roles == ["customer"]`.
  - `support_agent` (Diana) role-gated `tickets:refund` omission at Hop 2 and Hop 3.
  - Mailpit self-registration pre-verification login block and post-verification `customer` default role.
  - 100-sample `REFRESH_TOKEN_TYPE` exchange latency assertion (`p95 < 150ms`).
- **Spike 0B (`tests/spikes/test_spike_0b_apisix.py`):**
  - Stripped spoofed `X-Verified-Sub` / `X-Verified-Azp` / `X-RateLimit-Key`, suppressed `X-Access-Token`.
  - `401` unauthenticated, `403 AUDIENCE_MISMATCH`, `403` missing scope.
  - `401` on tampered payload, `alg: none`, foreign RSA keypair, and real expired `5s`-TTL JWT (`iat_slack: 1`).
  - Shared `group: "tickets-api"` `limit-count` across routes isolated by `sub:azp`.
  - 100-sample APISIX steady-state overhead assertion (`p95 < 50ms`).

---

# Milestone D Spikes (T-16a) — Offline Delegation (0D) & Durable Runs (0E)

**Recorded:** 2026-12-18 · **Environment:** Windows 11 + WSL2 (`Ubuntu-24.04`, Docker Engine `29.1.4`)
**Images:** `quay.io/keycloak/keycloak:26.2.5` (pinned) and `26.7.5` (comparison container on `:8081`), `postgres:16-alpine`, `ghcr.io/openbao/openbao:2.1.0` (dev), `dbos==3.8.0` (`uv` group `spike`).
**Realm:** Spike 0A realm + `apply_delegation_overlay()` (`render_spike_configs.py`): confidential `agent-scheduler` client with `consentRequired`, optional scopes `offline_access`, `aud-mcp-gateway`, `tickets:read_own|read_all|triage`; realm role `offline_access` granted only as a composite of `support_agent` / `support_manager`; offline session max lifespan and idle timeout `604800s` (7 days).

```bash
uv run python tests/spikes/render_spike_configs.py
docker compose --env-file .env -f tests/spikes/compose.spike.yml up -d --wait
uv run --group spike pytest tests/spikes/test_spike_0d_offline_delegation.py tests/spikes/test_spike_0e_dbos.py -m spike -s
# comparison: SPIKE_KEYCLOAK_FRONT_URL=http://localhost:8081 (second Keycloak, same realm export)
docker compose --env-file .env -f tests/spikes/compose.spike.yml down -v
```

## Spike 0D — Keycloak offline delegation (`test_spike_0d_offline_delegation.py`)

| # | Question | Keycloak 26.2.5 | Keycloak 26.7.5 |
|---|---|---|---|
| D1 | Can `web-bff` mint an offline grant by token exchange? | **No** — `400 invalid_request "Scope offline_access not allowed for token exchange"` | same |
| D2 | Consented auth-code login of `agent-scheduler` with `offline_access` | Consent screen shown; refresh `typ=Offline`; access token `azp=agent-scheduler`, `aud=[agent-scheduler, mcp-gateway]`, scopes = consented set; consent recorded per user. Customer: `400 not_allowed "Offline tokens not allowed for the user or client"` | same |
| D3 | Offline grant without any online session; downstream chain | Offline refresh works with 0 online sessions; `sid` = id of the original login session. Hop 1 (access-token exchange) keeps `sid`; Hop 2 drops `sid`; **Hop 3 fails `400 "Invalid token"`**. `requested_token_type=refresh_token` from an offline session is refused (`"creating a new session is needed"`) | **Full 4-hop chain works** with plain access-token exchanges; `sid` identical on every hop; `azp` = `agent-scheduler` → `mcp-gateway` → `tickets-mcp-server` |
| D4 | IdP ceiling for the scheduler client | `tickets:create/refund/delete` refused on refresh and on Hop 1 (`invalid_scope`). `mcp-gateway` can still step up to `tickets:refund` at Hop 2 → the gateway must block it for unattended callers | same |
| D5 | Role downgrade | Next offline refresh fails (`not_allowed`): losing the staff role removes the `offline_access` composite | fails with `invalid_grant "Offline session invalid because offline access not granted anymore"` |
| D6 | Offboarding | Disabled user → `invalid_grant "User disabled"`; admin "sign out user" → `invalid_grant "Stale token"` (offline sessions included) | same |
| D7 | Kill-switch | RFC 7009 revoke → refresh `400`; Hop 1 with an access token minted before the revoke → `400`; introspection of an already exchanged `Token_A` → `active=false` (its JWT signature stays valid until `exp`). Admin consent delete → refresh `400` | same |
| D8 | Lifetime / latency | Offline refresh token `exp-iat = 604800s` (= configured maximum). Refresh + Hop 1, 20 pooled samples: `p50=119ms p95=135ms` | `p50=125ms p95=139ms` |

**Result:** 26.2.5 — 7/8 (D3 Hop 3 fails, a product limitation); 26.7.5 — 8/8. Unattended delegation through the existing 4-hop chain requires upgrading Keycloak to `26.7.x`. On Windows, latency is measured over `127.0.0.1`, because resolving `localhost` to `::1` first adds about 2 s on reconnects.

## Spike 0E — DBOS durable runs (`test_spike_0e_dbos.py`, worker `dbos_worker.py`)

| # | Check | Observation |
|---|---|---|
| E1 | Hard kill (`os._exit`) inside step 3 of 3, then restart | Run resumes automatically on launch; result `[s1,s2,s3]`; attempts `s1=1 s2=1 s3=2`; effects `1/1/1` — completed steps never re-run; the interrupted step re-runs (at-least-once) and the idempotency key keeps its effect single |
| E2 | Runtime role privileges | DBOS schema migrated by the owner (`run_migrations=True` one-shot); runtime runs with `run_migrations=False` on OpenBao leases that **cannot CREATE** in the `dbos` schema |
| E3 | `sys/leases/revoke-prefix` (pg_terminate_backend + DROP ROLE) mid-run | Run of 8 steps completes; the custom `system_database_engine` (`do_connect` → fresh lease on auth failure, `pool_pre_ping`) used 2–5 leases |
| E4 | Schedule semantics (interval 3s, run 5s, worker down 12s), 3 consecutive passes | On-time slot during an active run → `SKIPPED_OVERLAP`; run in flight at the kill → recovered and finished; missed slots → **one** late run (`coalesced=5`) started after the recovered run; never two runs of one schedule at once. DBOS built-in cron backfill was evaluated and rejected: it enqueues every missed tick and cannot tell an overlap from downtime, so the spike uses a dispatcher on top of DBOS (slot due before this dispatcher instance started = missed; workflow ID `schedule:slot`) |
| E5 | Durable approval wait | `recv("approval", timeout)` survives a worker kill; the decision sent twice (`idempotency_key`) is applied once; an unanswered wait returns `TIMEOUT` after restart |
| E6 | Same workflow ID started twice | Executes once (1 step attempt) |

**Result:** 5/5 (E4 3/3 repeated).

---

# Task `T-17a` — Keycloak `26.7.5` Upgrade Re-Run (Spikes 0A, 0B, 0D) & `SAME_SESSION` Decision

**Recorded:** 2026-12-18 · **Environment:** Windows 11 + WSL2 (`Ubuntu-24.04`, Docker Engine `29.1.4`)
**Pinned Spike Image (`tests/spikes/compose.spike.yml`):** `quay.io/keycloak/keycloak:26.7.5` (`start-dev --import-realm`)
**Other images:** `apache/apisix:3.11.0-debian`, `axllent/mailpit:v1.21.8`, `traefik/whoami:v1.10`, `postgres:16-alpine`, `ghcr.io/openbao/openbao:2.1.0`

## Commands Executed

```bash
uv run python tests/spikes/render_spike_configs.py
wsl -d Ubuntu-24.04 -- docker compose --env-file .env -f tests/spikes/compose.spike.yml up -d --wait
uv run --group spike pytest tests/spikes/test_spike_0a_keycloak.py tests/spikes/test_spike_0b_apisix.py tests/spikes/test_spike_0d_offline_delegation.py -m spike -v -s
uv run --group spike pytest tests/spikes/test_spike_0b_apisix.py::test_rate_limit_isolated_by_sub_and_azp -m spike -v -s
uv run --group spike pytest tests/spikes/test_spike_0a_keycloak.py::test_mailpit_self_registration_and_verification -m spike -v -s
wsl -d Ubuntu-24.04 -- docker compose --env-file .env -f tests/spikes/compose.spike.yml down -v
```

> Note: On first `start-dev`, Keycloak `26.7.5` Quarkus augmentation + import took `~134s`, just past the `24 × 5s = 120s` healthcheck retry window; a second `up -d --wait` immediately reported all services healthy.

## Combined Run Summary

| Suite | Result | Key Metrics / Observations |
|---|---|---|
| **Spike 0A** (`test_spike_0a_keycloak.py`) | **5 passed, 2 failed** | `REFRESH_TOKEN_TYPE` exchange latency (`100` calls): `p50=72.3ms, p95=99.6ms` (`< 150ms`). Failures documented below (both are genuine `26.7.5` findings, not flakes). |
| **Spike 0B** (`test_spike_0b_apisix.py`) | **4 passed, 1 failed** (5/5 on isolated re-run) | Overhead (`100` samples): `direct p50=4.3ms p95=9.6ms \| APISIX p50=7.7ms p95=14.8ms \| overhead_p95=5.2ms` (`< 50ms`). `test_rate_limit_isolated_by_sub_and_azp` hit `401` on `kc_admin.create_ephemeral_user` (admin token expiry during the 11-min run) and **passed in `30.72s`** on isolated re-run. |
| **Spike 0D** (`test_spike_0d_offline_delegation.py`) | **8 passed, 0 failed** | All D1–D8 pass on `26.7.5`. D3 full 4-hop chain keeps identical `sid` (`eMdyChycYcUI5OGtSPY3T8Vz`) across `agent-scheduler` → `mcp-gateway` → `tickets-mcp-server` → `tickets-api`. D8 latency (`127.0.0.1`): `p50=120.2ms, p95=130.6ms`. |

## `SAME_SESSION` Decision (Interactive 4-Hop Chain on `26.7.5`)

**Evidence (Bob, plain access-token exchanges, NO `requested_token_type=refresh_token`):**
- `0.User_Token`: `sid=t2wNBcLwzH7azyIqxFCYyj8U`, `azp=web-app`, `aud=web-app`
- `1d.Agent_Handoff`: `sid=t2wNBcLwzH7azyIqxFCYyj8U`, `azp=web-app`, `aud=ai-agent`, `jti_prefix=onrtte`
- `2.Token_A`: `sid=t2wNBcLwzH7azyIqxFCYyj8U`, `azp=ai-agent`, `aud=mcp-gateway`, `jti_prefix=ntrtte`
- `3.Token_G`: `sid=t2wNBcLwzH7azyIqxFCYyj8U`, `azp=mcp-gateway`, `aud=tickets-mcp-server`, `jti_prefix=ntrtte`
- `4.Token_B`: `sid=t2wNBcLwzH7azyIqxFCYyj8U`, `azp=tickets-mcp-server`, `aud=tickets-api`, `jti_prefix=ntrtte`
- `ALL SIDs EQUAL?: True`

**Decision:** On Keycloak `26.7.5`, plain access-token exchanges preserve `sid` across the entire 4-hop interactive chain without needing `REFRESH_TOKEN_TYPE` (`SAME_SESSION`) hops. Production code in `src/` is **unchanged** in `T-17a`; dropping `REFRESH_TOKEN_TYPE` from the interactive chain is now verified safe as a follow-up simplification.

## Two Genuine `26.7.5` Regressions / Blockers Discovered (for `T-17b`)

1. **CRITICAL — `offline_access` realm role bypasses `clientScope -> role` filtering on `26.7.5`:**
   - `test_support_agent_cannot_upscope_refund_downstream` failed: Diana (`support_agent`) received `{'tickets:read_all', 'tickets:refund'}` on Hop 2 (expected `{'tickets:read_all'}`).
   - Diagnostic proof (live `clientScope` check confirmed `tickets:refund`, `tickets:delete`, `hitl:decide` map ONLY to `support_manager`):
     - `ephem customer` (roles: `['customer']`): 1-hop `web-app -> tickets-api` → `tickets:read_own`
     - `ephem customer` **+ `offline_access` role** (roles: `['offline_access', 'customer']`): 1-hop `web-app -> tickets-api` → `tickets:read_own tickets:refund tickets:delete tickets:read_all hitl:decide`
     - `ephem support_agent` / `diana` (roles: `['support_agent', 'offline_access']` via `apply_delegation_overlay`): 1-hop `web-app -> tickets-api` → all 5 scopes; Hop 2 → `tickets:refund tickets:read_all`
     - On the **shipping realm** (no `offline_access` overlay yet), `test_shipping_role_gated_scope_omission` **PASSED**.
   - **Follow-up (`T-17b`):** Do not add `offline_access` as a composite of `support_agent`/`support_manager` in the shipping realm until this Keycloak `26.7.5` scope-filtering interaction is resolved or mitigated.

2. **Self-registration flow change (`UPDATE_PASSWORD` required action after email verification):**
   - `test_mailpit_self_registration_and_verification` failed on `26.7.5` (and re-run confirmed): after clicking the Mailpit `action-token` link, Keycloak `26.7.5` redirects to `required-action?execution=UPDATE_PASSWORD` with `user.emailVerified=True, requiredActions=['UPDATE_PASSWORD']`, and subsequent PKCE login returns `200 Invalid username or password.`.
   - Same failure reproduced on the shipping realm in `tests/integration/test_harness_smoke.py::test_pkce_login_and_mailpit_self_registration_smoke` and `tests/integration/test_auth_and_crud.py::test_t_auth_2_mailpit_self_reg_and_unverified_token_403`.
   - **Follow-up (`T-17b`):** Inspect the `26.7.5` registration flow / `verify-email` required-action handling and fix either the realm registration flow or the action-token verification flow.
