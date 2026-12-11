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
