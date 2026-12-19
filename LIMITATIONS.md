# Limitations & Accepted Trade-Offs: ZeroTrustMCPGateway

**Document Altitude:** What we explicitly accept and defer in v1 (`P1`, `P10`). This document records honest ceilings and local-lab trade-offs without aspirational claims.

---

## 1. Security & Infrastructure Ceilings Accepted for Local Lab Scope

1. **Plaintext HTTP on Localhost:**
   - Browser-to-`web-bff`, `web-bff`-to-Keycloak, and internal container hops run over HTTP on `localhost` / internal Docker networks rather than mTLS or public TLS PKI, and the imported Keycloak realm sets `sslRequired: "none"`.
   - Consequence: Session cookies use `HttpOnly` and `SameSite=Lax` on `localhost` HTTP; production deployment requires HTTPS termination and Keycloak `sslRequired: "external"` (or `"all"`) so `Secure` and `__Host-` cookie prefixes can be enabled (`NFR-5`).

2. **Bootstrap "Secret Zero" & Restart Semantics (`openbao-init` + `secrets-holder`):**
   - Runtime services (`web-bff`, `ai-agent`, `mcp-gateway`, `tickets-mcp-server`, `tickets-api`) receive single-use response-wrapped AppRole `secret_id` files (`wrap_ttl = 120s >= startup_seconds`) via per-service `tmpfs` named volumes, periodic AppRole tokens (`period = 180s <= 300s`, renewable indefinitely in steady state via `renew-self`), and short-lived dynamic DB leases (`<= 300s`).
   - An env-less `secrets-holder` container (`network_mode: "none"`, zero environment variables) mounts the six `tmpfs` volumes `:ro` so they stay pinned in RAM across `tester` runs, while `openbao-init` runs as a true one-shot (`restart: "no"`) and exits `0` after provisioning. However, OpenBao runs locally in **dev mode** (`bao server -dev`, in-memory storage, auto-unsealed), and `openbao-init` requires `OPENBAO_ROOT_TOKEN` from `.env` to provision OpenBao and sync Keycloak client secrets on every `docker compose up`. Because dev-mode state is strictly in-memory and response-wrapped `secret_id` tokens are single-use, restarting OpenBao loses all runtime secrets (and regenerates `audit/hmac-key` and `hitl-assertion`), and recovering a crashed Python service container—or one whose periodic AppRole token was revoked—requires re-issuing a wrapped `secret_id` and recreating the service within `secret_id_wrap_ttl_seconds` (`120s`) via `docker compose up -d --force-recreate openbao-init <service>` (production requires OpenBao Agent sidecars + Raft/file storage + cloud KMS auto-unseal / platform workload identity).

3. **Single-Node Ephemeral Persistence, Bootstrap Superuser, BFF Session Store & Rate-Limit Counters:**
   - All four databases (`keycloak`, `tickets`, `gateway`, `audit`) run inside one local PostgreSQL 16.x container mounted on ephemeral `tmpfs` (`/var/lib/postgresql/data`) so every `docker compose down && docker compose up` cleanly re-imports the active profile's generated Keycloak realm (avoiding `IGNORE_EXISTING` realm drift across config edits or profile switches), re-runs `init-dbs.sql`, and keeps `audit` rows paired with OpenBao's dev-mode `audit/hmac-key` lifecycle. All runtime application queries execute strictly under dynamic least-privilege group roles (`tickets_app`, `gateway_app`, `audit_writer` insert-only, `audit_reader` select-only), while OpenBao's DB engine, Keycloak, and Alembic bootstrap migrations (`SET ROLE <db>_owner`) connect locally as the `postgres` superuser (production uses dedicated `keycloak`, `migrator`, and `CREATEROLE` `openbao_admin` roles with `rotate-root`). OpenBao runs as a single local node.
   - `web-bff` stores user sessions in process memory (single replica), and Apache APISIX `limit-count` counters are node-local in nginx shared memory. Horizontal scaling requires Redis-backed sessions and centralized APISIX cluster counters.

4. **Deterministic Field-Aware Scanning & Detection-Only Injection Flagging:**
   - `mcp-gateway` redacts structured synthetic PII (Luhn-valid payment cards, `NNN-NN-NNNN` SSNs, and embedded email addresses) strictly within free-text fields (`subject`, `body`), leaving structured `owner_email` intact.
   - Paraphrased social engineering or unstructured secrets outside configured patterns are **not** guaranteed to be caught, and prompt-injection flagging is **detection-only** (flagged ticket content still reaches the LLM so `AT-3` proves deterministic authorization boundaries contain blast radius).

5. **Pre-Registered Confidential OAuth Clients & Client-ID Audiences:**
   - OAuth clients (`web-app`, `ai-agent`, `mcp-gateway`, `mcp-gateway-hitl`, `mcp-gateway-telemetry`, `tickets-mcp-server`, `tickets-api`, `lab-admin`) are pre-registered at startup from `config.json` + `openbao-init`.
   - Protected Resource Metadata (`/.well-known/oauth-protected-resource`) advertises the canonical in-network resource URI (`http://mcp-gateway:8000/mcp`), while token `aud` claims remain client-ID identifiers (`mcp-gateway`). Interactive per-client OAuth consent is omitted for the first-party `web-app` BFF client (`NFR-5` enforces exact `redirect_uri`, PKCE `S256`, and single-use `state`). Dynamic Client Registration (DCR), Client ID Metadata Documents (CIMD), and RFC 8707 `resource` indicator binding are deferred; `ai-agent` is pre-configured rather than dynamically discovered.

6. **No Downstream RFC 8693 `act` Delegation Claim & Per-Client IdP Scope Ceiling:**
   - Because Keycloak 26.7.x Standard Token Exchange V2 populates `azp` rather than nested RFC 8693 `act` chains, downstream `tickets-api` sees `azp = tickets-mcp-server` (not `ai-agent` or `agent-scheduler`). End-to-end human + agent attribution at the API layer relies on `X-Correlation-Id` joins in `audit.audit_events` (`DESIGN §3.5`).
   - Additionally, Keycloak V2 evaluates granted scopes against the **requesting client's** configured client scopes rather than intersecting against the submitted `subject_token`'s `scope` claim (which is also required so `mcp-gateway` can step up to `tickets:refund` on Hop 2 post-HITL). The effective privilege ceiling holds because each client holds only its allowed scope set, every resource server enforces `roles ∩ scopes`, and agent refunds require `X-HITL-Assertion`.

7. **Stateless JWT Revocation Latency:**
   - Gateways and APIs validate JWT signatures locally via cached JWKS rather than calling Keycloak token introspection on every request (`NFR-3`). After user logout or account disablement, existing `Agent_Handoff_Token`, `Token_A`, and `Manual_API_Token` instances remain valid until expiry (up to `300s`).

8. **Shared Identity & Secrets Control-Plane Hubs:**
   - Network segmentation isolates Zones 1, 3, and 4 using per-group back-channel networks (`idp-edge`, `idp-agent`, `idp-mcp`, `idp-backend`), making `keycloak` and `openbao` the only shared hubs across zones.

9. **Live-Mode LLM Outbound Egress & Headless Test Coupling:**
   - In live LLM mode, `ai-agent` attaches to `llm-egress` (`internal: false`) solely to reach the configured LLM provider (OpenRouter by default, or local Ollama).
   - Headless OIDC PKCE integration test scraping (`DESIGN §8.1`) is coupled to Keycloak 26.7.x's standard login HTML theme markup.

10. **HITL Confirmation Default & Logical Audit Epoch Reset:**
    - By default (`hitl.require_distinct_approver: false`), the requesting `Support Manager` confirms the HITL prompt via `web-app` (proving human-vs-agent channel separation, not four-eyes segregation).
    - `NFR-6` resets audit visibility via a logical `lab_run_id` epoch so insert-only `audit.audit_events` rows remain immutable on disk until container volumes are pruned.

---

## 2. Deferred Functional & Operational Scope (Out of Scope for v1)

- **Full Helpdesk Features:** SLA timers, file attachments, rich email threads, CSAT surveys, analytics dashboards, and multi-agent CSV batch ETL pipelines.
- **External Identity & Email Delivery:** Social login ("Sign in with Google") and production SMTP DNS configuration (`SPF`/`DKIM`/`DMARC`).
- **Cloud Production Readiness:** Kubernetes manifests, multi-region replication, external SIEM log shipping, and automated secret/certificate rotation pipelines.
- **Scheduled / Unattended Delegated Agent Execution *(Milestone D — implemented in `T-17a`–`T-19d`; deterministic `AT-8.1`–`AT-8.9` verified)*:** Known limits and Keycloak `26.7.5` findings:
  - no event-triggered runs (no event-based architecture yet);
  - schedules only through the UI form, never created by an LLM;
  - no customer grants;
  - UI-only notifications (no email);
  - a single dispatcher instance (no leader election);
  - offline delegation runs on Keycloak `26.7.5` using the `/staff-offline` group for `offline_access` (instead of a composite role on `support_agent`/`support_manager`) to avoid the `26.7.5` composite-role scope-bypass bug surfaced in `T-17a` (where adding `offline_access` as a composite bypassed `clientScope -> role` filtering and leaked `tickets:refund` / `tickets:delete` / `hitl:decide` to non-managers);
  - `T-17a` also surfaced a Keycloak `26.7.5` Mailpit self-registration change: after clicking the email verification `action-token` link, `26.7.5` sets `requiredActions=['UPDATE_PASSWORD']` and rejects the initial password on subsequent login (`Invalid username or password.`), causing the 2 Mailpit self-registration integration tests to fail pending registration-flow alignment;
  - pre-existing Milestone C integration assertion mismatch (unrelated to Keycloak `26.7.5`): `web-bff` `/auth/callback` returns `303 See Other`, while `tests/integration/conftest.py:228` and `tests/integration/test_walking_skeleton.py:48` still assert `== 200` (accounting for 14/16 failures in the `T-17a` live Compose run);
  - the revocation check introspects every unattended tool call (one extra IdP round-trip);
  - the refund amount is parsed from customer-written text, contained by mandatory human approval, the `$100` unattended cap and the structured `charge_amount_cents` limit, which in production would come from an order system;
  - Jev is a hosted, closed-weight decision model reached via OpenRouter, so it is optional and every automated test uses the scripted adapter;
  - **deferred verification:** live full-stack `AT-8` Compose soak (3 consecutive runs against live Keycloak `26.7.5` + Postgres + OpenBao) and opt-in real-Jev `tests/live/test_live_decision_provider.py` (`-m live_decision`) run are still pending.
- **No restart persistence *(Milestone E)*:** Postgres runs on `tmpfs` and OpenBao in dev mode, so `docker compose down` loses tickets, audit, grants, schedules, pending approvals, in-flight runs and the `delegation-grant` Transit key. Single-service crashes are survived (DBOS resumes runs from their last step); a full stack restart is not.
- **No decision-quality controls *(Milestone F)*:** no labelled evaluation set, threshold tuning, audit sampling, shadow mode or drift monitoring yet; the confidence threshold is a config value, not a measured one.
- **Deferred User & Business Governance Capabilities:** User-facing delegation grant dashboards and instant kill-switches, immediate session/grant cutoff on employee offboarding or role downgrade (beyond the `<= 300s` JWKS stateless window), cumulative/tiered monetary approval ceilings and four-eyes enforcement, multi-tenant organization isolation, multi-agent sub-delegation chains, idempotent mutation keys, and durable WORM/GDPR audit compliance workflows.
- **Lab-Only Fixtures:** `POST /api/v1/admin/reset`, `lab-admin`, `tickets-mcp-mutable` (`/_lab/mutate-tool`), and upstream `delete_ticket` exposure are active ONLY when `config.lab_mode == true` and must remain disabled (`false`) outside local lab/CI runs.
