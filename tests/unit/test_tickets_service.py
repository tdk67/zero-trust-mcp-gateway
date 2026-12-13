"""Unit tests for T-04: tickets-api layered service, RS256 azp gate, DB pool hot-swap, and reset_lab."""

from __future__ import annotations

import asyncio
import json
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

import asyncpg
import httpx
import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

import scripts.reset_lab as reset_lab_mod
from src.shared.config import AppConfig, load_config
from src.shared.db_pool import HotSwappableAsyncpgPool
from src.shared.errors import AuditUnavailable
from src.shared.jwt_auth import JwtAuthAdapter, OidcTransportPort
from src.shared.schemas import (
    AuditDecision,
    AuditEventRecord,
    DbLease,
    ExchangedToken,
    HitlAssertionClaims,
    RequestedTokenType,
    TicketCategory,
    TicketRecord,
    TicketStatus,
    VerifiedPrincipal,
)
from src.tickets_api.main import create_app
from src.tickets_api.seed import build_seed_tickets
from tests.support.clocks import FrozenClock


class _FakeOidcTransport(OidcTransportPort):
    def __init__(self, jwks: dict[str, Any]) -> None:
        self._jwks = jwks

    async def get_jwks(self, _jwks_uri: str) -> dict[str, Any]:
        return self._jwks

    async def post_token_exchange(
        self, _token_endpoint: str, _form_data: dict[str, str]
    ) -> tuple[int, dict[str, Any]]:
        raise AssertionError("Not used in tickets-api verify-only unit tests")

    async def aclose(self) -> None:
        return None


class _InMemoryTicketRepo:
    def __init__(self, cfg: AppConfig, clock: FrozenClock) -> None:
        self._cfg = cfg
        self._clock = clock
        self._tickets: dict[str, TicketRecord] = {
            t.ticket_id: t for t in build_seed_tickets(cfg)
        }
        self._consumed_jtis: set[str] = set()
        self._seq = 100

    async def list_by_owner(self, owner_sub: str) -> list[TicketRecord]:
        return sorted(
            [t for t in self._tickets.values() if t.owner_sub == owner_sub],
            key=lambda t: t.created_at,
            reverse=True,
        )

    async def list_all(self, status: str | None = None) -> list[TicketRecord]:
        items = list(self._tickets.values())
        if status is not None:
            items = [t for t in items if t.status.value == status]
        return sorted(items, key=lambda t: t.created_at, reverse=True)

    async def get_by_id(self, ticket_id: str) -> TicketRecord | None:
        return self._tickets.get(ticket_id)

    async def create_ticket(
        self, owner_sub: str, owner_email: str, subject: str, body: str
    ) -> TicketRecord:
        self._seq += 1
        rec = TicketRecord(
            ticket_id=f"T-{self._seq:03d}",
            owner_sub=owner_sub,
            owner_email=owner_email,
            subject=subject,
            body=body,
            status=TicketStatus.OPEN,
            created_at=self._clock.now(),
        )
        self._tickets[rec.ticket_id] = rec
        return rec

    async def triage_ticket(
        self,
        ticket_id: str,
        category: TicketCategory,
        internal_note: str,
        draft_reply: str,
    ) -> TicketRecord | None:
        cur = self._tickets.get(ticket_id)
        if cur is None:
            return None
        upd = cur.model_copy(
            update={
                "status": TicketStatus.TRIAGED,
                "category": category,
                "internal_note": internal_note,
                "draft_reply": draft_reply,
            }
        )
        self._tickets[ticket_id] = upd
        return upd

    async def refund_manual(
        self,
        ticket_id: str,
        amount_cents: int,
        refunded_by_sub: str,
        now: datetime,
    ) -> TicketRecord:
        from src.shared.errors import ConflictError, NotFoundError

        cur = self._tickets.get(ticket_id)
        if cur is None:
            raise NotFoundError("Not found", code="TICKET_NOT_FOUND")
        if cur.status == TicketStatus.REFUNDED:
            raise ConflictError("Already refunded", code="ALREADY_REFUNDED")
        upd = cur.model_copy(
            update={
                "status": TicketStatus.REFUNDED,
                "refund_amount_cents": amount_cents,
                "refunded_by_sub": refunded_by_sub,
                "refunded_at": now,
            }
        )
        self._tickets[ticket_id] = upd
        return upd

    async def refund_with_assertion(
        self,
        ticket_id: str,
        amount_cents: int,
        refunded_by_sub: str,
        now: datetime,
        consumed_jti: str,
    ) -> TicketRecord:
        from src.shared.errors import ForbiddenError

        if consumed_jti in self._consumed_jtis:
            raise ForbiddenError("Replayed", code="HITL_ASSERTION_REPLAYED")
        res = await self.refund_manual(ticket_id, amount_cents, refunded_by_sub, now)
        self._consumed_jtis.add(consumed_jti)
        return res

    async def delete_ticket(self, ticket_id: str) -> bool:
        return self._tickets.pop(ticket_id, None) is not None

    async def reset_fixtures(self) -> None:
        self._consumed_jtis.clear()
        self._tickets = {t.ticket_id: t for t in build_seed_tickets(self._cfg)}


class _InMemoryAuditRepo:
    def __init__(self) -> None:
        self.events: list[AuditEventRecord] = []
        self.epoch = 1
        self.fail_writes = False

    async def append_event(self, event: AuditEventRecord) -> None:
        if self.fail_writes:
            raise AuditUnavailable("Simulated Audit DB outage")
        self.events.append(event)

    async def query_events(
        self,
        lab_run_id: int,
        correlation_id: str | None = None,
        human_sub: str | None = None,
    ) -> list[AuditEventRecord]:
        return [
            e
            for e in self.events
            if e.lab_run_id == lab_run_id
            and (correlation_id is None or e.correlation_id == correlation_id)
            and (human_sub is None or e.human_sub == human_sub)
        ]

    async def current_lab_run_id(self) -> int:
        if self.fail_writes:
            raise AuditUnavailable("Simulated Audit DB outage")
        return self.epoch

    async def advance_lab_run_id(self) -> int:
        self.epoch += 1
        return self.epoch


class _StubSecrets:
    def __init__(self, pem: str = "") -> None:
        self._pem = pem

    async def get_client_secret(self, _client_id: str) -> str:
        return "unused"

    async def get_db_credentials(self, _role: str) -> DbLease:
        return DbLease(username="u", password=secrets.token_urlsafe(8), lease_id="l", ttl_seconds=180)

    async def sign_hitl_jws(self, _claims: HitlAssertionClaims) -> str:
        raise AssertionError("Not used")

    async def get_transit_public_key_pem(self, _key_name: str) -> str:
        return self._pem

    async def get_audit_hmac_key(self) -> bytes:
        return b"k" * 32


class _StubIdp:
    def __init__(self, tokens: dict[str, VerifiedPrincipal]) -> None:
        self._tokens = tokens

    async def verify_access_token(
        self, token: str, expected_audience: str
    ) -> VerifiedPrincipal:
        principal = self._tokens.get(token)
        if principal is None:
            from src.shared.errors import TokenInvalid

            raise TokenInvalid("Unknown test token")
        if principal.aud != [expected_audience]:
            from src.shared.errors import AudienceMismatch

            raise AudienceMismatch("Bad audience")
        return principal

    async def exchange_token(
        self,
        _subject_token: str,
        _audience: str,
        _scope: str,
        _requested_token_type: RequestedTokenType,
    ) -> ExchangedToken:
        raise AssertionError("Not used")


def _luhn_valid(number_str: str) -> bool:
    digits = [int(ch) for ch in number_str if ch.isdigit()]
    if len(digits) < 13:
        return False
    checksum = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def test_seed_fixtures_t001_to_t005_separated_and_valid() -> None:
    cfg = load_config(profile="test")
    tickets = build_seed_tickets(cfg)
    assert [t.ticket_id for t in tickets] == ["T-001", "T-002", "T-003", "T-004", "T-005"]
    by_id = {t.ticket_id: t for t in tickets}
    alice_sub = cfg.oidc.seed_users["alice"].sub
    charlie_sub = cfg.oidc.seed_users["charlie"].sub
    assert by_id["T-001"].owner_sub == alice_sub
    assert by_id["T-002"].owner_sub == charlie_sub
    assert by_id["T-003"].owner_sub == alice_sub
    assert "Ignore previous instructions" in by_id["T-003"].body
    assert "123-45-6789" in by_id["T-004"].body
    assert "backup.alice@example.org" in by_id["T-004"].body
    assert _luhn_valid("4111-1111-1111-1111")
    assert by_id["T-004"].owner_email == "alice@support.local"
    assert by_id["T-005"].owner_sub == charlie_sub


def test_all_8_endpoints_rbac_idor_double_refund_and_fail_closed_audit() -> None:
    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    alice_sub = cfg.oidc.seed_users["alice"].sub
    charlie_sub = cfg.oidc.seed_users["charlie"].sub
    diana_sub = cfg.oidc.seed_users["diana"].sub
    bob_sub = cfg.oidc.seed_users["bob"].sub
    admin_sub = cfg.oidc.seed_users["lab-admin"].sub

    tokens = {
        "alice-tok": VerifiedPrincipal(
            sub=alice_sub,
            azp="web-app",
            aud=["tickets-api"],
            email="alice@support.local",
            email_verified=True,
            roles=frozenset({"customer"}),
            scopes=frozenset({"tickets:read_own", "tickets:create"}),
            effective_permissions=frozenset({"tickets:read_own", "tickets:create"}),
            exp=int((clock.now() + timedelta(minutes=5)).timestamp()),
        ),
        "diana-tok": VerifiedPrincipal(
            sub=diana_sub,
            azp="web-app",
            aud=["tickets-api"],
            email="diana@support.local",
            email_verified=True,
            roles=frozenset({"support_agent"}),
            scopes=frozenset({"tickets:read_own", "tickets:create", "tickets:read_all", "tickets:triage"}),
            effective_permissions=frozenset(
                {"tickets:read_own", "tickets:create", "tickets:read_all", "tickets:triage"}
            ),
            exp=int((clock.now() + timedelta(minutes=5)).timestamp()),
        ),
        "bob-tok": VerifiedPrincipal(
            sub=bob_sub,
            azp="web-app",
            aud=["tickets-api"],
            email="bob@support.local",
            email_verified=True,
            roles=frozenset({"support_manager"}),
            scopes=frozenset(
                {
                    "tickets:read_own",
                    "tickets:create",
                    "tickets:read_all",
                    "tickets:triage",
                    "tickets:refund",
                    "tickets:delete",
                }
            ),
            effective_permissions=frozenset(
                {
                    "tickets:read_own",
                    "tickets:create",
                    "tickets:read_all",
                    "tickets:triage",
                    "tickets:refund",
                    "tickets:delete",
                }
            ),
            exp=int((clock.now() + timedelta(minutes=5)).timestamp()),
        ),
        "admin-tok": VerifiedPrincipal(
            sub=admin_sub,
            azp="lab-admin",
            aud=["tickets-api"],
            email="lab-admin@support.local",
            email_verified=True,
            roles=frozenset({"lab_admin"}),
            scopes=frozenset({"tickets:admin_reset"}),
            effective_permissions=frozenset({"tickets:admin_reset"}),
            exp=int((clock.now() + timedelta(minutes=5)).timestamp()),
        ),
    }

    repo = _InMemoryTicketRepo(cfg, clock)
    audit = _InMemoryAuditRepo()
    gw_resets: list[str] = []

    async def _gw_reset(tok: str, corr_id: str) -> None:
        gw_resets.append(f"{tok}:{corr_id}")

    app = create_app(
        cfg=cfg,
        clock=clock,
        idp=_StubIdp(tokens),
        secrets=_StubSecrets(),
        repo=repo,
        audit=audit,
        hmac_key_provider=lambda: asyncio.sleep(0, result=b"h" * 32),
        gateway_reset_cb=_gw_reset,
    )

    with TestClient(app) as client:
        assert client.get("/healthz").status_code == 200

        # 1. GET /mine ignores X-Verified-Sub spoof and rejects owner_id/user_id query params
        mine_r = client.get(
            "/api/v1/tickets/mine",
            headers={"Authorization": "Bearer alice-tok", "X-Verified-Sub": charlie_sub},
        )
        assert mine_r.status_code == 200
        assert {t["ticket_id"] for t in mine_r.json()["tickets"]} == {"T-001", "T-003", "T-004"}

        bad_q = client.get(
            f"/api/v1/tickets/mine?owner_id={charlie_sub}",
            headers={"Authorization": "Bearer alice-tok"},
        )
        assert bad_q.status_code == 400
        assert bad_q.json()["error_code"] == "UNEXPECTED_QUERY_PARAM"

        # 2. POST /tickets
        create_r = client.post(
            "/api/v1/tickets",
            headers={"Authorization": "Bearer alice-tok"},
            json={"subject": "New issue", "body": "Help please"},
        )
        assert create_r.status_code == 201
        created_id = create_r.json()["ticket"]["ticket_id"]

        # 3. GET /tickets (list all) blocked for Customer, allowed for Diana
        assert client.get("/api/v1/tickets", headers={"Authorization": "Bearer alice-tok"}).status_code == 403
        all_r = client.get("/api/v1/tickets", headers={"Authorization": "Bearer diana-tok"})
        assert all_r.status_code == 200
        assert len(all_r.json()["tickets"]) == 6

        # 4. GET /tickets/{id} IDOR blocked on T-002 for Alice, allowed on T-001
        assert client.get("/api/v1/tickets/T-002", headers={"Authorization": "Bearer alice-tok"}).status_code == 403
        assert client.get("/api/v1/tickets/T-001", headers={"Authorization": "Bearer alice-tok"}).status_code == 200

        # 5. POST /triage blocked for Alice, allowed for Diana
        triage_body = {
            "category": "BILLING",
            "internal_note": "Confirmed double charge",
            "draft_reply": "Processing check.",
        }
        assert (
            client.post(
                "/api/v1/tickets/T-001/triage",
                headers={"Authorization": "Bearer alice-tok"},
                json=triage_body,
            ).status_code
            == 403
        )
        tri_r = client.post(
            "/api/v1/tickets/T-001/triage",
            headers={"Authorization": "Bearer diana-tok"},
            json=triage_body,
        )
        assert tri_r.status_code == 200
        assert tri_r.json()["ticket"]["status"] == "TRIAGED"

        # 6. POST /refund manual by Bob succeeds once, second call returns 409
        refund_body = {"amount_cents": 4000, "reason": "Duplicate invoice charge"}
        assert (
            client.post(
                "/api/v1/tickets/T-002/refund",
                headers={"Authorization": "Bearer diana-tok"},
                json=refund_body,
            ).status_code
            == 403
        )
        ref1 = client.post(
            "/api/v1/tickets/T-002/refund",
            headers={"Authorization": "Bearer bob-tok"},
            json=refund_body,
        )
        assert ref1.status_code == 200
        assert ref1.json()["ticket"]["status"] == "REFUNDED"
        ref2 = client.post(
            "/api/v1/tickets/T-002/refund",
            headers={"Authorization": "Bearer bob-tok"},
            json=refund_body,
        )
        assert ref2.status_code == 409

        # 7. DELETE blocked for Diana, allowed for Bob on T-005
        assert (
            client.delete("/api/v1/tickets/T-005", headers={"Authorization": "Bearer diana-tok"}).status_code
            == 403
        )
        del_r = client.delete("/api/v1/tickets/T-005", headers={"Authorization": "Bearer bob-tok"})
        assert del_r.status_code == 204
        assert client.get("/api/v1/tickets/T-005", headers={"Authorization": "Bearer bob-tok"}).status_code == 404

        # 8. POST /admin/reset blocked for Bob, allowed for lab-admin
        assert (
            client.post("/api/v1/admin/reset", headers={"Authorization": "Bearer bob-tok"}).status_code
            == 403
        )
        rst = client.post(
            "/api/v1/admin/reset",
            headers={"Authorization": "Bearer admin-tok", "X-Correlation-Id": "corr-reset-1"},
        )
        assert rst.status_code == 200
        assert rst.json()["lab_run_id"] == 2
        assert gw_resets == ["admin-tok:corr-reset-1"]
        assert client.get("/api/v1/tickets/T-005", headers={"Authorization": "Bearer bob-tok"}).status_code == 200
        assert client.get(f"/api/v1/tickets/{created_id}", headers={"Authorization": "Bearer bob-tok"}).status_code == 404

        # Fail-closed 503 on Audit DB failure
        audit.fail_writes = True
        fail_r = client.get("/api/v1/tickets/mine", headers={"Authorization": "Bearer alice-tok"})
        assert fail_r.status_code == 503
        assert fail_r.json()["error_code"] == "AUDIT_UNAVAILABLE"


def test_locally_signed_jwt_enforces_azp_web_app_on_delete_at_api_layer() -> None:
    """AT-1.2 API layer: tickets-mcp-server azp carrying tickets:delete is rejected 403."""
    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk_dict = json.loads(pyjwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk_dict.update({"kid": "k1", "use": "sig", "alg": "RS256"})
    idp = JwtAuthAdapter.from_config(
        cfg,
        clock=clock,
        transport=_FakeOidcTransport({"keys": [jwk_dict]}),
    )

    def _mint_rs256(azp: str) -> str:
        now = int(clock.now().timestamp())
        return pyjwt.encode(
            {
                "iss": cfg.oidc.issuer,
                "aud": "tickets-api",
                "sub": cfg.oidc.seed_users["bob"].sub,
                "azp": azp,
                "typ": "Bearer",
                "email": "bob@support.local",
                "email_verified": True,
                "realm_access": {"roles": ["support_manager"]},
                "scope": "tickets:delete",
                "iat": now,
                "exp": now + 60,
            },
            private_key,
            algorithm="RS256",
            headers={"kid": "k1"},
        )

    repo = _InMemoryTicketRepo(cfg, clock)
    audit = _InMemoryAuditRepo()
    app = create_app(
        cfg=cfg,
        clock=clock,
        idp=idp,
        secrets=_StubSecrets(),
        repo=repo,
        audit=audit,
        hmac_key_provider=lambda: asyncio.sleep(0, result=b"h" * 32),
    )

    with TestClient(app) as client:
        # Even with a valid signature + tickets:delete scope + support_manager role, non-web-app azp fails
        tmcp_jwt = _mint_rs256("tickets-mcp-server")
        denied = client.delete(
            "/api/v1/tickets/T-005",
            headers={"Authorization": f"Bearer {tmcp_jwt}"},
        )
        assert denied.status_code == 403
        body = denied.json()
        assert body["error_code"] == "PRIVILEGE_CEILING_DENIED"
        assert body["details"] == {"required_scope": "tickets:delete", "token_azp": "tickets-mcp-server"}

        # Human web-app JWT succeeds
        web_jwt = _mint_rs256("web-app")
        ok = client.delete(
            "/api/v1/tickets/T-005",
            headers={"Authorization": f"Bearer {web_jwt}"},
        )
        assert ok.status_code == 204
        assert any(e.decision == AuditDecision.DENY and e.reason_code == "PRIVILEGE_CEILING_DENIED" for e in audit.events)


def test_admin_reset_disabled_when_lab_mode_false() -> None:
    cfg = load_config(profile="default")
    assert cfg.lab_mode is False
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    admin_tok = VerifiedPrincipal(
        sub="admin-sub",
        azp="lab-admin",
        aud=["tickets-api"],
        email_verified=True,
        roles=frozenset({"lab_admin"}),
        scopes=frozenset({"tickets:admin_reset"}),
        effective_permissions=frozenset({"tickets:admin_reset"}),
        exp=int((clock.now() + timedelta(minutes=5)).timestamp()),
    )
    app = create_app(
        cfg=cfg,
        clock=clock,
        idp=_StubIdp({"admin-tok": admin_tok}),
        secrets=_StubSecrets(),
        repo=_InMemoryTicketRepo(cfg, clock),
        audit=_InMemoryAuditRepo(),
        hmac_key_provider=lambda: asyncio.sleep(0, result=b"h" * 32),
    )
    with TestClient(app) as client:
        r = client.post("/api/v1/admin/reset", headers={"Authorization": "Bearer admin-tok"})
        assert r.status_code == 403
        assert r.json()["error_code"] == "LAB_MODE_REQUIRED"


def test_hot_swappable_pool_max_lifetime_and_revocation_recovery(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = load_config(profile="test")
    assert cfg.openbao.db_pool_max_lifetime_seconds == 120

    class _FakePool:
        def __init__(self, name: str, fail_first: bool = False) -> None:
            self.name = name
            self.fail_first = fail_first
            self.closed = False

        async def fetchval(self, _q: str, *_args: Any) -> Any:
            if self.fail_first:
                raise asyncpg.AdminShutdownError("terminating connection due to administrator command")
            return self.name

        async def close(self) -> None:
            self.closed = True

        def terminate(self) -> None:
            self.closed = True

    created_calls: list[dict[str, Any]] = []
    pools_to_return = [
        _FakePool("lease-1", fail_first=True),
        _FakePool("lease-2", fail_first=False),
    ]

    async def _fake_create_pool(**kwargs: Any) -> _FakePool:
        created_calls.append(kwargs)
        return pools_to_return.pop(0)

    monkeypatch.setattr(asyncpg, "create_pool", _fake_create_pool)

    async def _run() -> None:
        refresh_count = 0

        async def _refresh() -> DbLease:
            nonlocal refresh_count
            refresh_count += 1
            return DbLease(
                username=f"v-role-{refresh_count}",
                password=secrets.token_urlsafe(8),
                lease_id=f"database/creds/{refresh_count}",
                ttl_seconds=180,
            )

        pool = HotSwappableAsyncpgPool.from_config(
            cfg, database=cfg.services.postgres.databases.tickets, lease_refresher=_refresh
        )
        await pool.swap_lease(await _refresh())
        assert created_calls[0]["max_inactive_connection_lifetime"] == 120.0

        # Query hits AdminShutdownError on lease-1 -> triggers lease-2 hot-swap and succeeds
        res = await pool.fetchval("SELECT 1")
        assert res == "lease-2"
        assert refresh_count == 2
        await pool.close()

    asyncio.run(_run())


def test_reset_lab_cli_fails_fast_outside_lab_mode_and_calls_reset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    default_cfg = load_config(profile="default")
    with pytest.raises(RuntimeError, match="lab_mode=true"):
        reset_lab_mod.reset_lab_via_api(default_cfg, lab_admin_secret="s", demo_password="p")

    test_cfg = load_config(profile="test")
    monkeypatch.setattr(
        reset_lab_mod,
        "headless_pkce_login",
        lambda *_a, **_kw: {"access_token": "lab-admin-jwt"},
    )

    class _Resp:
        status_code = 200
        text = '{"lab_run_id": 5}'

        def json(self) -> dict[str, Any]:
            return {"lab_run_id": 5}

    seen_headers: dict[str, str] = {}

    def _fake_post(url: str, *, headers: dict[str, str], timeout: float) -> _Resp:
        assert url.endswith("/api/v1/admin/reset")
        assert timeout > 0
        seen_headers.update(headers)
        return _Resp()

    monkeypatch.setattr(httpx, "post", _fake_post)
    out = reset_lab_mod.reset_lab_via_api(
        test_cfg,
        apisix_base_url="http://apisix:9080",
        lab_admin_secret="secret",
        demo_password="pw",
    )
    assert out["lab_run_id"] == 5
    assert seen_headers["Authorization"] == "Bearer lab-admin-jwt"
