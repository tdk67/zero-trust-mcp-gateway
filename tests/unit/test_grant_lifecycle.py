"""Unit tests for T-18d: agent-scheduler grant lifecycle (DESIGN §10.4, §10.5, ADR-10)."""

from __future__ import annotations

import asyncio
import base64
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient

from src.agent_scheduler.crypto import InMemoryGrantCipher, OpenBaoGrantCipher
from src.agent_scheduler.db import DynamicDbCredentialProvider
from src.agent_scheduler.grant_service import GrantService
from src.agent_scheduler.main import SchedulerDeps, create_app
from src.agent_scheduler.oidc_client import (
    GrantRefreshFailedError,
    KeycloakOfflineOidcClient,
    TokenExchangeResult,
)
from src.agent_scheduler.repository import (
    GrantStatus,
    InMemoryGrantRepository,
)
from src.shared.config import load_config
from src.shared.errors import (
    BadRequestError,
    ConflictError,
    ForbiddenError,
    IdpUnavailable,
    TokenInvalid,
)
from src.shared.schemas import DbLease, VerifiedPrincipal


class _FakeClock:
    def __init__(self, start: datetime) -> None:
        self._now = start

    def now(self) -> datetime:
        return self._now

    def advance(self, seconds: int) -> None:
        self._now += timedelta(seconds=seconds)


def _make_jwt(payload: dict[str, Any]) -> str:
    header = base64.urlsafe_b64encode(
        json.dumps({"alg": "RS256", "typ": "JWT"}).encode("utf-8")
    ).rstrip(b"=").decode("ascii")
    body = base64.urlsafe_b64encode(
        json.dumps(payload).encode("utf-8")
    ).rstrip(b"=").decode("ascii")
    return f"{header}.{body}.fakesig"


def _principal(
    sub: str = "agent-1",
    roles: frozenset[str] = frozenset({"support_agent"}),
    azp: str = "web-app",
    aud: list[str] | None = None,
    permissions: frozenset[str] = frozenset({"grants:manage"}),
) -> VerifiedPrincipal:
    return VerifiedPrincipal(
        sub=sub,
        azp=azp,
        aud=aud if aud is not None else ["agent-scheduler-api"],
        sid="sess-1",
        email=f"{sub}@support.local",
        email_verified=True,
        roles=roles,
        scopes=frozenset({"openid", *permissions}),
        effective_permissions=permissions,
        exp=int((datetime.now(UTC) + timedelta(minutes=10)).timestamp()),
    )


class _FakeOidcClient:
    def __init__(self) -> None:
        self.exchange_calls: list[tuple[str, str, str]] = []
        self.refresh_calls: list[str] = []
        self.audience_exchange_calls: list[tuple[str, str, tuple[str, ...]]] = []
        self.revoked_tokens: list[str] = []
        self.next_exchange: TokenExchangeResult | Exception | None = None
        self.next_refresh: TokenExchangeResult | Exception | None = None
        self.next_token_exchange: TokenExchangeResult | Exception | None = None
        self.revoke_error: Exception | None = None

    async def exchange_authorization_code(
        self, code: str, code_verifier: str, redirect_uri: str
    ) -> TokenExchangeResult:
        self.exchange_calls.append((code, code_verifier, redirect_uri))
        if isinstance(self.next_exchange, Exception):
            raise self.next_exchange
        assert self.next_exchange is not None
        return self.next_exchange

    async def refresh_offline_token(self, refresh_token: str) -> TokenExchangeResult:
        self.refresh_calls.append(refresh_token)
        if isinstance(self.next_refresh, Exception):
            raise self.next_refresh
        assert self.next_refresh is not None
        return self.next_refresh

    async def exchange_token_for_audience(
        self,
        subject_token: str,
        *,
        audience: str,
        scopes: tuple[str, ...],
    ) -> TokenExchangeResult:
        self.audience_exchange_calls.append((subject_token, audience, scopes))
        if isinstance(self.next_token_exchange, Exception):
            raise self.next_token_exchange
        if self.next_token_exchange is not None:
            return self.next_token_exchange
        return TokenExchangeResult(
            access_token=subject_token,
            refresh_token=None,
            expires_in=300,
            scope=" ".join(scopes),
        )

    async def revoke_token(self, token: str) -> None:
        self.revoked_tokens.append(token)
        if self.revoke_error is not None:
            raise self.revoke_error


class _FakeBaoTransport:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict[str, Any] | None]] = []

    async def request(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any] | None]:
        self.calls.append((method, path, json_body))
        assert token == "bao-tok"
        if path.endswith("/encrypt/delegation-grant"):
            assert json_body is not None
            return 200, {"data": {"ciphertext": f"vault:v1:{json_body['plaintext']}"}}
        if path.endswith("/decrypt/delegation-grant"):
            assert json_body is not None
            ct: str = json_body["ciphertext"]
            return 200, {"data": {"plaintext": ct.removeprefix("vault:v1:")}}
        return 404, None

    async def aclose(self) -> None:
        pass


async def _stub_internal_key() -> bytes:
    return b"test-grant-lifecycle-internal-key"


class _StubOpenBao:
    def __init__(self) -> None:
        self._transit = "transit"
        self._transport = _FakeBaoTransport()
        self.healthy = True

    async def ensure_token(self) -> str:
        return "bao-tok"


class _FakeAuthAdapter:
    def __init__(self, principals_by_token: dict[str, VerifiedPrincipal]) -> None:
        self._principals = principals_by_token

    async def verify_access_token(
        self, token: str, expected_audience: str
    ) -> VerifiedPrincipal:
        principal = self._principals.get(token)
        if principal is None:
            raise TokenInvalid("Unknown test token")
        if principal.aud != [expected_audience]:
            raise ForbiddenError("Audience mismatch")
        return principal

    async def aclose(self) -> None:
        pass


class _FakeDbosRuntime:
    def __init__(self, _cfg: dict[str, Any]) -> None:
        self.launched = False
        self.destroyed = False

    def launch(self) -> None:
        self.launched = True

    def destroy(self) -> None:
        self.destroyed = True


def _build_service(
    *,
    active_runs: dict[str, list[str]] | None = None,
    cancelled_runs: list[str] | None = None,
) -> tuple[GrantService, InMemoryGrantRepository, InMemoryGrantCipher, _FakeOidcClient, _FakeClock]:
    cfg = load_config(profile="test")
    repo = InMemoryGrantRepository()
    cipher = InMemoryGrantCipher()
    oidc = _FakeOidcClient()
    clock = _FakeClock(datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC))
    async def _find_active(gid: str) -> list[str]:
        return list((active_runs or {}).get(gid, []))

    async def _cancel(rid: str) -> None:
        if cancelled_runs is not None:
            cancelled_runs.append(rid)

    service = GrantService(
        cfg=cfg,
        repository=repo,
        cipher=cipher,
        oidc_client=oidc,
        clock=clock,
        active_run_finder=_find_active,
        workflow_canceller=_cancel,
    )
    return service, repo, cipher, oidc, clock


def _offline_exchange_result(
    *,
    sub: str = "agent-1",
    sid: str = "offline-sid-1",
    typ: str = "Offline",
    scope: str = "openid offline_access aud-mcp-gateway tickets:read_own tickets:read_all tickets:triage",
    refresh_raw: str | None = None,
    expires_in: int = 300,
) -> TokenExchangeResult:
    return TokenExchangeResult(
        access_token=_make_jwt({"sub": sub, "sid": sid, "typ": "Bearer"}),
        refresh_token=refresh_raw or _make_jwt({"sub": sub, "sid": sid, "typ": typ}),
        expires_in=expires_in,
        scope=scope,
    )


class TestGrantCryptoAdapters:
    def test_in_memory_cipher_round_trip(self) -> None:
        async def _run() -> None:
            cipher = InMemoryGrantCipher()
            ct = await cipher.encrypt("secret-verifier")
            assert ct.startswith("vault:v1:")
            assert "secret-verifier" not in ct
            assert await cipher.decrypt(ct) == "secret-verifier"

        asyncio.run(_run())

    def test_openbao_grant_cipher_uses_delegation_key(self) -> None:
        async def _run() -> None:
            bao = _StubOpenBao()
            cipher = OpenBaoGrantCipher(bao, key_name="delegation-grant")  # type: ignore[arg-type]
            ct = await cipher.encrypt("offline-refresh-sample")
            assert ct.startswith("vault:v1:")
            assert await cipher.decrypt(ct) == "offline-refresh-sample"
            assert bao._transport.calls[0][1] == "transit/encrypt/delegation-grant"
            assert bao._transport.calls[1][1] == "transit/decrypt/delegation-grant"

        asyncio.run(_run())


class TestKeycloakOfflineOidcClient:
    def test_exchange_refresh_and_revoke_http_contracts(self) -> None:
        async def _run() -> None:
            seen: list[tuple[str, dict[str, str]]] = []

            def _handler(request: httpx.Request) -> httpx.Response:
                form = {
                    k: v[0]
                    for k, v in parse_qs(request.content.decode("utf-8")).items()
                }
                seen.append((str(request.url), form))
                if request.url.path.endswith("/revoke"):
                    return httpx.Response(200)
                if form["grant_type"] == "authorization_code":
                    return httpx.Response(
                        200,
                        json={
                            "access_token": "acc-1",
                            "refresh_token": "ref-1",
                            "expires_in": 60,
                            "scope": "openid offline_access",
                        },
                    )
                if form["refresh_token"] == "revoked-ref":
                    return httpx.Response(400, json={"error": "invalid_grant"})
                return httpx.Response(
                    200,
                    json={
                        "access_token": "acc-2",
                        "refresh_token": "ref-2",
                        "expires_in": 60,
                        "scope": "openid offline_access",
                    },
                )

            async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as http_client:
                client = KeycloakOfflineOidcClient(
                    token_endpoint="http://kc/realms/demo/protocol/openid-connect/token",
                    revocation_endpoint="http://kc/realms/demo/protocol/openid-connect/revoke",
                    client_id="agent-scheduler",
                    client_secret="client-placeholder",
                    timeout_seconds=5.0,
                    client=http_client,
                )
                ex = await client.exchange_authorization_code("c1", "v1", "http://app/cb")
                assert ex.access_token == "acc-1"
                assert ex.refresh_token == "ref-1"

                rf = await client.refresh_offline_token("ref-1")
                assert rf.access_token == "acc-2"
                assert rf.refresh_token == "ref-2"

                with pytest.raises(GrantRefreshFailedError):
                    await client.refresh_offline_token("revoked-ref")

                await client.revoke_token("ref-2")
                assert seen[-1][0].endswith("/revoke")
                assert seen[-1][1]["token"] == "ref-2"
                assert seen[-1][1]["token_type_hint"] == "refresh_token"

        asyncio.run(_run())


class TestGrantServiceLifecycle:
    def test_create_and_complete_consent_happy_path(self) -> None:
        async def _run() -> None:
            service, repo, cipher, oidc, _clock = _build_service()
            created = await service.create_grant(
                principal=_principal(sub="diana", roles=frozenset({"support_agent"})),
                action="triage_new_open_tickets",
                lifetime_seconds=300,
                redirect_uri="http://localhost:3000/grants/callback",
            )
            assert created.status == GrantStatus.PENDING_CONSENT
            qs = parse_qs(urlparse(created.authorize_url).query)
            assert qs["client_id"] == ["agent-scheduler"]
            assert qs["response_type"] == ["code"]
            assert qs["prompt"] == ["consent"]
            assert qs["code_challenge_method"] == ["S256"]
            assert qs["state"] == [created.state]
            requested_scopes = set(qs["scope"][0].split())
            assert {"openid", "offline_access", "aud-mcp-gateway", "tickets:triage"} <= requested_scopes

            pending = await repo.get_by_id(created.grant_id)
            assert pending is not None
            assert pending.pkce_verifier_ciphertext is not None
            assert pending.pkce_verifier_ciphertext.startswith("vault:v1:")
            raw_verifier = await cipher.decrypt(pending.pkce_verifier_ciphertext)

            oidc.next_exchange = _offline_exchange_result(sub="diana", sid="sid-xyz")
            active = await service.complete_consent(
                code="auth-code-1",
                state=created.state,
                redirect_uri="http://localhost:3000/grants/callback",
            )
            assert oidc.exchange_calls == [
                ("auth-code-1", raw_verifier, "http://localhost:3000/grants/callback")
            ]
            assert active.status == GrantStatus.ACTIVE
            assert active.offline_sid == "sid-xyz"
            assert active.consent_state is None
            assert active.pkce_verifier_ciphertext is None
            assert active.refresh_token_ciphertext is not None
            assert active.refresh_token_ciphertext.startswith("vault:v1:")

            public = active.to_public_dict()
            assert "refresh_token_ciphertext" not in public
            assert "pkce_verifier_ciphertext" not in public
            assert "consent_state" not in public

        asyncio.run(_run())

    def test_rejects_customer_wrong_role_unknown_action_and_bad_lifetime(self) -> None:
        async def _run() -> None:
            service, *_ = _build_service()

            with pytest.raises(ForbiddenError):
                await service.create_grant(
                    principal=_principal(sub="alice", roles=frozenset({"customer"})),
                    action="triage_new_open_tickets",
                    lifetime_seconds=120,
                    redirect_uri="http://localhost:3000/cb",
                )

            with pytest.raises(ForbiddenError):
                await service.create_grant(
                    principal=_principal(sub="diana", roles=frozenset({"support_agent"})),
                    action="propose_billing_refunds",
                    lifetime_seconds=120,
                    redirect_uri="http://localhost:3000/cb",
                )

            with pytest.raises(BadRequestError):
                await service.create_grant(
                    principal=_principal(),
                    action="nonexistent_action",
                    lifetime_seconds=120,
                    redirect_uri="http://localhost:3000/cb",
                )

            with pytest.raises(BadRequestError):
                await service.create_grant(
                    principal=_principal(),
                    action="triage_new_open_tickets",
                    lifetime_seconds=999999,
                    redirect_uri="http://localhost:3000/cb",
                )

        asyncio.run(_run())

    def test_complete_consent_enforces_offline_typ_sub_scopes_and_single_active(self) -> None:
        async def _run() -> None:
            service, repo, _cipher, oidc, clock = _build_service()
            p = _principal(sub="diana", roles=frozenset({"support_agent"}))

            c1 = await service.create_grant(
                principal=p,
                action="triage_new_open_tickets",
                lifetime_seconds=300,
                redirect_uri="http://localhost:3000/cb",
            )
            oidc.next_exchange = _offline_exchange_result(sub="diana", typ="Refresh")
            with pytest.raises(TokenInvalid, match="Offline"):
                await service.complete_consent(code="c", state=c1.state, redirect_uri="http://localhost:3000/cb")

            oidc.next_exchange = _offline_exchange_result(sub="someone-else")
            with pytest.raises(ForbiddenError, match="subject"):
                await service.complete_consent(code="c", state=c1.state, redirect_uri="http://localhost:3000/cb")

            oidc.next_exchange = _offline_exchange_result(
                sub="diana",
                scope="openid offline_access aud-mcp-gateway tickets:read_own tickets:read_all tickets:triage tickets:refund",
            )
            with pytest.raises(ForbiddenError, match="exceed"):
                await service.complete_consent(code="c", state=c1.state, redirect_uri="http://localhost:3000/cb")

            oidc.next_exchange = _offline_exchange_result(
                sub="diana",
                scope="openid offline_access aud-mcp-gateway tickets:read_own",
            )
            with pytest.raises(ForbiddenError, match="missing"):
                await service.complete_consent(code="c", state=c1.state, redirect_uri="http://localhost:3000/cb")

            # Activate first grant cleanly.
            oidc.next_exchange = _offline_exchange_result(sub="diana")
            await service.complete_consent(code="c", state=c1.state, redirect_uri="http://localhost:3000/cb")

            # Second active grant for same (owner_sub, action) fails with ConflictError.
            c2 = await service.create_grant(
                principal=p,
                action="triage_new_open_tickets",
                lifetime_seconds=300,
                redirect_uri="http://localhost:3000/cb",
            )
            oidc.next_exchange = _offline_exchange_result(sub="diana", sid="sid-2")
            with pytest.raises(ConflictError):
                await service.complete_consent(code="c2", state=c2.state, redirect_uri="http://localhost:3000/cb")

            # Expired pending grant transitions to EXPIRED.
            c3 = await service.create_grant(
                principal=p,
                action="triage_new_open_tickets",
                lifetime_seconds=10,
                redirect_uri="http://localhost:3000/cb",
            )
            clock.advance(11)
            with pytest.raises(BadRequestError, match="expired"):
                await service.complete_consent(code="c3", state=c3.state, redirect_uri="http://localhost:3000/cb")
            g3 = await repo.get_by_id(c3.grant_id)
            assert g3 is not None and g3.status == GrantStatus.EXPIRED

        asyncio.run(_run())

    def test_refresh_rotation_invalidation_and_expiry(self) -> None:
        async def _run() -> None:
            service, repo, cipher, oidc, clock = _build_service()
            p = _principal(sub="diana", roles=frozenset({"support_agent"}))
            c = await service.create_grant(
                principal=p,
                action="triage_new_open_tickets",
                lifetime_seconds=100,
                redirect_uri="http://localhost:3000/cb",
            )
            initial_rt = _make_jwt({"sub": "diana", "sid": "sid-rot", "typ": "Offline", "jti": "1"})
            oidc.next_exchange = _offline_exchange_result(sub="diana", sid="sid-rot", refresh_raw=initial_rt)
            await service.complete_consent(code="c", state=c.state, redirect_uri="http://localhost:3000/cb")

            rotated_rt = _make_jwt({"sub": "diana", "sid": "sid-rot", "typ": "Offline", "jti": "2"})
            oidc.next_refresh = TokenExchangeResult(
                access_token=_make_jwt({"sub": "diana", "sid": "sid-rot"}),
                refresh_token=rotated_rt,
                expires_in=60,
                scope="openid offline_access",
            )
            tok = await service.refresh_grant_token(c.grant_id)
            assert tok.offline_sid == "sid-rot"
            stored = await repo.get_by_id(c.grant_id)
            assert stored is not None and stored.refresh_token_ciphertext is not None
            assert await cipher.decrypt(stored.refresh_token_ciphertext) == rotated_rt

            # invalid_grant marks grant INVALIDATED.
            oidc.next_refresh = GrantRefreshFailedError("invalid_grant")
            with pytest.raises(GrantRefreshFailedError):
                await service.refresh_grant_token(c.grant_id)
            invalidated = await repo.get_by_id(c.grant_id)
            assert invalidated is not None and invalidated.status == GrantStatus.INVALIDATED

            # Expiry check marks grant EXPIRED.
            c_exp = await service.create_grant(
                principal=p,
                action="triage_new_open_tickets",
                lifetime_seconds=30,
                redirect_uri="http://localhost:3000/cb",
            )
            oidc.next_exchange = _offline_exchange_result(sub="diana", sid="sid-exp")
            await service.complete_consent(code="c2", state=c_exp.state, redirect_uri="http://localhost:3000/cb")
            clock.advance(31)
            with pytest.raises(GrantRefreshFailedError, match="expired"):
                await service.refresh_grant_token(c_exp.grant_id)
            expired = await repo.get_by_id(c_exp.grant_id)
            assert expired is not None and expired.status == GrantStatus.EXPIRED

        asyncio.run(_run())

    def test_revoke_cancels_runs_is_idempotent_and_handles_idp_error(self) -> None:
        async def _run() -> None:
            cancelled: list[str] = []
            active_runs: dict[str, list[str]] = {}
            service, repo, _cipher, oidc, _clock = _build_service(
                active_runs=active_runs,
                cancelled_runs=cancelled,
            )
            p = _principal(sub="diana", roles=frozenset({"support_agent"}))
            c = await service.create_grant(
                principal=p,
                action="triage_new_open_tickets",
                lifetime_seconds=300,
                redirect_uri="http://localhost:3000/cb",
            )
            oidc.next_exchange = _offline_exchange_result(sub="diana", sid="sid-rev")
            await service.complete_consent(code="c", state=c.state, redirect_uri="http://localhost:3000/cb")
            active_runs[c.grant_id] = ["run-1", "run-2"]
            oidc.revoke_error = IdpUnavailable("Keycloak unreachable")

            with pytest.raises(ForbiddenError):
                await service.revoke_grant(c.grant_id, actor_sub="other-user", is_admin=False)

            revoked = await service.revoke_grant(c.grant_id, actor_sub="diana", is_admin=False)
            assert revoked.status == GrantStatus.REVOKED
            assert cancelled == ["run-1", "run-2"]
            assert len(oidc.revoked_tokens) == 1

            # Idempotent second call.
            again = await service.revoke_grant(c.grant_id, actor_sub="diana", is_admin=False)
            assert again.status == GrantStatus.REVOKED
            assert len(oidc.revoked_tokens) == 1

            # Repository still holds REVOKED.
            assert await repo.get_by_id(c.grant_id) == replace(revoked)

        asyncio.run(_run())


class TestGrantRoutes:
    def test_full_http_grant_lifecycle_and_auth_guards(self) -> None:
        cfg = load_config(profile="test")
        repo = InMemoryGrantRepository()
        cipher = InMemoryGrantCipher()
        oidc = _FakeOidcClient()
        oidc.next_exchange = _offline_exchange_result(sub="diana", sid="sid-http")

        principals = {
            "tok-diana": _principal(sub="diana", roles=frozenset({"support_agent"})),
            "tok-other": _principal(sub="bob", roles=frozenset({"support_manager"})),
            "tok-admin": _principal(sub="lab-admin", roles=frozenset({"lab_admin"})),
            "tok-wrong-azp": _principal(sub="diana", azp="ai-agent"),
            "tok-no-scope": _principal(sub="diana", permissions=frozenset()),
            "tok-wrong-aud": _principal(sub="diana", aud=["tickets-api"]),
        }
        dummy_engine = sa.create_engine("sqlite:///:memory:")
        provider = DynamicDbCredentialProvider.from_config(
            cfg,
            refresh_fn=lambda: DbLease(
                lease_id="l1", username="u1", password="p1", ttl_seconds=180
            ),
        )
        from src.agent_scheduler.schedule_repository import InMemoryScheduleRunRepository

        try:
            app = create_app(
                SchedulerDeps(
                    cfg=cfg,
                    openbao_client=_StubOpenBao(),  # type: ignore[arg-type]
                    credential_provider=provider,
                    engine=dummy_engine,
                    dbos_factory=_FakeDbosRuntime,
                    grant_repository=repo,
                    schedule_repository=InMemoryScheduleRunRepository(grant_repo=repo),
                    grant_cipher=cipher,
                    oidc_client=oidc,
                    auth_adapter=_FakeAuthAdapter(principals),  # type: ignore[arg-type]
                    internal_auth_key_provider=_stub_internal_key,
                )
            )
            with TestClient(app) as client:
                # Auth guards
                assert client.get("/api/v1/grants").status_code == 401
                assert (
                    client.get(
                        "/api/v1/grants",
                        headers={"Authorization": "Bearer tok-wrong-azp"},
                    ).status_code
                    == 403
                )
                assert (
                    client.get(
                        "/api/v1/grants",
                        headers={"Authorization": "Bearer tok-no-scope"},
                    ).status_code
                    == 403
                )
                assert (
                    client.get(
                        "/api/v1/grants",
                        headers={"Authorization": "Bearer tok-wrong-aud"},
                    ).status_code
                    == 403
                )

                # Create pending grant
                create_resp = client.post(
                    "/api/v1/grants",
                    headers={"Authorization": "Bearer tok-diana"},
                    json={
                        "action": "triage_new_open_tickets",
                        "lifetime_seconds": 300,
                        "redirect_uri": "http://localhost:3000/grants/callback",
                    },
                )
                assert create_resp.status_code == 201
                body = create_resp.json()
                grant_id = body["grant_id"]
                assert body["status"] == "PENDING_CONSENT"
                assert "authorize_url" in body

                # Callback activates grant without leaking secret fields
                cb_resp = client.post(
                    "/api/v1/grants/callback",
                    headers={"Authorization": "Bearer tok-diana"},
                    json={
                        "code": "kc-code",
                        "state": body["state"],
                        "redirect_uri": "http://localhost:3000/grants/callback",
                    },
                )
                assert cb_resp.status_code == 200
                cb_body = cb_resp.json()
                assert cb_body["status"] == "ACTIVE"
                assert "refresh_token" not in cb_body
                assert "refresh_token_ciphertext" not in cb_body
                assert "pkce_verifier_ciphertext" not in cb_body

                # List and get
                list_resp = client.get(
                    "/api/v1/grants",
                    headers={"Authorization": "Bearer tok-diana"},
                )
                assert list_resp.status_code == 200
                assert len(list_resp.json()) == 1

                assert (
                    client.get(
                        f"/api/v1/grants/{grant_id}",
                        headers={"Authorization": "Bearer tok-other"},
                    ).status_code
                    == 403
                )
                assert (
                    client.post(
                        f"/api/v1/grants/{grant_id}/revoke",
                        headers={"Authorization": "Bearer tok-other"},
                    ).status_code
                    == 403
                )

                # Admin can revoke
                rev_resp = client.post(
                    f"/api/v1/grants/{grant_id}/revoke",
                    headers={"Authorization": "Bearer tok-admin"},
                )
                assert rev_resp.status_code == 200
                assert rev_resp.json()["status"] == "REVOKED"
        finally:
            dummy_engine.dispose()
