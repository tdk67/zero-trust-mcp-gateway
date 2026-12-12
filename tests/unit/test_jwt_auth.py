"""Unit tests for T-03a: async JWT auth (JWKS, ClockPort, roles∩scopes, exchange, error hygiene)."""

from __future__ import annotations

import asyncio
import inspect
import json
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from src.shared.config import AppConfig, load_config
from src.shared.errors import (
    AudienceMismatch,
    AuthError,
    AuditUnavailable,
    DependencyUnavailable,
    EmailNotVerified,
    IdpUnavailable,
    SecretsUnavailable,
    TokenExchangeError,
    TokenInvalid,
    auth_error_to_http,
    service_error_to_http,
)
from src.shared.jwt_auth import HttpOidcTransport, JwtAuthAdapter
from src.shared.ports import IdentityProviderPort
from src.shared.schemas import RequestedTokenType
from tests.support.clocks import FrozenClock


def _rsa_jwk_dict(key: rsa.RSAPrivateKey, kid: str) -> dict[str, Any]:
    from jwt.algorithms import RSAAlgorithm

    raw = json.loads(RSAAlgorithm.to_jwk(key.public_key()))
    raw["kid"] = kid
    return raw


def _sign_jwt(
    payload: dict[str, Any],
    key: rsa.RSAPrivateKey,
    kid: str,
    alg: str = "RS256",
) -> str:
    return pyjwt.encode(payload, key, algorithm=alg, headers={"kid": kid, "typ": "JWT"})


def _make_claims(
    cfg: AppConfig,
    clock: FrozenClock,
    *,
    sub: str = "user-t03a",
    azp: str = "ai-agent",
    aud: str | list[str] = "mcp-gateway",
    typ: str = "Bearer",
    roles: list[str] | None = None,
    scopes: list[str] | None = None,
    email_verified: bool = True,
    exp_offset: int | None = None,
    iat_offset: int = 0,
) -> dict[str, Any]:
    if roles is None:
        roles = ["support_manager"]
    if scopes is None:
        scopes = ["tickets:read_own", "tickets:read_all", "tickets:triage"]
    ttl = exp_offset if exp_offset is not None else cfg.oidc.realm_access_token_lifespan_seconds
    now_ts = int(clock.now().timestamp())
    return {
        "iss": cfg.oidc.issuer,
        "sub": sub,
        "azp": azp,
        "aud": aud,
        "typ": typ,
        "email_verified": email_verified,
        "realm_access": {"roles": roles},
        "scope": " ".join(scopes),
        "sid": secrets.token_hex(16),
        "iat": now_ts + iat_offset,
        "exp": now_ts + ttl,
    }


class FakeOidcTransport:
    """In-memory async OidcTransportPort double with realistic Keycloak payloads."""

    def __init__(self, key: rsa.RSAPrivateKey, kid: str, *, delay_seconds: float = 0.0) -> None:
        enc_jwk = _rsa_jwk_dict(key, f"{kid}-enc")
        enc_jwk["use"] = "enc"
        enc_jwk["alg"] = "RSA-OAEP"
        sig_jwk = _rsa_jwk_dict(key, kid)
        sig_jwk["use"] = "sig"
        sig_jwk["alg"] = "RS256"
        self._jwks: dict[str, Any] = {"keys": [enc_jwk, sig_jwk]}
        self._priv = key
        self._kid = kid
        self._delay_seconds = delay_seconds
        self.jwks_fetch_count = 0
        self.jwks_error: Exception | None = None
        self.exchange_calls: list[tuple[str, dict[str, str]]] = []
        self.next_exchange_response: tuple[int, dict[str, Any]] | Exception | None = None

    async def get_jwks(self, jwks_uri: str) -> dict[str, Any]:
        assert jwks_uri
        self.jwks_fetch_count += 1
        if self._delay_seconds > 0:
            await asyncio.sleep(self._delay_seconds)
        if self.jwks_error is not None:
            raise self.jwks_error
        return self._jwks

    async def post_token_exchange(
        self, token_endpoint: str, form_data: dict[str, str]
    ) -> tuple[int, dict[str, Any]]:
        self.exchange_calls.append((token_endpoint, dict(form_data)))
        if isinstance(self.next_exchange_response, Exception):
            raise self.next_exchange_response
        if self.next_exchange_response is not None:
            return self.next_exchange_response
        return 200, {
            "access_token": f"exchanged-{secrets.token_hex(8)}",
            "expires_in": 300,
            "refresh_token": f"discard-me-{secrets.token_hex(6)}",
            "token_type": "Bearer",
            "scope": form_data["scope"],
        }

    async def aclose(self) -> None:
        return None

    def simulate_key_roll(self, new_kid: str = "rolled-key-07") -> None:
        new_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self._jwks = {"keys": [_rsa_jwk_dict(new_priv, new_kid)]}
        self._priv = new_priv
        self._kid = new_kid

    @property
    def private_key(self) -> rsa.RSAPrivateKey:
        return self._priv


def _make_auth(
    cfg: AppConfig,
    transport: FakeOidcTransport,
    clock: FrozenClock,
    *,
    leeway_seconds: int | None = None,
    scopes_config: dict[str, Any] | None = None,
    client_id: str | None = "ai-agent",
    client_secret: str | None = "agent-secret-test",
    client_secret_provider: Any = None,
) -> JwtAuthAdapter:
    return JwtAuthAdapter(
        issuer=cfg.oidc.issuer,
        jwks_uri=cfg.oidc.jwks_uri,
        token_endpoint=cfg.oidc.token_endpoint,
        algorithms=cfg.oidc.jwt_algorithms,
        leeway_seconds=cfg.oidc.jwt_leeway_seconds if leeway_seconds is None else leeway_seconds,
        jwks_cache_ttl_seconds=cfg.oidc.jwks_cache_ttl_seconds,
        jwks_min_refresh_interval_seconds=cfg.oidc.jwks_min_refresh_interval_seconds,
        scopes_config=cfg.active_scopes() if scopes_config is None else scopes_config,
        clock=clock,
        transport=transport,
        client_id=client_id,
        client_secret=client_secret,
        client_secret_provider=client_secret_provider,
    )


@pytest.fixture(scope="session")
def app_cfg() -> AppConfig:
    return load_config()


@pytest.fixture(scope="session")
def test_cfg() -> AppConfig:
    return load_config(profile="test")


@pytest.fixture
def frozen() -> FrozenClock:
    return FrozenClock(datetime(2026, 12, 12, 0, 0, 0, tzinfo=UTC))


@pytest.fixture(scope="session")
def test_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


class TestJwtAuthPortAndConstruction:
    def test_implements_async_identity_provider_port(
        self, app_cfg: AppConfig, frozen: FrozenClock, test_key: rsa.RSAPrivateKey
    ) -> None:
        transport = FakeOidcTransport(test_key, "k1")
        adapter = _make_auth(app_cfg, transport, frozen)
        assert isinstance(adapter, IdentityProviderPort)
        assert inspect.iscoroutinefunction(adapter.verify_access_token)
        assert inspect.iscoroutinefunction(adapter.exchange_token)

        async def _run() -> None:
            tok = _sign_jwt(_make_claims(app_cfg, frozen), test_key, "k1")
            principal = await adapter.verify_access_token(tok, "mcp-gateway")
            assert principal.sub == "user-t03a"

            exchanged = await adapter.exchange_token(
                tok,
                "tickets-mcp-server",
                "aud-tickets-mcp-server tickets:read_all",
                RequestedTokenType.REFRESH_TOKEN,
            )
            assert exchanged.access_token.startswith("exchanged-")

        asyncio.run(_run())

    def test_constructor_requires_config_and_rejects_bad_types(
        self, app_cfg: AppConfig, frozen: FrozenClock, test_key: rsa.RSAPrivateKey
    ) -> None:
        transport = FakeOidcTransport(test_key, "k1")
        with pytest.raises(TypeError):
            JwtAuthAdapter(issuer=app_cfg.oidc.issuer)  # type: ignore[call-arg]

        with pytest.raises(ValueError, match="none"):
            JwtAuthAdapter(
                issuer=app_cfg.oidc.issuer,
                jwks_uri=app_cfg.oidc.jwks_uri,
                token_endpoint=app_cfg.oidc.token_endpoint,
                algorithms=["RS256", "none"],
                leeway_seconds=1,
                jwks_cache_ttl_seconds=300,
                jwks_min_refresh_interval_seconds=30,
                scopes_config=app_cfg.active_scopes(),
                clock=frozen,
                transport=transport,
            )

        with pytest.raises(TypeError, match="OidcScopeConfig"):
            JwtAuthAdapter(
                issuer=app_cfg.oidc.issuer,
                jwks_uri=app_cfg.oidc.jwks_uri,
                token_endpoint=app_cfg.oidc.token_endpoint,
                algorithms=["RS256"],
                leeway_seconds=1,
                jwks_cache_ttl_seconds=300,
                jwks_min_refresh_interval_seconds=30,
                scopes_config={"tickets:read_own": {"allowed_roles": ["customer"]}},  # type: ignore[dict-item]
                clock=frozen,
                transport=transport,
            )

    @pytest.mark.parametrize(
        ("cid", "csec", "has_provider"),
        [
            ("ai-agent", None, False),
            ("ai-agent", "   ", False),
            (None, "secret", False),
            (None, None, True),
            ("  ", "secret", False),
            ("ai-agent", "secret", True),
        ],
    )
    def test_constructor_fails_fast_on_invalid_exchange_credentials(
        self,
        app_cfg: AppConfig,
        frozen: FrozenClock,
        test_key: rsa.RSAPrivateKey,
        cid: str | None,
        csec: str | None,
        has_provider: bool,
    ) -> None:
        async def _prov() -> str:
            return "sec"

        transport = FakeOidcTransport(test_key, "k1")
        with pytest.raises(ValueError):
            _make_auth(
                app_cfg,
                transport,
                frozen,
                client_id=cid,
                client_secret=csec,
                client_secret_provider=_prov if has_provider else None,
            )


class TestRolesAndScopes:
    def test_empty_scopes_config_grants_zero_permissions(
        self, test_cfg: AppConfig, frozen: FrozenClock, test_key: rsa.RSAPrivateKey
    ) -> None:
        transport = FakeOidcTransport(test_key, "k1")
        empty_auth = _make_auth(test_cfg, transport, frozen, scopes_config={})
        tok = _sign_jwt(
            _make_claims(
                test_cfg, frozen, roles=["customer"], scopes=["tickets:refund", "tickets:delete"]
            ),
            test_key,
            "k1",
        )
        p = asyncio.run(empty_auth.verify_access_token(tok, "mcp-gateway"))
        assert p.effective_permissions == frozenset()

    def test_unknown_and_non_operation_scopes_excluded_from_effective_permissions(
        self, test_cfg: AppConfig, frozen: FrozenClock, test_key: rsa.RSAPrivateKey
    ) -> None:
        transport = FakeOidcTransport(test_key, "k1")
        auth = _make_auth(test_cfg, transport, frozen)
        tok = _sign_jwt(
            _make_claims(
                test_cfg,
                frozen,
                roles=["support_manager"],
                scopes=[
                    "openid",
                    "profile",
                    "email",
                    "lab-claims",
                    "aud-mcp-gateway",
                    "tickets:delete_all",
                    "tickets:read_own",
                ],
            ),
            test_key,
            "k1",
        )
        p = asyncio.run(auth.verify_access_token(tok, "mcp-gateway"))
        assert "tickets:delete_all" in p.scopes
        assert "openid" in p.scopes
        assert p.effective_permissions == frozenset({"tickets:read_own"})

    @pytest.mark.parametrize("role", ["customer", "support_agent", "support_manager", "lab_admin"])
    def test_full_role_scope_matrix(
        self, test_cfg: AppConfig, frozen: FrozenClock, test_key: rsa.RSAPrivateKey, role: str
    ) -> None:
        transport = FakeOidcTransport(test_key, "k1")
        auth = _make_auth(test_cfg, transport, frozen)
        all_scopes = sorted(test_cfg.active_scopes().keys())
        tok = _sign_jwt(_make_claims(test_cfg, frozen, roles=[role], scopes=all_scopes), test_key, "k1")
        principal = asyncio.run(auth.verify_access_token(tok, "mcp-gateway"))
        expected = frozenset(
            sname for sname, scfg in test_cfg.active_scopes().items() if role in scfg.allowed_roles
        )
        assert principal.effective_permissions == expected


class TestClockAndClaimValidation:
    def test_expiry_leeway_and_clock_advancement(
        self, app_cfg: AppConfig, frozen: FrozenClock, test_key: rsa.RSAPrivateKey
    ) -> None:
        transport = FakeOidcTransport(test_key, "k1")
        auth = _make_auth(app_cfg, transport, frozen, leeway_seconds=10)
        tok = _sign_jwt(_make_claims(app_cfg, frozen, exp_offset=60), test_key, "k1")

        async def _run() -> None:
            await auth.verify_access_token(tok, "mcp-gateway")
            frozen.advance(65)
            await auth.verify_access_token(tok, "mcp-gateway")
            frozen.advance(5)
            with pytest.raises(TokenInvalid, match="expired") as exc_exp:
                await auth.verify_access_token(tok, "mcp-gateway")
            assert exc_exp.value.http_status == 401

        asyncio.run(_run())

    def test_expired_without_leeway_and_future_iat(
        self, app_cfg: AppConfig, test_key: rsa.RSAPrivateKey
    ) -> None:
        transport = FakeOidcTransport(test_key, "k1")
        clock2 = FrozenClock(datetime(2026, 12, 12, 0, 0, 0, tzinfo=UTC))
        auth0 = _make_auth(app_cfg, transport, clock2, leeway_seconds=0)
        tok2 = _sign_jwt(_make_claims(app_cfg, clock2, exp_offset=300), test_key, "k1")
        clock2.advance(86400)
        with pytest.raises(TokenInvalid, match="expired"):
            asyncio.run(auth0.verify_access_token(tok2, "mcp-gateway"))

        clock3 = FrozenClock(datetime(2026, 12, 12, 0, 0, 0, tzinfo=UTC))
        auth_fut = _make_auth(app_cfg, transport, clock3, leeway_seconds=1)
        tok_fut = _sign_jwt(
            _make_claims(app_cfg, clock3, iat_offset=10, exp_offset=300), test_key, "k1"
        )
        with pytest.raises(TokenInvalid, match="future"):
            asyncio.run(auth_fut.verify_access_token(tok_fut, "mcp-gateway"))

    @pytest.mark.parametrize("missing_claim", ["exp", "iat", "sub", "azp", "aud", "iss"])
    def test_missing_required_claim_returns_401(
        self,
        app_cfg: AppConfig,
        frozen: FrozenClock,
        test_key: rsa.RSAPrivateKey,
        missing_claim: str,
    ) -> None:
        transport = FakeOidcTransport(test_key, "k1")
        auth = _make_auth(app_cfg, transport, frozen)
        c = _make_claims(app_cfg, frozen)
        del c[missing_claim]
        tok = _sign_jwt(c, test_key, "k1")
        with pytest.raises(TokenInvalid) as exc_req:
            asyncio.run(auth.verify_access_token(tok, "mcp-gateway"))
        assert exc_req.value.http_status == 401

    def test_non_bearer_typ_rejected_with_401(
        self, app_cfg: AppConfig, frozen: FrozenClock, test_key: rsa.RSAPrivateKey
    ) -> None:
        transport = FakeOidcTransport(test_key, "k1")
        auth = _make_auth(app_cfg, transport, frozen)
        id_tok = _sign_jwt(_make_claims(app_cfg, frozen, typ="ID"), test_key, "k1")
        with pytest.raises(TokenInvalid, match="typ") as exc_typ:
            asyncio.run(auth.verify_access_token(id_tok, "mcp-gateway"))
        assert exc_typ.value.http_status == 401

    @pytest.mark.parametrize("bad_aud", ["tickets-api", ["mcp-gateway", "tickets-api"]])
    def test_wrong_or_multi_audience_rejected_with_403(
        self,
        app_cfg: AppConfig,
        frozen: FrozenClock,
        test_key: rsa.RSAPrivateKey,
        bad_aud: str | list[str],
    ) -> None:
        transport = FakeOidcTransport(test_key, "k1")
        auth = _make_auth(app_cfg, transport, frozen)
        tok = _sign_jwt(_make_claims(app_cfg, frozen, aud=bad_aud), test_key, "k1")
        with pytest.raises(AudienceMismatch) as exc_aud:
            asyncio.run(auth.verify_access_token(tok, "mcp-gateway"))
        assert exc_aud.value.http_status == 403
        assert exc_aud.value.code == "AUDIENCE_MISMATCH"

    def test_email_unverified_rejected_with_403(
        self, app_cfg: AppConfig, frozen: FrozenClock, test_key: rsa.RSAPrivateKey
    ) -> None:
        transport = FakeOidcTransport(test_key, "k1")
        auth = _make_auth(app_cfg, transport, frozen)
        tok = _sign_jwt(_make_claims(app_cfg, frozen, email_verified=False), test_key, "k1")
        with pytest.raises(EmailNotVerified) as exc_email:
            asyncio.run(auth.verify_access_token(tok, "mcp-gateway"))
        assert exc_email.value.http_status == 403
        assert exc_email.value.code == "EMAIL_NOT_VERIFIED"


class TestJwksCachingAndOutageResilience:
    def test_unknown_kid_flood_rate_limited_and_key_roll_evicts_old_key(
        self, app_cfg: AppConfig, frozen: FrozenClock, test_key: rsa.RSAPrivateKey
    ) -> None:
        transport = FakeOidcTransport(test_key, "k1")
        auth = _make_auth(app_cfg, transport, frozen)

        async def _run() -> None:
            t1 = _sign_jwt(_make_claims(app_cfg, frozen), test_key, "k1")
            await auth.verify_access_token(t1, "mcp-gateway")
            assert transport.jwks_fetch_count == 1

            for i in range(50):
                unknown_tok = _sign_jwt(_make_claims(app_cfg, frozen), test_key, f"unknown-kid-{i}")
                with pytest.raises(TokenInvalid):
                    await auth.verify_access_token(unknown_tok, "mcp-gateway")
            assert transport.jwks_fetch_count == 2

            frozen.advance(app_cfg.oidc.jwks_min_refresh_interval_seconds + 1)
            transport.simulate_key_roll("k2")
            t_k2 = _sign_jwt(_make_claims(app_cfg, frozen), transport.private_key, "k2")
            p_k2 = await auth.verify_access_token(t_k2, "mcp-gateway")
            assert p_k2.sub == "user-t03a"
            assert transport.jwks_fetch_count == 3

            t_old_k1 = _sign_jwt(_make_claims(app_cfg, frozen), test_key, "k1")
            with pytest.raises(TokenInvalid):
                await auth.verify_access_token(t_old_k1, "mcp-gateway")

            frozen.advance(app_cfg.oidc.jwks_cache_ttl_seconds + 1)
            t_k2_fresh = _sign_jwt(_make_claims(app_cfg, frozen), transport.private_key, "k2")
            await auth.verify_access_token(t_k2_fresh, "mcp-gateway")
            assert transport.jwks_fetch_count == 4

        asyncio.run(_run())

    def test_concurrent_unknown_kid_requests_fetch_once(
        self, app_cfg: AppConfig, frozen: FrozenClock, test_key: rsa.RSAPrivateKey
    ) -> None:
        transport = FakeOidcTransport(test_key, "k1")
        auth = _make_auth(app_cfg, transport, frozen)

        async def _run() -> None:
            t1 = _sign_jwt(_make_claims(app_cfg, frozen), test_key, "k1")
            await auth.verify_access_token(t1, "mcp-gateway")
            transport.simulate_key_roll("k3")
            tok = _sign_jwt(_make_claims(app_cfg, frozen), transport.private_key, "k3")
            await asyncio.gather(*[auth.verify_access_token(tok, "mcp-gateway") for _ in range(10)])

        asyncio.run(_run())
        assert transport.jwks_fetch_count == 2

    def test_jwks_outage_caches_failure_and_prevents_fetch_amplification(
        self, app_cfg: AppConfig, frozen: FrozenClock, test_key: rsa.RSAPrivateKey
    ) -> None:
        """M-1 / P1: 50 concurrent requests during JWKS outage trigger 1 fetch, then fail fast."""
        transport = FakeOidcTransport(test_key, "k1", delay_seconds=0.01)
        auth = _make_auth(app_cfg, transport, frozen)

        async def _run() -> None:
            t1 = _sign_jwt(_make_claims(app_cfg, frozen), test_key, "k1")
            await auth.verify_access_token(t1, "mcp-gateway")
            assert transport.jwks_fetch_count == 1

            # Expire cache and simulate Keycloak outage
            frozen.advance(app_cfg.oidc.jwks_cache_ttl_seconds + 1)
            transport.jwks_error = IdpUnavailable(
                "JWKS request failed", log_context={"jwks_uri": app_cfg.oidc.jwks_uri}
            )
            t2 = _sign_jwt(_make_claims(app_cfg, frozen), test_key, "k1")

            results = await asyncio.gather(
                *[auth.verify_access_token(t2, "mcp-gateway") for _ in range(50)],
                return_exceptions=True,
            )
            assert all(isinstance(r, IdpUnavailable) for r in results)
            assert transport.jwks_fetch_count == 2  # initial + exactly 1 failed refresh

            # Recovery after min_refresh_interval_seconds succeeds cleanly
            frozen.advance(app_cfg.oidc.jwks_min_refresh_interval_seconds + 1)
            transport.jwks_error = None
            t3 = _sign_jwt(_make_claims(app_cfg, frozen), test_key, "k1")
            p3 = await auth.verify_access_token(t3, "mcp-gateway")
            assert p3.sub == "user-t03a"
            assert transport.jwks_fetch_count == 3

        asyncio.run(_run())


class TestTokenExchangeAndErrorHygiene:
    def test_exchange_token_happy_path_and_provider_caching(
        self, app_cfg: AppConfig, frozen: FrozenClock, test_key: rsa.RSAPrivateKey
    ) -> None:
        transport = FakeOidcTransport(test_key, "k1")
        provider_calls = 0

        async def _secret_provider() -> str:
            nonlocal provider_calls
            provider_calls += 1
            return "kv-client-secret-1"

        auth = _make_auth(
            app_cfg,
            transport,
            frozen,
            client_secret=None,
            client_secret_provider=_secret_provider,
        )
        tok = _sign_jwt(_make_claims(app_cfg, frozen), test_key, "k1")

        async def _run() -> None:
            ex1 = await auth.exchange_token(
                tok,
                "tickets-mcp-server",
                "aud-tickets-mcp-server tickets:read_all",
                RequestedTokenType.REFRESH_TOKEN,
            )
            ex2 = await auth.exchange_token(
                tok,
                "tickets-mcp-server",
                "aud-tickets-mcp-server tickets:read_own",
                RequestedTokenType.REFRESH_TOKEN,
            )
            assert ex1.expires_at == frozen.now() + timedelta(seconds=300)
            assert ex1.scope == "aud-tickets-mcp-server tickets:read_all"
            assert ex2.scope == "aud-tickets-mcp-server tickets:read_own"

        asyncio.run(_run())
        assert provider_calls == 1

    def test_exchange_token_missing_scope_fails_closed_no_fallback(
        self, app_cfg: AppConfig, frozen: FrozenClock, test_key: rsa.RSAPrivateKey
    ) -> None:
        """L-1 / P2: missing or non-string scope in Keycloak response must raise IdpUnavailable."""
        transport = FakeOidcTransport(test_key, "k1")
        auth = _make_auth(app_cfg, transport, frozen)
        tok = _sign_jwt(_make_claims(app_cfg, frozen), test_key, "k1")
        transport.next_exchange_response = (
            200,
            {"access_token": "tok-no-scope", "expires_in": 60},
        )
        with pytest.raises(IdpUnavailable, match="scope"):
            asyncio.run(
                auth.exchange_token(
                    tok,
                    "tickets-mcp-server",
                    "tickets:refund tickets:read_own",
                    RequestedTokenType.ACCESS_TOKEN,
                )
            )

    @pytest.mark.parametrize(
        ("status", "oauth_error", "expected_exc", "expected_http"),
        [
            (400, "invalid_scope", TokenExchangeError, 403),
            (403, "access_denied", TokenExchangeError, 403),
            (400, "invalid_client", IdpUnavailable, 503),
            (401, "unauthorized_client", IdpUnavailable, 503),
            (503, "temporarily_unavailable", IdpUnavailable, 503),
        ],
    )
    def test_exchange_token_error_mapping(
        self,
        app_cfg: AppConfig,
        frozen: FrozenClock,
        test_key: rsa.RSAPrivateKey,
        status: int,
        oauth_error: str,
        expected_exc: type[Exception],
        expected_http: int,
    ) -> None:
        transport = FakeOidcTransport(test_key, "k1")
        auth = _make_auth(app_cfg, transport, frozen)
        tok = _sign_jwt(_make_claims(app_cfg, frozen), test_key, "k1")
        transport.next_exchange_response = (status, {"error": oauth_error})
        with pytest.raises(expected_exc) as exc_info:
            asyncio.run(
                auth.exchange_token(
                    tok,
                    "tickets-mcp-server",
                    "tickets:read_all",
                    RequestedTokenType.ACCESS_TOKEN,
                )
            )
        assert exc_info.value.http_status == expected_http  # type: ignore[attr-defined]

    def test_error_hierarchy_and_envelope_hides_internal_details(self) -> None:
        """M-4 & N-3: DependencyUnavailable is separate from AuthError; envelopes leak zero internals."""
        idp_err = IdpUnavailable(
            "JWKS request failed: ConnectError('keycloak:8080 refused')",
            log_context={"jwks_uri": "http://keycloak:8080/realms/support-lab/certs", "status_code": 502},
        )
        sec_err = SecretsUnavailable(
            "OpenBao GET database/creds/tickets-api-role failed",
            log_context={"path": "database/creds/tickets-api-role", "lease_id": "database/creds/tickets-api-role/secret-lease-123"},
        )
        aud_err = AuditUnavailable(
            "asyncpg connection failed on host postgres:5432",
            log_context={"database": "audit", "role": "audit-writer-gateway-role"},
        )
        tok_err = TokenInvalid(
            "JWT decode failed: Signature verification failed",
            details={"kid": "k1"},
            log_context={"error": "Signature verification failed"},
        )

        for dep in (idp_err, sec_err, aud_err):
            assert isinstance(dep, DependencyUnavailable)
            assert not isinstance(dep, AuthError)

        for err in (idp_err, sec_err, aud_err, tok_err):
            status, body = service_error_to_http(err, "corr-safe-1")
            serialized = json.dumps(body)
            assert status == err.http_status
            assert body["correlation_id"] == "corr-safe-1"
            assert "http://" not in serialized
            assert "keycloak" not in serialized
            assert "database/creds" not in serialized
            assert "secret-lease-123" not in serialized
            assert "postgres" not in serialized
            assert "Signature verification failed" not in serialized

        # Backward-compatible alias remains usable
        st_alias, body_alias = auth_error_to_http(tok_err, "corr-alias")
        assert st_alias == 401
        assert body_alias["details"] == {"kid": "k1"}

    def test_http_oidc_transport_maps_errors_into_log_context(self) -> None:
        def _handler(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/certs"):
                return httpx.Response(502, text="bad gateway")
            return httpx.Response(400, json={"error": "invalid_scope"})

        async def _run() -> None:
            async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as hc:
                tr = HttpOidcTransport(timeout_seconds=5.0, client=hc)
                with pytest.raises(IdpUnavailable) as exc_jwks:
                    await tr.get_jwks("http://keycloak:8080/realms/support-lab/certs")
                _, env = service_error_to_http(exc_jwks.value, "corr-tr-1")
                assert "keycloak:8080" not in json.dumps(env)
                assert exc_jwks.value.log_context["status_code"] == 502

                st, body = await tr.post_token_exchange(
                    "http://keycloak:8080/realms/support-lab/token", {"grant_type": "x"}
                )
                assert st == 400
                assert body["error"] == "invalid_scope"

        asyncio.run(_run())
