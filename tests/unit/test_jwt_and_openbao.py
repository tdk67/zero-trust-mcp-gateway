"""Unit tests for T-03a: shared JWT auth (JWKS, ClockPort, roles∩scopes) and OpenBao client."""

from __future__ import annotations

import asyncio
import json
import secrets
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from src.shared.config import load_config
from src.shared.schemas import (
    DbLease,
    HitlAssertionClaims,
    VerifiedPrincipal,
)
from tests.support.clocks import FrozenClock


# ---------------------------------------------------------------------------
#  JWK helpers
# ---------------------------------------------------------------------------

def _rsa_jwk_dict(key, kid: str) -> dict[str, Any]:
    """Return a JWK dict with a ``kid`` from an RSA public key."""
    from jwt.algorithms import RSAAlgorithm
    raw = json.loads(RSAAlgorithm.to_jwk(key.public_key()))
    raw["kid"] = kid
    return raw


def _sign_jwt(payload: dict[str, Any], key, kid: str) -> str:
    return pyjwt.encode(payload, key, algorithm="RS256",
                        headers={"kid": kid, "typ": "JWT"})


class FakeJwksServer:
    """In-memory JWKS provider tracking fetch count."""

    def __init__(self, key, kid: str) -> None:
        self._jwks: dict[str, Any] = {"keys": [_rsa_jwk_dict(key, kid)]}
        self._priv = key
        self._kid = kid
        self.fetch_count = 0

    def serve(self, uri: str = "") -> dict[str, Any]:
        self.fetch_count += 1
        return self._jwks

    def simulate_key_roll(self) -> None:
        new_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        new_kid = "rolled-key-07"
        self._jwks = {"keys": [_rsa_jwk_dict(new_priv, new_kid)]}
        self._priv = new_priv
        self._kid = new_kid

    @property
    def private_key(self):
        return self._priv

    @property
    def kid(self):
        return self._kid


def _make_claims(
    cfg: Any,
    sub: str = "user-t03a",
    azp: str = "ai-agent",
    aud: str = "mcp-gateway",
    roles: list[str] | None = None,
    scopes: list[str] | None = None,
    email_verified: bool = True,
    exp_offset: int | None = None,
) -> dict[str, Any]:
    if roles is None:
        roles = ["support_manager"]
    if scopes is None:
        scopes = ["tickets:read_own", "tickets:read_all", "tickets:triage"]
    ttl = exp_offset if exp_offset is not None else cfg.oidc.realm_access_token_lifespan_seconds
    now = int(time.time())
    return {
        "iss": cfg.oidc.issuer,
        "sub": sub,
        "azp": azp,
        "aud": [aud],
        "email_verified": email_verified,
        "realm_access": {"roles": roles},
        "scope": " ".join(scopes),
        "sid": secrets.token_hex(16),
        "iat": now,
        "exp": now + ttl,
    }


def _make_auth(cfg, jwks: FakeJwksServer, clock=None, leeway: int | None = None,
               scopes_config=None):
    from src.shared.jwt_auth import JwtAuthAdapter
    from src.shared.ports import SystemClock
    if clock is None:
        clock = SystemClock()
    if leeway is None:
        leeway = cfg.oidc.jwt_leeway_seconds
    return JwtAuthAdapter(
        issuer=cfg.oidc.issuer,
        jwks_uri="http://fake/certs",
        clock=clock,
        leeway_seconds=leeway,
        scopes_config=scopes_config,
        _fetch_jwks=jwks.serve,
    )


# ---------------------------------------------------------------------------
#  Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(scope="session")
def app_cfg():
    return load_config()


@pytest.fixture
def frozen():
    return FrozenClock(datetime(2026, 12, 12, 0, 0, 0, tzinfo=UTC))


@pytest.fixture
def test_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


# =====================================================================
#  1.  JWT auth
# =====================================================================

class TestJwtAuth:

    def test_adapter_is_identity_provider_port(self, app_cfg, test_key):
        from src.shared.jwt_auth import JwtAuthAdapter
        from src.shared.ports import IdentityProviderPort, SystemClock
        jwks = FakeJwksServer(test_key, "k1")
        a = JwtAuthAdapter(issuer="x", jwks_uri="http://f",
                           clock=SystemClock(), leeway_seconds=0,
                           _fetch_jwks=jwks.serve)
        assert isinstance(a, IdentityProviderPort)

    def test_verify_valid_token(self, app_cfg, frozen, test_key):
        jwks = FakeJwksServer(test_key, "k1")
        auth = _make_auth(app_cfg, jwks, clock=frozen)
        c = _make_claims(app_cfg)
        tok = _sign_jwt(c, test_key, "k1")
        p = auth.verify_access_token(tok, "mcp-gateway")
        assert p.sub == c["sub"]
        assert p.azp == "ai-agent"
        assert p.aud == ["mcp-gateway"]
        assert p.email_verified is True
        assert "support_manager" in p.roles
        assert "tickets:read_all" in p.scopes

    def test_audience_mismatch(self, app_cfg, frozen, test_key):
        jwks = FakeJwksServer(test_key, "k1")
        auth = _make_auth(app_cfg, jwks, clock=frozen)
        c = _make_claims(app_cfg, aud="tickets-api")
        tok = _sign_jwt(c, test_key, "k1")
        with pytest.raises(ValueError, match="AUDIENCE_MISMATCH"):
            auth.verify_access_token(tok, "mcp-gateway")

    def test_email_not_verified(self, app_cfg, frozen, test_key):
        jwks = FakeJwksServer(test_key, "k1")
        auth = _make_auth(app_cfg, jwks, clock=frozen)
        c = _make_claims(app_cfg, email_verified=False)
        tok = _sign_jwt(c, test_key, "k1")
        with pytest.raises(ValueError, match="EMAIL_NOT_VERIFIED"):
            auth.verify_access_token(tok, "mcp-gateway")

    def test_missing_sub(self, app_cfg, frozen, test_key):
        jwks = FakeJwksServer(test_key, "k1")
        auth = _make_auth(app_cfg, jwks, clock=frozen)
        c = _make_claims(app_cfg)
        del c["sub"]
        tok = _sign_jwt(c, test_key, "k1")
        with pytest.raises(ValueError, match="sub"):
            auth.verify_access_token(tok, "mcp-gateway")

    def test_expired_token(self, app_cfg, frozen, test_key):
        jwks = FakeJwksServer(test_key, "k1")
        auth = _make_auth(app_cfg, jwks, clock=frozen, leeway=0)
        past = int((frozen.now() - timedelta(seconds=60)).timestamp())
        c = _make_claims(app_cfg)
        c["iat"] = past - 10
        c["exp"] = past
        tok = _sign_jwt(c, test_key, "k1")
        with pytest.raises(ValueError, match="expired|exp"):
            auth.verify_access_token(tok, "mcp-gateway")

    def test_jwks_caching_and_refresh(self, app_cfg, frozen, test_key):
        jwks = FakeJwksServer(test_key, "k1")
        auth = _make_auth(app_cfg, jwks, clock=frozen)

        t1 = _sign_jwt(_make_claims(app_cfg), test_key, "k1")
        auth.verify_access_token(t1, "mcp-gateway")
        n1 = jwks.fetch_count

        # same kid -> cached
        t2 = _sign_jwt(_make_claims(app_cfg, sub="sub2"), test_key, "k1")
        auth.verify_access_token(t2, "mcp-gateway")
        assert jwks.fetch_count == n1

        # key roll -> triggers new fetch
        jwks.simulate_key_roll()
        c3 = _make_claims(app_cfg, sub="sub3")
        t3 = _sign_jwt(c3, jwks.private_key, jwks.kid)
        auth.verify_access_token(t3, "mcp-gateway")
        assert jwks.fetch_count == n1 + 1

        # subsequent with new kid cached
        t4 = _sign_jwt(c3, jwks.private_key, jwks.kid)
        auth.verify_access_token(t4, "mcp-gateway")
        assert jwks.fetch_count == n1 + 1

    def test_roles_intersect_scopes(self, app_cfg, frozen, test_key):
        jwks = FakeJwksServer(test_key, "k1")
        auth = _make_auth(app_cfg, jwks, clock=frozen,
                          scopes_config=app_cfg.oidc.scopes)

        c = _make_claims(app_cfg, roles=["customer"],
                         scopes=["tickets:read_own", "tickets:read_all", "tickets:triage"])
        tok = _sign_jwt(c, test_key, "k1")
        p = auth.verify_access_token(tok, "mcp-gateway")
        assert "tickets:read_own" in p.effective_permissions
        assert "tickets:read_all" not in p.effective_permissions
        assert "tickets:triage" not in p.effective_permissions

        c2 = _make_claims(app_cfg, roles=["support_manager"],
                          scopes=["tickets:read_own", "tickets:read_all", "tickets:triage", "tickets:refund"])
        tok2 = _sign_jwt(c2, test_key, "k1")
        p2 = auth.verify_access_token(tok2, "mcp-gateway")
        assert "tickets:refund" in p2.effective_permissions

    def test_cross_zone_forbidden(self, app_cfg, frozen, test_key):
        jwks = FakeJwksServer(test_key, "k1")
        auth = _make_auth(app_cfg, jwks, clock=frozen)
        c = _make_claims(app_cfg, aud="web-app", azp="web-app")
        tok = _sign_jwt(c, test_key, "k1")
        with pytest.raises(ValueError, match="AUDIENCE_MISMATCH"):
            auth.verify_access_token(tok, "mcp-gateway")


# =====================================================================
#  Fake HTTP transport for OpenBaoClient
# =====================================================================

class _FakeBaoHttp:
    """In-memory async HTTP transport matching OpenBaoClient expectations.

    ``store`` maps path -> response body *as the real OpenBao would return it*
    (i.e., already containing the appropriate ``data`` wrapper).
    """

    def __init__(self) -> None:
        self.store: dict[str, Any] = {}
        self.sign_calls: list[tuple[str, dict[str, Any]]] = []
        self.login_count = 0

    async def read(self, path: str) -> Any:
        clean = path.lstrip("/")
        if clean in self.store:
            return self.store[clean]
        return None

    async def post(self, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        self.login_count += 1
        return {"auth": {"client_token": f"bao-tok-{secrets.token_hex(6)}"}}

    async def sign_jws(self, key_name: str, payload: dict[str, Any]) -> str:
        self.sign_calls.append((key_name, payload))
        return f"jws-signed-{secrets.token_hex(8)}"


def _make_bao(cfg, http=None, clock=None):
    from src.shared.openbao_client import OpenBaoClient
    from src.shared.ports import SystemClock
    cl = OpenBaoClient(
        openbao_url=cfg.openbao.url,
        approle_mount=cfg.openbao.approle_mount,
        kv_mount=cfg.openbao.kv_mount,
        database_mount=cfg.openbao.database_mount,
        transit_mount=cfg.openbao.transit_mount,
        clock=clock or SystemClock(),
        http_seconds=cfg.timeouts.http_seconds,
        hitl_key_name=cfg.hitl.transit_key_name,
        _http=http or _FakeBaoHttp(),
    )
    cl.initialize_approle(role_id="test-role-id", secret_id="test-secret", wrapped=False)
    return cl


# =====================================================================
#  3.  OpenBao client tests
# =====================================================================

class TestOpenBaoClient:

    def test_adapter_is_secrets_port(self, app_cfg):
        from src.shared.openbao_client import OpenBaoClient
        from src.shared.ports import SecretsPort
        c = _make_bao(app_cfg)
        assert isinstance(c, SecretsPort)

    def _run(self, coro):
        return asyncio.run(coro)

    def test_get_client_secret(self, app_cfg):
        http = _FakeBaoHttp()
        http.store["secret/data/keycloak/clients/web-app"] = {
            "data": {"data": {"client_secret": "s3kr3t123"}}
        }
        c = _make_bao(app_cfg, http=http)
        sec = self._run(c.get_client_secret("web-app"))
        assert sec == "s3kr3t123"

    def test_get_db_credentials(self, app_cfg):
        http = _FakeBaoHttp()
        http.store["database/creds/tickets-api-role"] = {
            "data": {
                "username": "v-u-abc", "password": "v-p-xyz",
                "lease_id": "db/creds/tickets-api-role/01", "ttl_seconds": 180,
            }
        }
        c = _make_bao(app_cfg, http=http)
        lease = self._run(c.get_db_credentials("tickets-api-role"))
        assert isinstance(lease, DbLease)
        assert lease.username == "v-u-abc"
        assert lease.ttl_seconds == 180

    def test_sign_hitl_jws(self, app_cfg):
        http = _FakeBaoHttp()
        c = _make_bao(app_cfg, http=http)
        claims = HitlAssertionClaims(
            iss=app_cfg.oidc.issuer, aud="tickets-api", jti=secrets.token_hex(16),
            sub="bob", ticket_id="T-002", amount_cents=1000,
            reason_sha256="ab" * 16, iat=int(time.time()), exp=int(time.time()) + 60,
        )
        jws = self._run(c.sign_hitl_jws(claims))
        assert jws.startswith("jws-signed-")
        assert len(http.sign_calls) == 1
        key, payload = http.sign_calls[0]
        assert payload["ticket_id"] == "T-002"

    def test_get_transit_public_key(self, app_cfg):
        http = _FakeBaoHttp()
        http.store["transit/keys/hitl-assertion/public-key-pem"] = {
            "data": {"public_key": "-----BEGIN PUBLIC KEY-----\nABC\n-----END PUBLIC KEY-----"}
        }
        c = _make_bao(app_cfg, http=http)
        pem = self._run(c.get_transit_public_key_pem("hitl-assertion"))
        assert "BEGIN PUBLIC KEY" in pem

    def test_get_audit_hmac_key(self, app_cfg):
        http = _FakeBaoHttp()
        http.store["secret/data/audit/hmac-key"] = {
            "data": {"data": {"key_hex": "ab" * 32}}
        }
        c = _make_bao(app_cfg, http=http)
        hk = self._run(c.get_audit_hmac_key())
        assert len(hk) == 32

    def test_revoke_lease(self, app_cfg):
        c = _make_bao(app_cfg)
        self._run(c.revoke_lease("db/creds/tickets-api-role/01"))
        # no error

    def test_unwrap_secret_id(self, tmp_path: Path):
        from src.shared.openbao_client import unwrap_secret_id
        p = tmp_path / "approle.json"
        p.write_text(json.dumps({"role_name": "gw", "role_id": "rid-1",
                                  "wrapped_secret_id": "wrap-tok", "wrapped": True}),
                     encoding="utf-8")
        r = unwrap_secret_id(str(p))
        assert r["wrapped_secret_id"] == "wrap-tok"

        p2 = tmp_path / "tester.json"
        p2.write_text(json.dumps({"role_name": "tester", "role_id": "rid-t",
                                   "secret_id": "plain-tok", "wrapped": False}),
                      encoding="utf-8")
        r2 = unwrap_secret_id(str(p2))
        assert r2["secret_id"] == "plain-tok"
