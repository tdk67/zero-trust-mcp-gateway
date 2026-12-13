"""Unit tests for T-03a: OpenBaoClient (unwrap, resilient renewal, health, Transit JWS)."""

from __future__ import annotations

import asyncio
import base64
import inspect
import json
import secrets
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from pydantic import ValidationError

from src.shared.config import AppConfig, load_config
from src.shared.errors import SecretsUnavailable, TokenInvalid, service_error_to_http
from src.shared.openbao_client import (
    AppRoleCredentials,
    HttpOpenBaoTransport,
    OpenBaoClient,
    load_approle_credentials,
    verify_hitl_jws,
)
from src.shared.ports import SecretsPort
from src.shared.schemas import DbLease, HitlAssertionClaims
from tests.support.clocks import FrozenClock


def _ec_pub_pem(key: ec.EllipticCurvePrivateKey) -> str:
    return (
        key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii")
    )


def _sign_ecdsa_p256_jws_raw(
    private_key: ec.EllipticCurvePrivateKey, signing_input: bytes, version: int = 1
) -> str:
    """Produce Vault Transit `vault:v<ver>:<b64url_r_s>` signature from a real ECDSA P-256 key."""
    der_sig = private_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_sig)
    raw_rs = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    sig_b64 = base64.urlsafe_b64encode(raw_rs).rstrip(b"=").decode("ascii")
    return f"vault:v{version}:{sig_b64}"


class FakeOpenBaoTransport:
    """In-memory OpenBaoTransportPort modeling real OpenBao `/v1/...` endpoints & auth headers."""

    def __init__(self, hitl_key: ec.EllipticCurvePrivateKey) -> None:
        self._transit_keys: dict[int, ec.EllipticCurvePrivateKey] = {1: hitl_key}
        self._transit_latest: int = 1
        self.valid_tokens: dict[str, int] = {}
        self.wrapped_tokens: dict[str, str] = {}
        self.valid_secret_ids: set[str] = set()
        self.kv_store: dict[str, dict[str, Any]] = {}
        self.db_counter = 0
        self.revoked_leases: list[str] = []
        self.calls: list[tuple[str, str, str | None, dict[str, Any] | None]] = []
        self.login_count = 0
        self.unwrap_count = 0
        self.renew_count = 0
        self.lookup_count = 0
        self.transit_key_get_count = 0
        self.force_renew_status: int | None = None
        self.force_renew_error: Exception | None = None
        self.custom_responses: dict[tuple[str, str], tuple[int, dict[str, Any] | None]] = {}

    def rotate_transit_key(self) -> ec.EllipticCurvePrivateKey:
        new_key = ec.generate_private_key(ec.SECP256R1())
        self._transit_latest += 1
        self._transit_keys[self._transit_latest] = new_key
        return new_key

    async def request(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any] | None]:
        clean = path.lstrip("/")
        m = method.upper()
        self.calls.append((m, clean, token, json_body))

        if (m, clean) in self.custom_responses:
            return self.custom_responses[(m, clean)]

        if m == "POST" and clean == "auth/approle/login":
            self.login_count += 1
            assert token is None, "AppRole login must not send X-Vault-Token"
            assert json_body is not None and "use_wrapped_token" not in json_body
            sid = json_body.get("secret_id")
            if not isinstance(sid, str) or sid not in self.valid_secret_ids:
                return 400, {"errors": ["invalid secret id"]}
            self.valid_secret_ids.remove(sid)
            issued = f"hvs.periodic.{secrets.token_hex(6)}"
            self.valid_tokens[issued] = 180
            return 200, {"auth": {"client_token": issued, "lease_duration": 180, "renewable": True}}

        if m == "POST" and clean == "sys/wrapping/unwrap":
            self.unwrap_count += 1
            if not token or token not in self.wrapped_tokens:
                return 400, {"errors": ["wrapping token is not valid or does not exist"]}
            unwrapped_sid = self.wrapped_tokens.pop(token)
            return 200, {"data": {"secret_id": unwrapped_sid}}

        if not token or token not in self.valid_tokens:
            return 403, {"errors": ["permission denied"]}

        if m == "POST" and clean == "auth/token/renew-self":
            self.renew_count += 1
            if self.force_renew_error is not None:
                raise self.force_renew_error
            if self.force_renew_status is not None:
                return self.force_renew_status, {"errors": ["renew error"]}
            self.valid_tokens[token] = 180
            return 200, {"auth": {"client_token": token, "lease_duration": 180}}

        if m == "GET" and clean == "auth/token/lookup-self":
            self.lookup_count += 1
            return 200, {"data": {"ttl": self.valid_tokens[token], "renewable": True}}

        if m == "GET" and clean.startswith("secret/data/"):
            if clean not in self.kv_store:
                return 404, {"errors": []}
            return 200, self.kv_store[clean]

        if m == "GET" and clean.startswith("database/creds/"):
            role = clean.removeprefix("database/creds/")
            self.db_counter += 1
            return 200, {
                "lease_id": f"database/creds/{role}/lease-{self.db_counter}",
                "lease_duration": 180,
                "renewable": True,
                "data": {
                    "username": f"v-token-{role}-{self.db_counter}",
                    "password": f"pw-{secrets.token_hex(8)}",
                },
            }

        if m == "GET" and clean.startswith("transit/keys/"):
            self.transit_key_get_count += 1
            return 200, {
                "data": {
                    "type": "ecdsa-p256",
                    "latest_version": self._transit_latest,
                    "keys": {
                        str(ver): {"public_key": _ec_pub_pem(k)}
                        for ver, k in self._transit_keys.items()
                    },
                }
            }

        if m == "POST" and clean.startswith("transit/sign/"):
            assert json_body is not None
            assert json_body.get("marshaling_algorithm") == "jws"
            assert json_body.get("hash_algorithm") == "sha2-256"
            ver = int(json_body.get("key_version", self._transit_latest))
            signing_input = base64.b64decode(json_body["input"])
            return 200, {
                "data": {
                    "key_version": ver,
                    "signature": _sign_ecdsa_p256_jws_raw(
                        self._transit_keys[ver], signing_input, version=ver
                    ),
                }
            }

        if m == "PUT" and clean == "sys/leases/revoke":
            assert json_body is not None and "lease_id" in json_body
            self.revoked_leases.append(json_body["lease_id"])
            return 204, None

        return 404, {"errors": ["unsupported test path"]}

    async def aclose(self) -> None:
        return None


def _make_bao(
    cfg: AppConfig,
    transport: FakeOpenBaoTransport,
    clock: FrozenClock,
    *,
    sleep_fn: Any = None,
) -> OpenBaoClient:
    return OpenBaoClient.from_config(cfg, clock=clock, transport=transport, sleep_fn=sleep_fn)


@pytest.fixture(scope="session")
def app_cfg() -> AppConfig:
    return load_config()


@pytest.fixture
def frozen() -> FrozenClock:
    return FrozenClock(datetime(2026, 12, 12, 0, 0, 0, tzinfo=UTC))


@pytest.fixture(scope="session")
def hitl_ec_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


class TestOpenBaoSetupAndPort:
    def test_implements_async_secrets_port(
        self, app_cfg: AppConfig, frozen: FrozenClock, hitl_ec_key: ec.EllipticCurvePrivateKey
    ) -> None:
        tr = FakeOpenBaoTransport(hitl_ec_key)
        tr.valid_secret_ids.add("sid-plain")
        tr.kv_store["secret/data/keycloak/clients/web-app"] = {
            "data": {"data": {"client_secret": "s3kr3t-val"}}
        }
        client = _make_bao(app_cfg, tr, frozen)
        assert isinstance(client, SecretsPort)
        assert inspect.iscoroutinefunction(client.get_client_secret)
        assert inspect.iscoroutinefunction(client.get_db_credentials)
        assert inspect.iscoroutinefunction(client.sign_hitl_jws)
        assert inspect.iscoroutinefunction(client.get_transit_public_key_pem)
        assert inspect.iscoroutinefunction(client.get_audit_hmac_key)

        async def _run() -> None:
            await client.startup(
                AppRoleCredentials(
                    role_name="web-bff-role",
                    role_id="rid-web",
                    wrapped=False,
                    secret_id="sid-plain",
                ),
                start_background_tasks=False,
            )
            assert client.healthy is True
            assert await client.get_client_secret("web-app") == "s3kr3t-val"

        asyncio.run(_run())

    def test_approle_credentials_strict_validation(self, tmp_path: Path) -> None:
        p1 = tmp_path / "wrapped_good.json"
        p1.write_text(
            json.dumps(
                {
                    "role_name": "gw-role",
                    "role_id": "rid-1",
                    "wrapped_secret_id": "wrap-tok-1",
                    "wrapped": True,
                }
            ),
            encoding="utf-8",
        )
        c1 = load_approle_credentials(p1)
        assert c1.wrapped is True
        assert c1.wrapped_secret_id == "wrap-tok-1"

        p_bad = tmp_path / "bad.json"
        p_bad.write_text(
            json.dumps(
                {
                    "role_name": "gw-role",
                    "role_id": "rid-1",
                    "secret_id": "plain",
                    "wrapped_secret_id": "wrap",
                    "wrapped": True,
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(ValidationError):
            load_approle_credentials(p_bad)

    def test_wrapped_unwrap_then_single_use_login(
        self,
        app_cfg: AppConfig,
        frozen: FrozenClock,
        hitl_ec_key: ec.EllipticCurvePrivateKey,
        tmp_path: Path,
    ) -> None:
        tr = FakeOpenBaoTransport(hitl_ec_key)
        tr.wrapped_tokens["wrap-tok-abc"] = "unwrapped-sid-xyz"
        tr.valid_secret_ids.add("unwrapped-sid-xyz")
        tr.kv_store["secret/data/audit/hmac-key"] = {"data": {"data": {"key_hex": "ab" * 32}}}

        approle_file = tmp_path / "approle.json"
        approle_file.write_text(
            json.dumps(
                {
                    "role_name": "mcp-gateway-role",
                    "role_id": "rid-mgw",
                    "wrapped_secret_id": "wrap-tok-abc",
                    "wrapped": True,
                }
            ),
            encoding="utf-8",
        )
        client = _make_bao(app_cfg, tr, frozen)

        async def _run() -> None:
            await client.startup_from_file(approle_file, start_background_tasks=False)
            hk = await client.get_audit_hmac_key()
            assert len(hk) == 32

        asyncio.run(_run())
        assert tr.unwrap_count == 1
        assert tr.login_count == 1
        assert tr.calls[0][1] == "sys/wrapping/unwrap"
        assert tr.calls[0][2] == "wrap-tok-abc"
        assert tr.calls[1][1] == "auth/approle/login"


class TestTokenRenewalAndResilience:
    def test_periodic_renewal_over_2x_period_via_ticks(
        self, app_cfg: AppConfig, frozen: FrozenClock, hitl_ec_key: ec.EllipticCurvePrivateKey
    ) -> None:
        tr = FakeOpenBaoTransport(hitl_ec_key)
        tr.valid_secret_ids.add("sid-single-use")
        tr.kv_store["secret/data/keycloak/clients/ai-agent"] = {
            "data": {"data": {"client_secret": "sec-1"}}
        }
        client = _make_bao(app_cfg, tr, frozen)

        async def _run() -> None:
            await client.startup(
                AppRoleCredentials(
                    role_name="ai-agent-role",
                    role_id="rid-ag",
                    wrapped=False,
                    secret_id="sid-single-use",
                ),
                start_background_tasks=False,
            )
            for _ in range(5):
                frozen.advance(95)
                await client.run_maintenance_tick()
                assert await client.get_client_secret("ai-agent") == "sec-1"

        asyncio.run(_run())
        assert tr.login_count == 1
        assert tr.renew_count == 5
        assert tr.lookup_count == 5

    def test_background_maintenance_loop_renews_over_2x_period(
        self, app_cfg: AppConfig, frozen: FrozenClock, hitl_ec_key: ec.EllipticCurvePrivateKey
    ) -> None:
        tr = FakeOpenBaoTransport(hitl_ec_key)
        tr.valid_secret_ids.add("sid-bg")

        async def _run_bg() -> None:
            done = asyncio.Event()
            sleep_calls = 0

            async def _fake_sleep(secs: float) -> None:
                nonlocal sleep_calls
                assert secs > 0
                sleep_calls += 1
                frozen.advance(95)
                if sleep_calls >= 5:
                    done.set()
                await asyncio.sleep(0)

            bg_client = _make_bao(app_cfg, tr, frozen, sleep_fn=_fake_sleep)
            await bg_client.startup(
                AppRoleCredentials(
                    role_name="ai-agent-role",
                    role_id="rid-ag",
                    wrapped=False,
                    secret_id="sid-bg",
                ),
                start_background_tasks=True,
            )
            await asyncio.wait_for(done.wait(), timeout=2.0)
            await asyncio.sleep(0)
            await bg_client.aclose()

        asyncio.run(_run_bg())
        assert tr.login_count == 1
        assert tr.renew_count >= 4

    def test_transient_500_or_timeout_retries_within_ttl_and_recovers(
        self, app_cfg: AppConfig, frozen: FrozenClock, hitl_ec_key: ec.EllipticCurvePrivateKey
    ) -> None:
        """M-2 / P3: transient 500 or transport error retains token & retries until success."""
        tr = FakeOpenBaoTransport(hitl_ec_key)
        tr.valid_secret_ids.add("sid-retry")
        tr.kv_store["secret/data/keycloak/clients/web-app"] = {
            "data": {"data": {"client_secret": "sec-web"}}
        }
        client = _make_bao(app_cfg, tr, frozen)

        async def _run() -> None:
            await client.startup(
                AppRoleCredentials(
                    role_name="web-bff-role",
                    role_id="rid-web",
                    wrapped=False,
                    secret_id="sid-retry",
                ),
                start_background_tasks=False,
            )
            # First transient 500 at t=95s (85s TTL remaining)
            tr.force_renew_status = 500
            frozen.advance(95)
            tok1 = await client.ensure_token()
            assert tok1.startswith("hvs.periodic.")
            assert client.is_revoked is False
            assert client.healthy is True
            assert client.last_error is not None

            # Within retry cooldown (2s < renew_retry_seconds=5): no hammer retry
            frozen.advance(2)
            await client.ensure_token()
            assert tr.renew_count == 1

            # Past retry cooldown with transport error -> still retains valid token
            tr.force_renew_status = None
            tr.force_renew_error = SecretsUnavailable(
                "connect timeout", log_context={"endpoint": "auth/token/renew-self"}
            )
            frozen.advance(app_cfg.openbao.renew_retry_seconds)
            assert await client.get_client_secret("web-app") == "sec-web"
            assert tr.renew_count == 2
            assert client.is_revoked is False

            # Recovery on next retry clears last_error
            tr.force_renew_error = None
            frozen.advance(app_cfg.openbao.renew_retry_seconds)
            await client.run_maintenance_tick()
            assert tr.renew_count == 3
            assert client.last_error is None
            assert client.healthy is True

        asyncio.run(_run())
        assert tr.login_count == 1

    def test_sustained_transient_outage_fails_closed_at_ttl_expiry(
        self, app_cfg: AppConfig, frozen: FrozenClock, hitl_ec_key: ec.EllipticCurvePrivateKey
    ) -> None:
        tr = FakeOpenBaoTransport(hitl_ec_key)
        tr.valid_secret_ids.add("sid-expire")
        client = _make_bao(app_cfg, tr, frozen)

        async def _run() -> None:
            await client.startup(
                AppRoleCredentials(
                    role_name="web-bff-role",
                    role_id="rid-web",
                    wrapped=False,
                    secret_id="sid-expire",
                ),
                start_background_tasks=False,
            )
            tr.force_renew_status = 502
            frozen.advance(95)
            await client.ensure_token()
            assert client.is_revoked is False

            frozen.advance(90)  # total age = 185s >= 180s TTL
            with pytest.raises(SecretsUnavailable) as exc_exp:
                await client.ensure_token()
            assert exc_exp.value.http_status == 503
            assert client.is_revoked is True
            assert client.healthy is False

        asyncio.run(_run())

    def test_403_revocation_is_terminal_and_never_relogins(
        self, app_cfg: AppConfig, frozen: FrozenClock, hitl_ec_key: ec.EllipticCurvePrivateKey
    ) -> None:
        """Probe 8: renew-self -> 403 fails closed immediately (503) without re-login."""
        tr = FakeOpenBaoTransport(hitl_ec_key)
        tr.valid_secret_ids.add("sid-once")
        tr.kv_store["secret/data/keycloak/clients/web-app"] = {
            "data": {"data": {"client_secret": "sec-web"}}
        }
        client = _make_bao(app_cfg, tr, frozen)

        async def _run() -> None:
            await client.startup(
                AppRoleCredentials(
                    role_name="web-bff-role",
                    role_id="rid-web",
                    wrapped=False,
                    secret_id="sid-once",
                ),
                start_background_tasks=False,
            )
            tr.force_renew_status = 403
            frozen.advance(95)
            with pytest.raises(SecretsUnavailable) as exc1:
                await client.ensure_token()
            assert exc1.value.http_status == 503
            assert exc1.value.code == "SECRETS_UNAVAILABLE"
            assert client.is_revoked is True
            assert client.healthy is False

            frozen.advance(290)
            with pytest.raises(SecretsUnavailable):
                await client.get_client_secret("web-app")

        asyncio.run(_run())
        assert tr.login_count == 1
        assert tr.renew_count == 1


class TestDbLeasesAndMaintenanceHealth:
    def test_db_lease_shape_parsing_and_hotswap_rotation(
        self, app_cfg: AppConfig, frozen: FrozenClock, hitl_ec_key: ec.EllipticCurvePrivateKey
    ) -> None:
        tr = FakeOpenBaoTransport(hitl_ec_key)
        tr.valid_secret_ids.add("sid-db")
        client = _make_bao(app_cfg, tr, frozen)
        swapped_leases: list[DbLease] = []

        async def _on_swap(lease: DbLease) -> None:
            swapped_leases.append(lease)

        client.set_db_lease_change_callback(_on_swap, role="tickets-api-role")

        async def _run() -> None:
            await client.startup(
                AppRoleCredentials(
                    role_name="tickets-api-role",
                    role_id="rid-tapi",
                    wrapped=False,
                    secret_id="sid-db",
                ),
                start_background_tasks=False,
            )
            lease1 = await client.get_db_credentials("tickets-api-role")
            assert lease1.lease_id == "database/creds/tickets-api-role/lease-1"
            assert lease1.ttl_seconds == 180

            frozen.advance(125)
            await client.run_maintenance_tick()
            assert len(swapped_leases) == 2
            assert swapped_leases[1].lease_id == "database/creds/tickets-api-role/lease-2"

        asyncio.run(_run())

    def test_malformed_db_and_kv_shapes_raise_redacted_secrets_unavailable(
        self, app_cfg: AppConfig, frozen: FrozenClock, hitl_ec_key: ec.EllipticCurvePrivateKey
    ) -> None:
        tr = FakeOpenBaoTransport(hitl_ec_key)
        tr.valid_secret_ids.add("sid-bad-shapes")
        client = _make_bao(app_cfg, tr, frozen)

        async def _run() -> None:
            await client.startup(
                AppRoleCredentials(
                    role_name="tickets-api-role",
                    role_id="rid-tapi",
                    wrapped=False,
                    secret_id="sid-bad-shapes",
                ),
                start_background_tasks=False,
            )
            tr.custom_responses[("GET", "database/creds/bad-role")] = (
                200,
                {"data": {"username": "u", "password": "p"}},
            )
            with pytest.raises(SecretsUnavailable, match="lease_id") as exc_db:
                await client.get_db_credentials("bad-role")
            _, env_db = service_error_to_http(exc_db.value, "corr-db")
            assert "database/creds/bad-role" not in json.dumps(env_db)

            tr.kv_store["secret/data/keycloak/clients/flat"] = {"data": {"client_secret": "x"}}
            with pytest.raises(SecretsUnavailable, match="KV v2") as exc_kv:
                await client.get_client_secret("flat")
            _, env_kv = service_error_to_http(exc_kv.value, "corr-kv")
            assert "secret/data/" not in json.dumps(env_kv)

        asyncio.run(_run())

    def test_hotswap_callback_exception_keeps_maintenance_loop_alive(
        self,
        app_cfg: AppConfig,
        frozen: FrozenClock,
        hitl_ec_key: ec.EllipticCurvePrivateKey,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """M-3 / P4: RuntimeError in hot-swap callback is logged and does NOT kill renewal loop."""
        tr = FakeOpenBaoTransport(hitl_ec_key)
        tr.valid_secret_ids.add("sid-cb-err")

        async def _flaky_cb(_lease: DbLease) -> None:
            if state["fail"]:
                raise RuntimeError("asyncpg pool closed")

        state = {"fail": True}

        async def _run() -> None:
            done = asyncio.Event()
            recovered = asyncio.Event()
            ticks = 0

            async def _fake_sleep(_secs: float) -> None:
                nonlocal ticks
                ticks += 1
                if ticks <= 3:
                    frozen.advance(95)
                if ticks == 3:
                    done.set()
                elif not state["fail"] and ticks > 4:
                    recovered.set()
                await asyncio.sleep(0)

            client = _make_bao(app_cfg, tr, frozen, sleep_fn=_fake_sleep)
            client.set_db_lease_change_callback(_flaky_cb, role="tickets-api-role")
            await client.startup(
                AppRoleCredentials(
                    role_name="tickets-api-role",
                    role_id="rid-tapi",
                    wrapped=False,
                    secret_id="sid-cb-err",
                ),
                start_background_tasks=True,
            )
            await client.get_db_credentials("tickets-api-role")
            assert client.healthy is False
            assert client.last_error is not None and "asyncpg pool closed" in client.last_error

            await asyncio.wait_for(done.wait(), timeout=2.0)
            await asyncio.sleep(0)
            assert client.healthy is False
            assert client._last_token_error is None

            state["fail"] = False
            await asyncio.wait_for(recovered.wait(), timeout=2.0)
            await client.get_db_credentials("tickets-api-role")
            assert client.healthy is True
            assert client.last_error is None
            await client.aclose()

        with caplog.at_level("ERROR"):
            asyncio.run(_run())
        assert tr.renew_count >= 2
        assert "tickets-api-role" in caplog.text

    def test_unexpected_maintenance_crash_sets_unhealthy_and_logs(
        self,
        app_cfg: AppConfig,
        frozen: FrozenClock,
        hitl_ec_key: ec.EllipticCurvePrivateKey,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        tr = FakeOpenBaoTransport(hitl_ec_key)
        tr.valid_secret_ids.add("sid-crash")

        async def _run() -> None:
            async def _boom_sleep(_secs: float) -> None:
                raise ZeroDivisionError("unexpected loop failure")

            client = _make_bao(app_cfg, tr, frozen, sleep_fn=_boom_sleep)
            await client.startup(
                AppRoleCredentials(
                    role_name="tickets-api-role",
                    role_id="rid-tapi",
                    wrapped=False,
                    secret_id="sid-crash",
                ),
                start_background_tasks=True,
            )
            await asyncio.sleep(0.05)
            assert client.healthy is False
            assert client.last_error is not None and "unexpected loop failure" in client.last_error
            await client.aclose()

        with caplog.at_level("ERROR"):
            asyncio.run(_run())
        assert "terminated unexpectedly" in caplog.text


class TestTransitJwsAndLeases:
    def _make_claims(self, cfg: AppConfig, clock: FrozenClock) -> HitlAssertionClaims:
        now_ts = int(clock.now().timestamp())
        return HitlAssertionClaims(
            iss="mcp-gateway",
            aud="tickets-api",
            jti="hitl-001",
            sub="bob",
            ticket_id="T-002",
            amount_cents=4000,
            reason_sha256="ab" * 32,
            iat=now_ts,
            exp=now_ts + cfg.hitl.assertion_ttl_seconds,
        )

    def test_transit_sign_caches_key_version_and_verifies_across_rotation(
        self, app_cfg: AppConfig, frozen: FrozenClock, hitl_ec_key: ec.EllipticCurvePrivateKey
    ) -> None:
        """L-2: sign_hitl_jws caches key version; verify_hitl_jws handles v1 & rotated v2."""
        tr = FakeOpenBaoTransport(hitl_ec_key)
        tr.valid_secret_ids.add("sid-transit")
        client = _make_bao(app_cfg, tr, frozen)
        claims = self._make_claims(app_cfg, frozen)

        async def _run() -> None:
            await client.startup(
                AppRoleCredentials(
                    role_name="mcp-gateway-role",
                    role_id="rid-mgw",
                    wrapped=False,
                    secret_id="sid-transit",
                ),
                start_background_tasks=False,
            )
            jws_v1 = await client.sign_hitl_jws(claims)
            jws_v1_again = await client.sign_hitl_jws(claims)
            assert tr.transit_key_get_count == 1  # cached across signs
            assert pyjwt.get_unverified_header(jws_v1) == {
                "alg": "ES256",
                "typ": "JWT",
                "kid": "hitl-assertion-v1",
            }
            assert pyjwt.get_unverified_header(jws_v1_again)["kid"] == "hitl-assertion-v1"

            # Rotate key in OpenBao and expire Transit key cache TTL while maintaining token
            tr.rotate_transit_key()
            for _ in range(3):
                frozen.advance(105)
                await client.run_maintenance_tick()
            claims_v2 = claims.model_copy(
                update={
                    "jti": "hitl-002",
                    "iat": int(frozen.now().timestamp()),
                    "exp": int(frozen.now().timestamp()) + app_cfg.hitl.assertion_ttl_seconds,
                }
            )
            jws_v2 = await client.sign_hitl_jws(claims_v2)
            assert pyjwt.get_unverified_header(jws_v2)["kid"] == "hitl-assertion-v2"

            keys_map = await client.get_transit_public_keys("hitl-assertion")
            assert set(keys_map.keys()) == {1, 2}

            # In-flight v1 signature still verifies when fresh, and v2 verifies too
            frozen_v1 = FrozenClock(datetime(2026, 12, 12, 0, 0, 10, tzinfo=UTC))
            verified_v1 = verify_hitl_jws(
                jws_v1,
                keys_map,
                expected_issuer="mcp-gateway",
                expected_audience="tickets-api",
                clock=frozen_v1,
                leeway_seconds=app_cfg.oidc.jwt_leeway_seconds,
            )
            assert verified_v1 == claims

            verified_v2 = verify_hitl_jws(
                jws_v2,
                keys_map,
                expected_issuer="mcp-gateway",
                expected_audience="tickets-api",
                clock=frozen,
                leeway_seconds=app_cfg.oidc.jwt_leeway_seconds,
            )
            assert verified_v2 == claims_v2

            # Tampered payload fails signature check
            parts = jws_v2.split(".")
            bad_payload = (
                base64.urlsafe_b64encode(
                    json.dumps({**claims_v2.model_dump(mode="json"), "amount_cents": 999999}).encode()
                )
                .rstrip(b"=")
                .decode("ascii")
            )
            with pytest.raises(TokenInvalid):
                verify_hitl_jws(
                    f"{parts[0]}.{bad_payload}.{parts[2]}",
                    keys_map,
                    expected_issuer="mcp-gateway",
                    expected_audience="tickets-api",
                    clock=frozen,
                    leeway_seconds=0,
                )

            # Expired JWS fails
            frozen.advance(app_cfg.hitl.assertion_ttl_seconds + app_cfg.oidc.jwt_leeway_seconds + 1)
            with pytest.raises(TokenInvalid, match="expired"):
                verify_hitl_jws(
                    jws_v2,
                    keys_map,
                    expected_issuer="mcp-gateway",
                    expected_audience="tickets-api",
                    clock=frozen,
                    leeway_seconds=app_cfg.oidc.jwt_leeway_seconds,
                )

        asyncio.run(_run())

    def test_revoke_lease_and_redacted_error_on_403(
        self, app_cfg: AppConfig, frozen: FrozenClock, hitl_ec_key: ec.EllipticCurvePrivateKey
    ) -> None:
        tr = FakeOpenBaoTransport(hitl_ec_key)
        tr.valid_secret_ids.add("sid-revoke")
        client = _make_bao(app_cfg, tr, frozen)

        async def _run() -> None:
            await client.startup(
                AppRoleCredentials(
                    role_name="tester-role",
                    role_id="rid-tester",
                    wrapped=False,
                    secret_id="sid-revoke",
                ),
                start_background_tasks=False,
            )
            await client.revoke_lease("database/creds/tickets-api-role/lease-1")
            assert tr.revoked_leases == ["database/creds/tickets-api-role/lease-1"]

            tr.custom_responses[("PUT", "sys/leases/revoke")] = (403, {"errors": ["denied"]})
            with pytest.raises(SecretsUnavailable) as exc_rev:
                await client.revoke_lease("database/creds/tickets-api-role/lease-secret-99")
            _, env = service_error_to_http(exc_rev.value, "corr-rev")
            assert "lease-secret-99" not in json.dumps(env)

        asyncio.run(_run())

    def test_http_openbao_transport_wire_headers_and_paths(self) -> None:
        seen: list[tuple[str, str, str | None]] = []

        def _handler(request: httpx.Request) -> httpx.Response:
            seen.append((request.method, request.url.path, request.headers.get("x-vault-token")))
            if request.url.path == "/v1/sys/leases/revoke":
                return httpx.Response(204)
            return httpx.Response(200, json={"data": {"ttl": 120}})

        async def _run() -> None:
            async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as hc:
                tr = HttpOpenBaoTransport(
                    base_url="http://openbao:8200", timeout_seconds=5.0, client=hc
                )
                st1, body1 = await tr.request("GET", "auth/token/lookup-self", token="hvs.tok")
                assert st1 == 200 and body1 == {"data": {"ttl": 120}}
                st2, body2 = await tr.request(
                    "PUT", "sys/leases/revoke", token="hvs.tok", json_body={"lease_id": "l1"}
                )
                assert st2 == 204 and body2 is None

        asyncio.run(_run())
        assert seen == [
            ("GET", "/v1/auth/token/lookup-self", "hvs.tok"),
            ("PUT", "/v1/sys/leases/revoke", "hvs.tok"),
        ]
