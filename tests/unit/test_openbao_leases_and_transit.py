"""Unit tests for OpenBao DB leases, maintenance health, Transit JWS, and internal auth key."""

from __future__ import annotations

import asyncio
import base64
import json
import secrets
from datetime import UTC, datetime

import httpx
import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from src.shared.config import AppConfig, load_config
from src.shared.errors import SecretsUnavailable, TokenInvalid, service_error_to_http
from src.shared.openbao_client import (
    AppRoleCredentials,
    HttpOpenBaoTransport,
    verify_hitl_jws,
)
from src.shared.schemas import DbLease, HitlAssertionClaims
from tests.support.clocks import FrozenClock
from tests.unit._openbao_fixtures import (
    FakeOpenBaoTransport,
    _make_bao,
)


@pytest.fixture(scope="session")
def app_cfg() -> AppConfig:
    return load_config()


@pytest.fixture
def frozen() -> FrozenClock:
    return FrozenClock(datetime(2026, 12, 12, 0, 0, 0, tzinfo=UTC))


@pytest.fixture(scope="session")
def hitl_ec_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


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

class TestInternalAuthKeyAndLeaseTracking:
    def test_get_scheduler_internal_auth_key_reads_and_validates(
        self, app_cfg: AppConfig, frozen: FrozenClock, hitl_ec_key: ec.EllipticCurvePrivateKey
    ) -> None:
        transport = FakeOpenBaoTransport(hitl_ec_key)
        expected_hex = secrets.token_hex(32)
        kv_key = f"secret/data/{app_cfg.openbao.scheduler_internal_auth_kv_path}"
        transport.kv_store[kv_key] = {"data": {"data": {"key_hex": expected_hex}}}
        sid = "sid-internal-1"
        transport.valid_secret_ids.add(sid)
        bao = _make_bao(app_cfg, transport, frozen)

        async def _run() -> bytes:
            await bao.startup(
                AppRoleCredentials(
                    role_id="r1",
                    secret_id=sid,
                    wrapped=False,
                    role_name="mcp-gateway-role",
                ),
                start_background_tasks=False,
            )
            return await bao.get_scheduler_internal_auth_key()

        assert asyncio.run(_run()) == bytes.fromhex(expected_hex)

        lease = DbLease(lease_id="lease-reg-1", username="u", password="p", ttl_seconds=180)
        assert bao.current_db_lease("scheduler-role") is None
        bao.register_db_lease("scheduler-role", lease)
        assert bao.current_db_lease("scheduler-role") == lease
