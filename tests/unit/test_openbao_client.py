"""Unit tests for T-03a: OpenBaoClient (unwrap, resilient renewal, health, Transit JWS)."""

from __future__ import annotations

import asyncio
import inspect
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import ValidationError

from src.shared.config import AppConfig, load_config
from src.shared.errors import SecretsUnavailable
from src.shared.openbao_client import (
    AppRoleCredentials,
    load_approle_credentials,
)
from src.shared.ports import SecretsPort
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


