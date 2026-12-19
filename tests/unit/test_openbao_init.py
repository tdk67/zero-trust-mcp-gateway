"""Unit tests for T-02b-2: Keycloak client-secret sync, KV v2 storage, and wrapped tmpfs delivery."""

from __future__ import annotations

import json
import os
import secrets
import stat
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from scripts import openbao_init
from scripts.openbao_init import (
    KeycloakAdminSyncPort,
    main,
    provision_all,
)
from src.shared.config import load_config
from tests.unit.test_openbao_roles import FakeOpenBaoAdminClient


class FakeKeycloakAdminSyncClient:
    """In-memory KeycloakAdminSyncPort double recording client-secret & password syncs."""

    def __init__(self, timeline: list[tuple[str, str]] | None = None) -> None:
        self.client_secrets: dict[str, str] = {}
        self.user_passwords: dict[str, str] = {}
        self.timeline = timeline if timeline is not None else []

    def set_client_secret(self, client_id: str, secret: str) -> None:
        self.client_secrets[client_id] = secret
        self.timeline.append(("kc.set_client_secret", client_id))

    def set_user_password(self, username: str, password: str) -> None:
        self.user_passwords[username] = password
        self.timeline.append(("kc.set_user_password", username))


def test_fake_keycloak_sync_satisfies_port() -> None:
    assert isinstance(FakeKeycloakAdminSyncClient(), KeycloakAdminSyncPort)


def test_provision_all_default_syncs_secrets_orders_wrapping_last_and_is_idempotent(
    tmp_path: Path,
) -> None:
    cfg = load_config(profile="default")
    timeline: list[tuple[str, str]] = []
    bao = FakeOpenBaoAdminClient(timeline=timeline)
    kc = FakeKeycloakAdminSyncClient(timeline=timeline)
    secrets_dir = tmp_path / "openbao-secrets"
    pg_pw = secrets.token_urlsafe(16)
    demo_pw = secrets.token_urlsafe(16)

    summary = provision_all(
        openbao=bao,
        keycloak=kc,
        cfg=cfg,
        postgres_password=pg_pw,
        demo_user_password=demo_pw,
        secrets_dir=secrets_dir,
    )

    expected_clients = {"web-app", "ai-agent", "agent-scheduler", "mcp-gateway", "tickets-mcp-server"}
    assert set(summary["synced"]["clients"]) == expected_clients
    assert set(kc.client_secrets.keys()) == expected_clients
    assert len(set(kc.client_secrets.values())) == len(expected_clients)
    for cid in expected_clients:
        kv_doc = bao.store[f"secret/data/keycloak/clients/{cid}"]
        assert kv_doc["data"]["client_secret"] == kc.client_secrets[cid]
        assert len(kv_doc["data"]["client_secret"]) >= 32

    # Bearer-only and lab-only clients are excluded
    for excluded_cid in (
        "tickets-api",
        "agent-scheduler-api",
        "mcp-gateway-hitl",
        "mcp-gateway-telemetry",
        "lab-admin",
        "test-short-ttl",
    ):
        assert excluded_cid not in kc.client_secrets

    # Local demo user passwords pushed for non-lab users only
    assert set(kc.user_passwords.keys()) == {"alice", "charlie", "diana", "bob", "erin"}
    assert "lab-admin" not in kc.user_passwords
    assert all(pw == demo_pw for pw in kc.user_passwords.values())

    # Wrapped secret_id files written for all 6 services (no tester in default profile)
    expected_services = {
        "web-bff",
        "ai-agent",
        "agent-scheduler",
        "mcp-gateway",
        "tickets-mcp-server",
        "tickets-api",
    }
    assert set(summary["delivered"].keys()) == expected_services
    assert not (secrets_dir / "tester" / "approle.json").exists()

    for svc in expected_services:
        approle_file = secrets_dir / svc / "approle.json"
        assert approle_file.exists()
        mode = stat.S_IMODE(approle_file.stat().st_mode)
        if os.name == "nt":
            assert not (mode & stat.S_IWUSR)
        else:
            assert mode == 0o400
        payload = json.loads(approle_file.read_text(encoding="utf-8"))
        assert payload["wrapped"] is True
        assert payload["role_id"].startswith("role-id-")
        assert payload["wrapped_secret_id"].startswith("wrapped-")
        assert "secret_id" not in payload

    assert all(wrap_ttl == 120 for _, wrap_ttl in bao.secret_id_requests)

    # I-2 ordering invariant: wrapped secret_ids are generated strictly AFTER Keycloak sync completes
    last_kc_idx = max(idx for idx, (op, _) in enumerate(timeline) if op.startswith("kc."))
    first_deliver_idx = min(
        idx for idx, (op, _) in enumerate(timeline) if op in ("openbao.read_role_id", "openbao.create_secret_id")
    )
    assert first_deliver_idx > last_kc_idx

    # Idempotent re-run reuses existing KV v2 secrets and overwrites read-only approle.json cleanly
    first_secrets = dict(kc.client_secrets)
    provision_all(
        openbao=bao,
        keycloak=kc,
        cfg=cfg,
        postgres_password=pg_pw,
        demo_user_password=demo_pw,
        secrets_dir=secrets_dir,
    )
    assert kc.client_secrets == first_secrets


def test_provision_all_test_profile_includes_lab_entities_and_unwrapped_tester(
    tmp_path: Path,
) -> None:
    cfg = load_config(profile="test")
    bao = FakeOpenBaoAdminClient()
    kc = FakeKeycloakAdminSyncClient()
    secrets_dir = tmp_path / "openbao-secrets"

    summary = provision_all(
        openbao=bao,
        keycloak=kc,
        cfg=cfg,
        postgres_password=secrets.token_urlsafe(16),
        demo_user_password=secrets.token_urlsafe(16),
        secrets_dir=secrets_dir,
    )

    assert set(kc.client_secrets.keys()) == {
        "web-app",
        "ai-agent",
        "agent-scheduler",
        "mcp-gateway",
        "tickets-mcp-server",
        "lab-admin",
        "test-short-ttl",
    }
    assert set(kc.user_passwords.keys()) == {"alice", "charlie", "diana", "bob", "erin", "lab-admin"}
    assert "tester" in summary["delivered"]

    tester_payload = json.loads((secrets_dir / "tester" / "approle.json").read_text(encoding="utf-8"))
    assert tester_payload["wrapped"] is False
    assert tester_payload["role_name"] == "tester-role"
    assert tester_payload["secret_id"].startswith("secret-id-tester-role-")
    assert "wrapped_secret_id" not in tester_payload

    wrap_by_role = dict(bao.secret_id_requests)
    assert wrap_by_role["tester-role"] is None
    assert wrap_by_role["web-bff-role"] == 120


def test_cli_main_fails_fast_on_missing_env_and_uses_explicit_cli_flags(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    root_tok = secrets.token_urlsafe(16)
    pg_pw = secrets.token_urlsafe(16)
    monkeypatch.delenv("KEYCLOAK_ADMIN_PASSWORD", raising=False)
    monkeypatch.delenv("LAB_DEMO_USER_PASSWORD", raising=False)
    monkeypatch.setenv("OPENBAO_ROOT_TOKEN", root_tok)
    monkeypatch.setenv("POSTGRES_PASSWORD", pg_pw)

    with pytest.raises(ValidationError) as exc_info:
        main(["--profile", "default"])
    assert root_tok not in str(exc_info.value)
    assert pg_pw not in str(exc_info.value)

    seen_urls: dict[str, str] = {}

    seen_kc_args: dict[str, Any] = {}

    class StubBao(FakeOpenBaoAdminClient):
        def __init__(self, base_url: str, root_token: str, timeout_seconds: float) -> None:
            super().__init__()
            assert root_token
            assert timeout_seconds > 0
            seen_urls["openbao_url"] = base_url

        def __enter__(self) -> StubBao:
            return self

        def __exit__(self, *_: object) -> None:
            pass

    class StubKc(FakeKeycloakAdminSyncClient):
        def __init__(
            self,
            base_url: str,
            realm: str,
            admin_password: str,
            timeout_seconds: float,
            admin_realm: str,
            admin_client_id: str,
            admin_username: str,
        ) -> None:
            super().__init__()
            assert realm and admin_password and timeout_seconds > 0
            seen_urls["keycloak_url"] = base_url
            seen_kc_args["admin_realm"] = admin_realm
            seen_kc_args["admin_client_id"] = admin_client_id
            seen_kc_args["admin_username"] = admin_username

        def __enter__(self) -> StubKc:
            return self

        def __exit__(self, *_: object) -> None:
            pass

    monkeypatch.setattr(openbao_init, "HttpOpenBaoAdminClient", StubBao)
    monkeypatch.setattr(openbao_init, "HttpKeycloakAdminSyncClient", StubKc)
    monkeypatch.setenv("OPENBAO_URL", "http://should-be-ignored:9999")
    monkeypatch.setenv("KEYCLOAK_ADMIN_PASSWORD", secrets.token_urlsafe(16))
    monkeypatch.setenv("LAB_DEMO_USER_PASSWORD", secrets.token_urlsafe(16))

    secrets_dir = tmp_path / "cli-secrets"
    rc = main(
        [
            "--profile",
            "test",
            "--openbao-url",
            "http://127.0.0.1:8200",
            "--keycloak-url",
            "http://127.0.0.1:8080",
            "--secrets-dir",
            str(secrets_dir),
        ]
    )
    assert rc == 0
    assert seen_urls == {
        "openbao_url": "http://127.0.0.1:8200",
        "keycloak_url": "http://127.0.0.1:8080",
    }
    cfg = load_config(profile="test")
    assert seen_kc_args == {
        "admin_realm": cfg.services.keycloak.admin_realm,
        "admin_client_id": cfg.services.keycloak.admin_client_id,
        "admin_username": cfg.services.keycloak.admin_username,
    }
    assert (secrets_dir / "tester" / "approle.json").exists()


def test_sync_keycloak_secrets_fails_fast_on_malformed_kv_v2_shape(tmp_path: Path) -> None:
    cfg = load_config(profile="default")
    bao = FakeOpenBaoAdminClient()
    kc = FakeKeycloakAdminSyncClient()
    # Flat payload lacking nested KV v2 data.data must raise ValueError instead of regenerating
    bao.write("secret/data/keycloak/clients/web-app", {"client_secret": "flat-malformed"})

    with pytest.raises(ValueError, match="KV v2 read response shape"):
        provision_all(
            openbao=bao,
            keycloak=kc,
            cfg=cfg,
            postgres_password=secrets.token_urlsafe(16),
            demo_user_password=secrets.token_urlsafe(16),
            secrets_dir=tmp_path / "secrets",
        )
