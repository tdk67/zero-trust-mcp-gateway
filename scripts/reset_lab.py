"""Lab-mode fixture & epoch reset CLI (`NFR-6`, <= 10s)."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

import httpx

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.shared.config import AppConfig, load_config, validate_required_env  # noqa: E402
from tests.support.oidc_harness import headless_pkce_login  # noqa: E402


def _read_lab_admin_secret_from_openbao(cfg: AppConfig) -> str:
    approle_path = Path(cfg.openbao.secrets_dir) / "approle.json"
    creds = json.loads(approle_path.read_text(encoding="utf-8"))
    ar_mount = cfg.openbao.approle_mount.strip("/")
    kv_mount = cfg.openbao.kv_mount.strip("/")
    kc_prefix = cfg.openbao.keycloak_clients_kv_prefix.strip("/")
    timeout = float(cfg.timeouts.http_seconds)

    with httpx.Client(base_url=cfg.openbao.url.rstrip("/"), timeout=timeout) as bao:
        login = bao.post(
            f"/v1/auth/{ar_mount}/login",
            json={"role_id": creds["role_id"], "secret_id": creds["secret_id"]},
        )
        login.raise_for_status()
        bao_token = login.json()["auth"]["client_token"]
        secret_resp = bao.get(
            f"/v1/{kv_mount}/data/{kc_prefix}/lab-admin",
            headers={"X-Vault-Token": bao_token},
        )
        secret_resp.raise_for_status()
        secret = secret_resp.json()["data"]["data"]["client_secret"]
        if not isinstance(secret, str) or not secret:
            raise RuntimeError("Missing lab-admin client_secret in OpenBao KV")
        return secret


def reset_lab_via_api(
    cfg: AppConfig,
    *,
    apisix_base_url: str | None = None,
    lab_admin_secret: str | None = None,
    demo_password: str | None = None,
) -> dict[str, Any]:
    """Authenticate as `lab-admin` and execute `POST /api/v1/admin/reset` via APISIX."""
    if not cfg.lab_mode:
        raise RuntimeError(f"reset_lab requires lab_mode=true (got profile={cfg.profile!r})")

    pw = demo_password or validate_required_env(["LAB_DEMO_USER_PASSWORD"])["LAB_DEMO_USER_PASSWORD"]
    client_secret = lab_admin_secret or _read_lab_admin_secret_from_openbao(cfg)
    tok = headless_pkce_login(
        cfg,
        client_secret,
        "lab-admin",
        pw,
        scope="openid aud-tickets-api tickets:admin_reset",
        client_id="lab-admin",
    )["access_token"]

    base = (apisix_base_url or f"http://{cfg.services.apisix.host}:{cfg.services.apisix.port}").rstrip("/")
    started = time.monotonic()
    resp = httpx.post(
        f"{base}/api/v1/admin/reset",
        headers={"Authorization": f"Bearer {tok}"},
        timeout=float(cfg.timeouts.http_seconds),
    )
    elapsed = time.monotonic() - started
    if resp.status_code != 200:
        raise RuntimeError(f"Lab reset failed ({resp.status_code}): {resp.text}")
    payload = resp.json()
    payload["elapsed_seconds"] = round(elapsed, 3)
    return payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", default="test", help="Config profile (default: test).")
    parser.add_argument("--apisix-url", default=None, help="Optional APISIX base URL override.")
    args = parser.parse_args(argv)

    cfg = load_config(profile=args.profile)
    result = reset_lab_via_api(cfg, apisix_base_url=args.apisix_url)
    print(f"Lab reset complete: lab_run_id={result['lab_run_id']} in {result['elapsed_seconds']}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
