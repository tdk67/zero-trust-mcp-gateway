"""Lab-mode fixture & epoch reset CLI (`NFR-6`, <= 10s)."""

from __future__ import annotations

import argparse
import asyncio
import sys
import time
import uuid
from pathlib import Path
from typing import Any

import httpx

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.shared.config import AppConfig, load_config, validate_required_env  # noqa: E402
from src.shared.oidc_pkce import headless_pkce_login_from_config  # noqa: E402
from src.shared.openbao_client import OpenBaoClient  # noqa: E402
from src.shared.ports import SystemClock  # noqa: E402


async def _fetch_lab_admin_secret_from_openbao(cfg: AppConfig) -> str:
    approle_path = Path(cfg.openbao.secrets_dir) / "approle.json"
    async with OpenBaoClient.from_config(cfg, clock=SystemClock()) as bao:
        await bao.startup_from_file(approle_path, start_background_tasks=False)
        return await bao.get_client_secret(cfg.oidc.client_ids.lab_admin)


def _read_lab_admin_secret_from_openbao(cfg: AppConfig) -> str:
    return asyncio.run(_fetch_lab_admin_secret_from_openbao(cfg))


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
    lab_admin_cid = cfg.oidc.client_ids.lab_admin
    tickets_api_aud = cfg.apisix.audience_client_id
    client_secret = lab_admin_secret or _read_lab_admin_secret_from_openbao(cfg)
    tok = headless_pkce_login_from_config(
        cfg,
        client_secret=client_secret,
        username=lab_admin_cid,
        password=pw,
        scope=f"openid aud-{tickets_api_aud} tickets:admin_reset",
        client_id=lab_admin_cid,
    )["access_token"]

    base = (apisix_base_url or f"http://{cfg.services.apisix.host}:{cfg.services.apisix.port}").rstrip("/")
    started = time.monotonic()
    resp = httpx.post(
        f"{base}/api/v1/admin/reset",
        headers={
            "Authorization": f"Bearer {tok}",
            "Idempotency-Key": f"reset-{uuid.uuid4().hex}",
        },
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
