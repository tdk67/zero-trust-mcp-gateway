"""Shared async OpenBao client (SecretsPort).

Periodic AppRole token management, KV v2 reads, database credential leases,
Transit JWS signing, and HMAC key retrieval.
"""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from src.shared.ports import ClockPort, SecretsPort, SystemClock
from src.shared.schemas import DbLease, HitlAssertionClaims

log = logging.getLogger(__name__)


def unwrap_secret_id(approle_path: str) -> dict[str, Any]:
    """Read a per-service approle.json written by openbao-init."""
    payload = json.loads(Path(approle_path).read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"Invalid approle.json shape at {approle_path}")
    return payload


_REFRESH_WINDOW = 60   # seconds before expiry to attempt renew-self
_LOGIN_WINDOW = 180    # seconds before expiry to do a full AppRole login


class OpenBaoClient:
    """Async runtime OpenBao adapter implementing SecretsPort.

    Caller **must** call ``initialize_approle()`` with credentials from a
    tmpfs ``approle.json`` before first use.
    """

    def __init__(
        self,
        *,
        openbao_url: str,
        approle_mount: str,
        kv_mount: str,
        database_mount: str,
        transit_mount: str,
        clock: ClockPort | None = None,
        http_seconds: float = 15.0,
        hitl_key_name: str = "hitl-assertion",
        _http: Any = None,  # injected fake for tests
    ) -> None:
        self._approle_mount = approle_mount.strip("/")
        self._kv = kv_mount.strip("/")
        self._db = database_mount.strip("/")
        self._transit = transit_mount.strip("/")
        self._hitl_key = hitl_key_name
        self._clock = clock or SystemClock()
        self._http_seconds = http_seconds
        self._http = _http

        self._role_id: str | None = None
        self._secret_id: str | None = None
        self._wrapped: bool = False
        self._token: str | None = None
        self._token_issued_at: float = 0.0
        self._db_lease_change_cb: Callable[[DbLease], Awaitable[None]] | None = None

    # ------------------------------------------------------------------
    #  SecretsPort
    # ------------------------------------------------------------------

    async def get_client_secret(self, client_id: str) -> str:
        data = await self._read_kv(f"keycloak/clients/{client_id}")
        val = data.get("client_secret")
        if not isinstance(val, str) or not val:
            raise RuntimeError("UNAVAILABLE: missing client_secret")
        return val

    async def get_db_credentials(self, role: str) -> DbLease:
        await self._ensure_token()
        body = await self._http_read(f"{self._db}/creds/{role}")
        if body is None:
            raise RuntimeError(f"UNAVAILABLE: DB creds empty for {role}")
        dd = body.get("data", body)
        lease = DbLease(
            username=dd["username"],
            password=dd["password"],
            lease_id=dd.get("lease_id", f"{self._db}/creds/{role}/unknown"),
            ttl_seconds=dd.get("ttl_seconds", 180),
        )
        if self._db_lease_change_cb:
            await self._db_lease_change_cb(lease)
        return lease

    async def sign_hitl_jws(self, claims: HitlAssertionClaims) -> str:
        await self._ensure_token()
        return await self._http_sign(
            key_name=self._hitl_key, payload=claims.model_dump()
        )

    async def get_transit_public_key_pem(self, key_name: str) -> str:
        body = await self._http_read(
            f"{self._transit}/keys/{key_name}/public-key-pem"
        )
        if body is None:
            raise RuntimeError(f"UNAVAILABLE: no public key for {key_name}")
        dd = body.get("data", body)
        return dd.get("public_key", "")

    async def get_audit_hmac_key(self) -> bytes:
        data = await self._read_kv("audit/hmac-key")
        hex_key = data.get("key_hex")
        if not isinstance(hex_key, str) or len(hex_key) < 1:
            raise RuntimeError("UNAVAILABLE: missing audit HMAC key")
        return bytes.fromhex(hex_key)

    async def revoke_lease(self, lease_id: str) -> None:
        await self._ensure_token()
        await self._http_post(
            f"{self._db}/revoke-lease/{lease_id.strip('/')}"
        )

    # ------------------------------------------------------------------
    #  DB lease callback
    # ------------------------------------------------------------------

    def set_db_lease_change_callback(
        self, cb: Callable[[DbLease], Awaitable[None]] | None = None
    ) -> None:
        self._db_lease_change_cb = cb

    # ------------------------------------------------------------------
    #  AppRole initialization
    # ------------------------------------------------------------------

    def initialize_approle(
        self,
        role_id: str,
        secret_id: str | None = None,
        wrapped_secret_id: str | None = None,
        wrapped: bool = False,
    ) -> None:
        self._role_id = role_id
        self._secret_id = wrapped_secret_id if wrapped else secret_id
        self._wrapped = wrapped
        self._token = None

    # ------------------------------------------------------------------
    #  Token lifecycle
    # ------------------------------------------------------------------

    async def _ensure_token(self) -> None:
        now_ts = self._clock.now().timestamp()
        if self._token and now_ts - self._token_issued_at < _REFRESH_WINDOW:
            return
        if self._token and now_ts - self._token_issued_at < _LOGIN_WINDOW:
            try:
                await self._http_post("auth/token/renew-self")
                self._token_issued_at = now_ts
                return
            except Exception:
                log.warning("renew-self failed, falling back to AppRole login")
        await self._approle_login()

    async def _approle_login(self) -> None:
        if not self._role_id or not self._secret_id:
            raise RuntimeError(
                "UNAVAILABLE: AppRole credentials not set. "
                "Call initialize_approle() first."
            )
        body: dict[str, Any] = {
            "role_id": self._role_id,
            "secret_id": self._secret_id,
        }
        if self._wrapped:
            body["use_wrapped_token"] = True
        resp = await self._http_post(
            f"auth/{self._approle_mount}/login", body
        )
        at = resp.get("auth", {})
        token = at.get("client_token") or resp.get("token")
        if not isinstance(token, str) or not token:
            raise RuntimeError("UNAVAILABLE: AppRole login returned no token")
        self._token = token
        self._token_issued_at = self._clock.now().timestamp()

    # ------------------------------------------------------------------
    #  KV v2 read  (response shape: {data: {data: {...}}})
    # ------------------------------------------------------------------

    async def _read_kv(self, sub_path: str) -> dict[str, Any]:
        await self._ensure_token()
        resp = await self._http_read(f"{self._kv}/data/{sub_path}")
        if resp is None:
            raise RuntimeError("UNAVAILABLE: KV read returned empty")
        inner = resp.get("data")
        if not isinstance(inner, dict):
            raise RuntimeError("UNAVAILABLE: malformed KV v2 response")
        leaf = inner.get("data")
        return leaf if isinstance(leaf, dict) else inner

    # ------------------------------------------------------------------
    #  HTTP delegation
    # ------------------------------------------------------------------

    async def _http_read(self, path: str) -> dict[str, Any] | None:
        if not self._http:
            raise RuntimeError("UNAVAILABLE: no HTTP transport configured")
        return await self._http.read(path)

    async def _http_post(
        self, path: str, body: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        if not self._http:
            raise RuntimeError("UNAVAILABLE: no HTTP transport configured")
        return await self._http.post(path, body)

    async def _http_sign(self, key_name: str, payload: dict[str, Any]) -> str:
        if not self._http:
            raise RuntimeError("UNAVAILABLE: no HTTP transport configured")
        return await self._http.sign_jws(key_name, payload)
