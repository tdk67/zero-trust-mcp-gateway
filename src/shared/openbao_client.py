"""Shared async OpenBao client (SecretsPort) and Transit ES256 JWS verifier.

Handles response-wrapped single-use AppRole unwrap + login, resilient periodic
token renewal via background task with transient retry + fail-closed 403/expiry
revocation (SecretsUnavailable), KV v2 reads, dynamic PostgreSQL lease
acquisition & rotation callbacks, and OpenBao Transit ES256 JWS signing /
version-aware local public-key verification.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import re
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

import httpx
import jwt as pyjwt
from pydantic import BaseModel, ConfigDict, ValidationError, model_validator

from src.shared.config import AppConfig, NonEmptyStr
from src.shared.errors import AudienceMismatch, SecretsUnavailable, TokenInvalid
from src.shared.openbao_shapes import (
    extract_approle_auth,
    extract_db_lease,
    extract_kv_v2_data,
    extract_token_lookup_ttl,
    extract_transit_public_keys,
    extract_transit_signature,
    extract_unwrap_secret_id,
)
from src.shared.ports import ClockPort, SystemClock
from src.shared.schemas import DbLease, HitlAssertionClaims

log = logging.getLogger(__name__)

_KID_VERSION_RE = re.compile(r"-v([1-9]\d*)$")


class AppRoleCredentials(BaseModel):
    """Strict schema for per-service `approle.json` files written by openbao-init."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    role_name: NonEmptyStr
    role_id: NonEmptyStr
    wrapped: bool
    secret_id: NonEmptyStr | None = None
    wrapped_secret_id: NonEmptyStr | None = None

    @model_validator(mode="after")
    def _validate_wrapping_invariant(self) -> AppRoleCredentials:
        if self.wrapped:
            if not self.wrapped_secret_id or self.secret_id is not None:
                raise ValueError(
                    "Wrapped AppRole credentials require 'wrapped_secret_id' and forbid 'secret_id'"
                )
        else:
            if not self.secret_id or self.wrapped_secret_id is not None:
                raise ValueError(
                    "Unwrapped AppRole credentials require 'secret_id' and forbid 'wrapped_secret_id'"
                )
        return self


def load_approle_credentials(approle_path: str | Path) -> AppRoleCredentials:
    """Load and strictly validate a per-service `approle.json` file."""
    path = Path(approle_path)
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"Invalid approle.json shape at {path}: expected JSON object")
    return AppRoleCredentials.model_validate(payload)


@runtime_checkable
class OpenBaoTransportPort(Protocol):
    """Async HTTP transport boundary for OpenBao `/v1/...` API requests."""

    async def request(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any] | None]: ...

    async def aclose(self) -> None: ...


class HttpOpenBaoTransport:
    """Production async httpx transport implementing OpenBaoTransportPort."""

    def __init__(
        self,
        *,
        base_url: str,
        timeout_seconds: float,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        cleaned_url = base_url.strip().rstrip("/")
        if not cleaned_url:
            raise ValueError("base_url must be non-empty")
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be > 0")
        self._base_url = cleaned_url
        self._owns_client = client is None
        self._client = client if client is not None else httpx.AsyncClient(timeout=timeout_seconds)

    async def request(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any] | None]:
        url = f"{self._base_url}/v1/{path.lstrip('/')}"
        headers: dict[str, str] = {}
        if token is not None:
            headers["X-Vault-Token"] = token
        try:
            resp = await self._client.request(
                method.upper(),
                url,
                headers=headers,
                json=json_body,
            )
        except httpx.HTTPError as exc:
            raise SecretsUnavailable(
                f"OpenBao HTTP request failed ({method} {path})",
                log_context={"method": method, "path": path, "error": str(exc)},
            ) from exc

        if resp.status_code == 204 or not resp.content:
            return resp.status_code, None

        try:
            body = resp.json()
        except ValueError as exc:
            raise SecretsUnavailable(
                f"OpenBao returned non-JSON response ({resp.status_code} for {method} {path})",
                log_context={"method": method, "path": path, "status_code": resp.status_code},
            ) from exc

        if not isinstance(body, dict):
            raise SecretsUnavailable(
                f"OpenBao response root must be a JSON object ({method} {path})",
                log_context={"method": method, "path": path},
            )
        return resp.status_code, body

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def __aenter__(self) -> HttpOpenBaoTransport:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class OpenBaoClient:
    """Async runtime OpenBao adapter implementing SecretsPort."""

    def __init__(
        self,
        *,
        approle_mount: str,
        kv_mount: str,
        database_mount: str,
        transit_mount: str,
        keycloak_clients_kv_prefix: str,
        audit_hmac_kv_path: str,
        hitl_key_name: str,
        approle_token_period_seconds: int,
        token_renew_fraction: float,
        db_lease_rotate_fraction: float,
        renew_retry_seconds: int,
        maintenance_min_interval_seconds: float,
        transit_key_cache_ttl_seconds: int,
        db_pool_max_lifetime_seconds: int,
        clock: ClockPort,
        transport: OpenBaoTransportPort,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        if approle_token_period_seconds < 10:
            raise ValueError("approle_token_period_seconds must be >= 10")
        if not (0.0 < token_renew_fraction < 1.0):
            raise ValueError("token_renew_fraction must be between 0 and 1")
        if not (0.0 < db_lease_rotate_fraction < 1.0):
            raise ValueError("db_lease_rotate_fraction must be between 0 and 1")
        if renew_retry_seconds < 1 or renew_retry_seconds >= approle_token_period_seconds:
            raise ValueError("renew_retry_seconds must be >= 1 and < approle_token_period_seconds")
        if maintenance_min_interval_seconds <= 0.0:
            raise ValueError("maintenance_min_interval_seconds must be > 0")
        if transit_key_cache_ttl_seconds < 1:
            raise ValueError("transit_key_cache_ttl_seconds must be >= 1")
        if db_pool_max_lifetime_seconds < 1:
            raise ValueError("db_pool_max_lifetime_seconds must be >= 1")

        self._approle_mount = approle_mount.strip("/")
        self._kv = kv_mount.strip("/")
        self._db = database_mount.strip("/")
        self._transit = transit_mount.strip("/")
        self._kc_clients_prefix = keycloak_clients_kv_prefix.strip("/")
        self._audit_hmac_kv_path = audit_hmac_kv_path.strip("/")
        self._hitl_key_name = hitl_key_name.strip()
        self._approle_token_period_seconds = approle_token_period_seconds
        self._token_renew_fraction = float(token_renew_fraction)
        self._db_lease_rotate_fraction = float(db_lease_rotate_fraction)
        self._renew_retry_seconds = int(renew_retry_seconds)
        self._maintenance_min_interval_seconds = float(maintenance_min_interval_seconds)
        self._transit_key_cache_ttl_seconds = int(transit_key_cache_ttl_seconds)
        self._db_pool_max_lifetime_seconds = db_pool_max_lifetime_seconds
        self._clock = clock
        self._transport = transport
        self._sleep_fn = sleep_fn

        self._token: str | None = None
        self._token_ttl_seconds: int = 0
        self._token_refreshed_at: float = 0.0
        self._revoked: bool = False
        self._last_token_error: str | None = None
        self._last_callback_error: str | None = None
        self._maintenance_error: str | None = None
        self._last_renew_attempt_at: float | None = None
        self._maintenance_failed: bool = False
        self._token_lock = asyncio.Lock()

        self._db_lease_change_cb: Callable[[DbLease], Awaitable[None]] | None = None
        self._role_lease_callbacks: dict[str, Callable[[DbLease], Awaitable[None]]] = {}
        self._active_db_leases: dict[str, tuple[DbLease, float]] = {}
        self._transit_key_cache: dict[str, tuple[int, dict[int, str], float]] = {}
        self._maintenance_task: asyncio.Task[None] | None = None

    @classmethod
    def from_config(
        cls,
        cfg: AppConfig,
        *,
        clock: ClockPort | None = None,
        transport: OpenBaoTransportPort | None = None,
        sleep_fn: Callable[[float], Awaitable[None]] | None = None,
    ) -> OpenBaoClient:
        """Construct OpenBaoClient strictly from validated AppConfig."""
        return cls(
            approle_mount=cfg.openbao.approle_mount,
            kv_mount=cfg.openbao.kv_mount,
            database_mount=cfg.openbao.database_mount,
            transit_mount=cfg.openbao.transit_mount,
            keycloak_clients_kv_prefix=cfg.openbao.keycloak_clients_kv_prefix,
            audit_hmac_kv_path=cfg.openbao.audit_hmac_kv_path,
            hitl_key_name=cfg.hitl.transit_key_name,
            approle_token_period_seconds=cfg.openbao.approle_token_period_seconds,
            token_renew_fraction=cfg.openbao.token_renew_fraction,
            db_lease_rotate_fraction=cfg.openbao.db_lease_rotate_fraction,
            renew_retry_seconds=cfg.openbao.renew_retry_seconds,
            maintenance_min_interval_seconds=cfg.openbao.maintenance_min_interval_seconds,
            transit_key_cache_ttl_seconds=cfg.openbao.transit_key_cache_ttl_seconds,
            db_pool_max_lifetime_seconds=cfg.openbao.db_pool_max_lifetime_seconds,
            clock=clock if clock is not None else SystemClock(),
            transport=(
                transport
                if transport is not None
                else HttpOpenBaoTransport(
                    base_url=cfg.openbao.url,
                    timeout_seconds=float(cfg.timeouts.http_seconds),
                )
            ),
            sleep_fn=sleep_fn if sleep_fn is not None else asyncio.sleep,
        )

    @property
    def is_revoked(self) -> bool:
        """Return True when the AppRole token was revoked (403) or expired."""
        return self._revoked

    @property
    def last_error(self) -> str | None:
        """Return the most recent transient/terminal error message for diagnostics."""
        return self._maintenance_error or self._last_token_error or self._last_callback_error

    @property
    def healthy(self) -> bool:
        """Readiness signal for service `/healthz`: authenticated, non-revoked, unexpired, loop alive."""
        if self._revoked or self._token is None or self._maintenance_failed:
            return False
        age = self._clock.now().timestamp() - self._token_refreshed_at
        return age < float(self._token_ttl_seconds)

    def _mark_revoked(self, reason: str) -> None:
        self._revoked = True
        self._token = None
        self._last_token_error = reason

    # ------------------------------------------------------------------
    #  Lifecycle: single-use unwrap + AppRole login + background renewal
    # ------------------------------------------------------------------

    async def startup(
        self,
        creds: AppRoleCredentials,
        *,
        start_background_tasks: bool = True,
    ) -> None:
        """Unwrap (if wrapped) and log in once via AppRole, optionally launching renewal."""
        await self._stop_maintenance_task()

        if creds.wrapped:
            status, body = await self._transport.request(
                "POST",
                "sys/wrapping/unwrap",
                token=creds.wrapped_secret_id,
            )
            if status != 200 or body is None:
                log.error("OpenBao secret_id unwrap failed (HTTP %s)", status)
                raise SecretsUnavailable(
                    "OpenBao secret_id unwrap failed",
                    log_context={"status_code": status, "role_name": creds.role_name},
                )
            try:
                secret_id = extract_unwrap_secret_id(body)
            except ValueError as exc:
                raise SecretsUnavailable(
                    str(exc),
                    log_context={"role_name": creds.role_name},
                ) from exc
        else:
            assert creds.secret_id is not None
            secret_id = creds.secret_id

        status, login_body = await self._transport.request(
            "POST",
            f"auth/{self._approle_mount}/login",
            json_body={"role_id": creds.role_id, "secret_id": secret_id},
        )
        if status != 200 or login_body is None:
            log.error("OpenBao AppRole login failed (HTTP %s, role=%s)", status, creds.role_name)
            raise SecretsUnavailable(
                "OpenBao AppRole login failed",
                log_context={"status_code": status, "role_name": creds.role_name},
            )
        try:
            token, ttl_seconds = extract_approle_auth(login_body)
        except ValueError as exc:
            raise SecretsUnavailable(
                str(exc),
                log_context={"role_name": creds.role_name},
            ) from exc

        self._token = token
        self._token_ttl_seconds = ttl_seconds
        self._token_refreshed_at = self._clock.now().timestamp()
        self._revoked = False
        self._last_token_error = None
        self._last_callback_error = None
        self._maintenance_error = None
        self._last_renew_attempt_at = None
        self._maintenance_failed = False
        self._transit_key_cache.clear()

        if start_background_tasks:
            task = asyncio.create_task(self._maintenance_loop())
            task.add_done_callback(self._on_maintenance_task_done)
            self._maintenance_task = task

    def _on_maintenance_task_done(self, task: asyncio.Task[None]) -> None:
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            self._maintenance_failed = True
            self._maintenance_error = f"Maintenance loop crashed: {exc}"
            log.error("OpenBao maintenance task terminated unexpectedly", exc_info=exc)

    async def startup_from_file(
        self,
        approle_path: str | Path,
        *,
        start_background_tasks: bool = True,
    ) -> None:
        """Read `approle.json` from tmpfs and perform single-use AppRole startup."""
        try:
            creds = load_approle_credentials(approle_path)
        except (OSError, ValueError, ValidationError) as exc:
            raise SecretsUnavailable(
                "Failed loading AppRole credentials",
                log_context={"approle_path": str(approle_path), "error": str(exc)},
            ) from exc
        await self.startup(creds, start_background_tasks=start_background_tasks)

    async def _stop_maintenance_task(self) -> None:
        if self._maintenance_task is not None:
            task = self._maintenance_task
            self._maintenance_task = None
            if not task.done():
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
            else:
                # Consume any stored exception already logged by _on_maintenance_task_done.
                if not task.cancelled():
                    _ = task.exception()

    async def aclose(self) -> None:
        """Stop background renewal tasks and close HTTP transport."""
        await self._stop_maintenance_task()
        await self._transport.aclose()

    async def __aenter__(self) -> OpenBaoClient:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()

    async def renew_token_once(self) -> int:
        """Renew periodic AppRole token via renew-self + lookup-self.

        HTTP 403 or zero TTL are treated as terminal revocation (fail closed).
        5xx, transport errors, and transient malformed bodies preserve the
        still-unexpired token so callers/loops can retry until TTL expires.
        """
        if self._revoked or not self._token:
            raise SecretsUnavailable("OpenBao AppRole token is unavailable or revoked")

        try:
            status, _ = await self._transport.request(
                "POST",
                "auth/token/renew-self",
                token=self._token,
                json_body={},
            )
            if status == 403:
                self._mark_revoked("OpenBao token renew-self denied (HTTP 403)")
                raise SecretsUnavailable(
                    self._last_token_error,
                    log_context={"status_code": status, "endpoint": "auth/token/renew-self"},
                )
            if status != 200:
                raise SecretsUnavailable(
                    f"OpenBao token renew-self transient failure (HTTP {status})",
                    log_context={"status_code": status, "endpoint": "auth/token/renew-self"},
                )

            lookup_status, lookup_body = await self._transport.request(
                "GET",
                "auth/token/lookup-self",
                token=self._token,
            )
            if lookup_status == 403:
                self._mark_revoked("OpenBao token lookup-self denied (HTTP 403)")
                raise SecretsUnavailable(
                    self._last_token_error,
                    log_context={"status_code": lookup_status, "endpoint": "auth/token/lookup-self"},
                )
            if lookup_status != 200 or lookup_body is None:
                raise SecretsUnavailable(
                    f"OpenBao token lookup-self transient failure (HTTP {lookup_status})",
                    log_context={"status_code": lookup_status, "endpoint": "auth/token/lookup-self"},
                )
            try:
                real_ttl = extract_token_lookup_ttl(lookup_body)
            except ValueError as exc:
                raise SecretsUnavailable(
                    str(exc),
                    log_context={"endpoint": "auth/token/lookup-self"},
                ) from exc
            if real_ttl < 1:
                self._mark_revoked("OpenBao token lookup-self reported zero TTL")
                raise SecretsUnavailable(
                    self._last_token_error,
                    log_context={"endpoint": "auth/token/lookup-self", "ttl": real_ttl},
                )
        except SecretsUnavailable as exc:
            if not self._revoked:
                self._last_token_error = exc.message
                log.warning(
                    "OpenBao token renewal transient error (retaining token until TTL): %s (context=%s)",
                    exc.message,
                    exc.log_context,
                )
            raise

        self._token_ttl_seconds = real_ttl
        self._token_refreshed_at = self._clock.now().timestamp()
        self._last_token_error = None
        self._last_renew_attempt_at = None
        return real_ttl

    async def ensure_token(self) -> str:
        """Return an active periodic AppRole token, renewing proactively or failing closed."""
        if self._revoked or self._token is None:
            raise SecretsUnavailable("OpenBao client is not authenticated or token was revoked")

        now_ts = self._clock.now().timestamp()
        age = now_ts - self._token_refreshed_at
        if age >= self._token_ttl_seconds:
            self._mark_revoked("OpenBao periodic token expired without renewal")
            raise SecretsUnavailable(self._last_token_error)

        renew_threshold = self._approle_token_period_seconds * self._token_renew_fraction
        if age >= renew_threshold:
            async with self._token_lock:
                if self._revoked or self._token is None:
                    raise SecretsUnavailable("OpenBao client token was revoked")
                now_ts = self._clock.now().timestamp()
                age = now_ts - self._token_refreshed_at
                if age >= self._token_ttl_seconds:
                    self._mark_revoked("OpenBao periodic token expired without renewal")
                    raise SecretsUnavailable(self._last_token_error)
                if age >= renew_threshold:
                    should_retry = (
                        self._last_renew_attempt_at is None
                        or (now_ts - self._last_renew_attempt_at) >= self._renew_retry_seconds
                    )
                    if should_retry:
                        self._last_renew_attempt_at = now_ts
                        try:
                            await self.renew_token_once()
                        except SecretsUnavailable:
                            if self._revoked:
                                raise
                            # Still within TTL: keep serving the valid token while retries continue.

        if self._token is None:
            raise SecretsUnavailable("OpenBao client token unavailable")
        return self._token

    async def run_maintenance_tick(self) -> None:
        """Execute one periodic token renewal + DB lease rotation cycle."""
        await self.ensure_token()
        now_ts = self._clock.now().timestamp()
        for role, (lease, acquired_at) in list(self._active_db_leases.items()):
            rotate_after = min(
                float(self._db_pool_max_lifetime_seconds),
                lease.ttl_seconds * self._db_lease_rotate_fraction,
            )
            if (now_ts - acquired_at) >= rotate_after:
                try:
                    await self.get_db_credentials(role)
                except SecretsUnavailable as exc:
                    if self._revoked:
                        raise
                    self._last_token_error = exc.message
                    log.warning(
                        "OpenBao DB lease rotation transient error for role=%s: %s",
                        role,
                        exc.message,
                    )

    async def _maintenance_loop(self) -> None:
        base_interval = min(
            self._approle_token_period_seconds * self._token_renew_fraction,
            max(self._maintenance_min_interval_seconds, self._db_pool_max_lifetime_seconds / 2.0),
        )
        while True:
            sleep_for = (
                min(base_interval, float(self._renew_retry_seconds))
                if (self._last_token_error is not None and not self._revoked)
                else base_interval
            )
            await self._sleep_fn(sleep_for)
            try:
                await self.run_maintenance_tick()
            except SecretsUnavailable as exc:
                if self._revoked:
                    log.error("OpenBao maintenance stopped (fail closed): %s", exc.message)
                    break
                log.warning("OpenBao maintenance transient failure (retrying): %s", exc.message)

    # ------------------------------------------------------------------
    #  DB lease rotation callbacks
    # ------------------------------------------------------------------

    def set_db_lease_change_callback(
        self,
        cb: Callable[[DbLease], Awaitable[None]] | None = None,
        *,
        role: str | None = None,
    ) -> None:
        """Register an async hot-swap callback globally or for a specific DB role."""
        if role is None:
            self._db_lease_change_cb = cb
        elif cb is None:
            self._role_lease_callbacks.pop(role, None)
        else:
            self._role_lease_callbacks[role] = cb

    async def _invoke_db_lease_callbacks(self, role: str, lease: DbLease) -> None:
        had_error = False
        role_cb = self._role_lease_callbacks.get(role)
        if role_cb is not None:
            try:
                await role_cb(lease)
            except Exception as exc:
                had_error = True
                self._last_callback_error = f"DB lease callback failed for {role}: {exc}"
                log.exception("OpenBao DB lease callback failed for role=%s", role)
        if self._db_lease_change_cb is not None and self._db_lease_change_cb is not role_cb:
            try:
                await self._db_lease_change_cb(lease)
            except Exception as exc:
                had_error = True
                self._last_callback_error = f"Global DB lease callback failed for {role}: {exc}"
                log.exception("OpenBao global DB lease callback failed for role=%s", role)
        if not had_error:
            self._last_callback_error = None

    # ------------------------------------------------------------------
    #  SecretsPort implementation
    # ------------------------------------------------------------------

    async def _get_authenticated_json(self, path: str) -> dict[str, Any]:
        token = await self.ensure_token()
        status, body = await self._transport.request("GET", path, token=token)
        if status != 200 or body is None:
            log.warning("OpenBao GET %s failed (HTTP %s)", path, status)
            raise SecretsUnavailable(
                f"OpenBao GET failed (HTTP {status})",
                log_context={"path": path, "status_code": status},
            )
        return body

    async def get_client_secret(self, client_id: str) -> str:
        path = f"{self._kv}/data/{self._kc_clients_prefix}/{client_id}"
        body = await self._get_authenticated_json(path)
        try:
            data = extract_kv_v2_data(body)
        except ValueError as exc:
            raise SecretsUnavailable(
                str(exc),
                log_context={"path": path, "client_id": client_id},
            ) from exc
        if data is None:
            raise SecretsUnavailable(
                "Missing KV v2 client secret data",
                log_context={"path": path, "client_id": client_id},
            )
        val = data.get("client_secret")
        if not isinstance(val, str) or not val:
            raise SecretsUnavailable(
                "Missing non-empty 'client_secret'",
                log_context={"path": path, "client_id": client_id},
            )
        return val

    async def get_db_credentials(self, role: str) -> DbLease:
        path = f"{self._db}/creds/{role}"
        body = await self._get_authenticated_json(path)
        try:
            lease = extract_db_lease(body)
        except ValueError as exc:
            raise SecretsUnavailable(
                str(exc),
                log_context={"path": path, "role": role},
            ) from exc

        self._active_db_leases[role] = (lease, self._clock.now().timestamp())
        await self._invoke_db_lease_callbacks(role, lease)
        return lease

    async def _get_transit_key_bundle(
        self, key_name: str, *, force_refresh: bool = False
    ) -> tuple[int, dict[int, str]]:
        now_ts = self._clock.now().timestamp()
        cached = self._transit_key_cache.get(key_name)
        if (
            not force_refresh
            and cached is not None
            and (now_ts - cached[2]) < float(self._transit_key_cache_ttl_seconds)
        ):
            return cached[0], cached[1]

        path = f"{self._transit}/keys/{key_name}"
        body = await self._get_authenticated_json(path)
        try:
            latest_version, keys_by_version = extract_transit_public_keys(body)
        except ValueError as exc:
            raise SecretsUnavailable(
                str(exc),
                log_context={"path": path, "key_name": key_name},
            ) from exc
        self._transit_key_cache[key_name] = (latest_version, keys_by_version, now_ts)
        return latest_version, keys_by_version

    async def get_transit_public_keys(self, key_name: str) -> dict[int, str]:
        """Return `{key_version: pem}` for all Transit key versions (cached per TTL)."""
        _, keys_by_version = await self._get_transit_key_bundle(key_name)
        return dict(keys_by_version)

    async def get_transit_public_key_pem(self, key_name: str) -> str:
        latest_version, keys_by_version = await self._get_transit_key_bundle(key_name)
        return keys_by_version[latest_version]

    async def sign_hitl_jws(self, claims: HitlAssertionClaims) -> str:
        token = await self.ensure_token()
        key_version, _ = await self._get_transit_key_bundle(self._hitl_key_name)

        header = {
            "alg": "ES256",
            "typ": "JWT",
            "kid": f"{self._hitl_key_name}-v{key_version}",
        }
        header_bytes = json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
        payload_bytes = json.dumps(
            claims.model_dump(mode="json"), separators=(",", ":"), sort_keys=True
        ).encode("utf-8")
        signing_input = f"{_b64url_encode(header_bytes)}.{_b64url_encode(payload_bytes)}"
        b64_input = base64.b64encode(signing_input.encode("ascii")).decode("ascii")

        sign_path = f"{self._transit}/sign/{self._hitl_key_name}"
        status, body = await self._transport.request(
            "POST",
            sign_path,
            token=token,
            json_body={
                "input": b64_input,
                "key_version": key_version,
                "hash_algorithm": "sha2-256",
                "marshaling_algorithm": "jws",
            },
        )
        if status != 200 or body is None:
            log.warning("OpenBao Transit sign failed (HTTP %s)", status)
            raise SecretsUnavailable(
                f"OpenBao Transit sign failed (HTTP {status})",
                log_context={"path": sign_path, "status_code": status, "key_name": self._hitl_key_name},
            )
        try:
            signed_version, sig_b64url = extract_transit_signature(body)
        except ValueError as exc:
            raise SecretsUnavailable(
                str(exc),
                log_context={"path": sign_path, "key_name": self._hitl_key_name},
            ) from exc
        if signed_version != key_version:
            raise SecretsUnavailable(
                "Transit signature version mismatch",
                log_context={
                    "signed_version": signed_version,
                    "expected_version": key_version,
                    "key_name": self._hitl_key_name,
                },
            )
        return f"{signing_input}.{sig_b64url}"

    async def get_audit_hmac_key(self) -> bytes:
        path = f"{self._kv}/data/{self._audit_hmac_kv_path}"
        body = await self._get_authenticated_json(path)
        try:
            data = extract_kv_v2_data(body)
        except ValueError as exc:
            raise SecretsUnavailable(str(exc), log_context={"path": path}) from exc
        if data is None:
            raise SecretsUnavailable(
                "Missing KV v2 audit HMAC key document",
                log_context={"path": path},
            )
        hex_key = data.get("key_hex")
        if not isinstance(hex_key, str) or not hex_key:
            raise SecretsUnavailable(
                "Missing non-empty 'key_hex' in audit HMAC document",
                log_context={"path": path},
            )
        try:
            return bytes.fromhex(hex_key)
        except ValueError as exc:
            raise SecretsUnavailable(
                "Invalid hex encoding for audit HMAC key",
                log_context={"path": path},
            ) from exc

    # ------------------------------------------------------------------
    #  Tester-only lease revocation helper (not in runtime SecretsPort)
    # ------------------------------------------------------------------

    async def revoke_lease(self, lease_id: str) -> None:
        """Revoke an OpenBao lease via `PUT /v1/sys/leases/revoke` (tester-policy only)."""
        token = await self.ensure_token()
        status, _ = await self._transport.request(
            "PUT",
            "sys/leases/revoke",
            token=token,
            json_body={"lease_id": lease_id},
        )
        if status not in (200, 204):
            log.warning("OpenBao lease revocation failed (HTTP %s)", status)
            raise SecretsUnavailable(
                f"OpenBao lease revocation failed (HTTP {status})",
                log_context={"lease_id": lease_id, "status_code": status},
            )


def _select_hitl_pem(header: dict[str, Any], public_key_pem: str | Mapping[int, str]) -> str:
    if isinstance(public_key_pem, str):
        return public_key_pem
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        raise TokenInvalid("Missing HITL JWS kid header")
    match = _KID_VERSION_RE.search(kid)
    if match is None:
        raise TokenInvalid("Malformed HITL JWS kid header", details={"kid": kid})
    ver = int(match.group(1))
    selected = public_key_pem.get(ver)
    if selected is None:
        raise TokenInvalid("Unknown HITL JWS key version", details={"kid": kid})
    return selected


def verify_hitl_jws(
    jws_token: str,
    public_key_pem: str | Mapping[int, str],
    *,
    expected_issuer: str,
    expected_audience: str,
    clock: ClockPort,
    leeway_seconds: int,
) -> HitlAssertionClaims:
    """Verify a gateway-signed ES256 X-HITL-Assertion compact JWS locally via Transit public key(s)."""
    if leeway_seconds < 0:
        raise ValueError("leeway_seconds must be >= 0")

    try:
        header = pyjwt.get_unverified_header(jws_token)
    except pyjwt.DecodeError as exc:
        raise TokenInvalid("Malformed HITL JWS header", log_context={"error": str(exc)}) from exc
    if not isinstance(header, dict) or header.get("alg") != "ES256" or header.get("typ") != "JWT":
        raise TokenInvalid("Invalid HITL JWS header: expected alg=ES256 and typ=JWT")

    selected_pem = _select_hitl_pem(header, public_key_pem)

    try:
        payload = pyjwt.decode(
            jws_token,
            selected_pem,
            algorithms=["ES256"],
            issuer=expected_issuer,
            options={
                "verify_signature": True,
                "verify_iss": True,
                "verify_aud": False,
                "verify_exp": False,
                "verify_iat": False,
                "verify_nbf": False,
                "require": [
                    "iss",
                    "aud",
                    "jti",
                    "sub",
                    "ticket_id",
                    "amount_cents",
                    "reason_sha256",
                    "iat",
                    "exp",
                ],
            },
        )
    except pyjwt.PyJWTError as exc:
        raise TokenInvalid("HITL JWS verification failed", log_context={"error": str(exc)}) from exc

    if payload.get("aud") != expected_audience:
        raise AudienceMismatch(
            "HITL JWS audience mismatch",
            details={"expected_audience": expected_audience},
            log_context={"aud": payload.get("aud"), "expected_audience": expected_audience},
        )

    exp_raw = payload.get("exp")
    iat_raw = payload.get("iat")
    if isinstance(exp_raw, bool) or not isinstance(exp_raw, (int, float)):
        raise TokenInvalid("Invalid HITL JWS 'exp' claim")
    if isinstance(iat_raw, bool) or not isinstance(iat_raw, (int, float)):
        raise TokenInvalid("Invalid HITL JWS 'iat' claim")

    now_ts = clock.now().timestamp()
    if float(exp_raw) + float(leeway_seconds) <= now_ts:
        raise TokenInvalid("HITL assertion expired")
    if float(iat_raw) - float(leeway_seconds) > now_ts:
        raise TokenInvalid("HITL assertion issued in the future")

    try:
        return HitlAssertionClaims.model_validate(payload)
    except ValidationError as exc:
        raise TokenInvalid("Invalid HITL assertion claims", log_context={"error": str(exc)}) from exc
