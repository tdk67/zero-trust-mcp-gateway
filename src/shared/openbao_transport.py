"""OpenBao HTTP transport adapter, AppRole credentials loader, and ES256 HITL JWS verifier."""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

import httpx
import jwt as pyjwt
from pydantic import BaseModel, ConfigDict, ValidationError, model_validator

from src.shared.config import NonEmptyStr
from src.shared.errors import AudienceMismatch, SecretsUnavailable, TokenInvalid
from src.shared.ports import ClockPort
from src.shared.schemas import HitlAssertionClaims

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


def b64url_encode(raw: bytes) -> str:
    """Encode bytes using unpadded URL-safe base64."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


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
