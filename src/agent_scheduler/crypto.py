"""OpenBao Transit AES-256-GCM encryption port and adapters for delegation grants."""

from __future__ import annotations

import base64
import logging
from typing import Protocol, runtime_checkable

from src.shared.errors import SecretsUnavailable
from src.shared.openbao_client import OpenBaoClient

log = logging.getLogger(__name__)


@runtime_checkable
class GrantCipherPort(Protocol):
    """Encrypts/decrypts PKCE verifiers and offline refresh tokens at rest."""

    async def encrypt(self, plaintext: str) -> str: ...

    async def decrypt(self, ciphertext: str) -> str: ...


class OpenBaoGrantCipher:
    """OpenBao Transit adapter targeting the configured delegation-grant key."""

    def __init__(self, openbao_client: OpenBaoClient, *, key_name: str) -> None:
        if not key_name.strip():
            raise ValueError("key_name must be a non-empty string")
        self._bao = openbao_client
        self._key_name = key_name.strip()

    async def encrypt(self, plaintext: str) -> str:
        token = await self._bao.ensure_token()
        b64_plaintext = base64.b64encode(plaintext.encode("utf-8")).decode("ascii")
        path = f"{self._bao._transit}/encrypt/{self._key_name}"  # noqa: SLF001
        status, body = await self._bao._transport.request(  # noqa: SLF001
            "POST",
            path,
            token=token,
            json_body={"plaintext": b64_plaintext},
        )
        if status != 200 or body is None:
            log.warning("OpenBao Transit encrypt failed (HTTP %s)", status)
            raise SecretsUnavailable(
                f"OpenBao Transit encrypt failed (HTTP {status})",
                log_context={"path": path, "status_code": status, "key_name": self._key_name},
            )
        data = body.get("data")
        ciphertext = data.get("ciphertext") if isinstance(data, dict) else None
        if not isinstance(ciphertext, str) or not ciphertext.startswith("vault:v"):
            raise SecretsUnavailable(
                "Malformed OpenBao Transit encrypt response",
                log_context={"path": path, "key_name": self._key_name},
            )
        return ciphertext

    async def decrypt(self, ciphertext: str) -> str:
        if not ciphertext.startswith("vault:v"):
            raise SecretsUnavailable(
                "Invalid Transit ciphertext prefix",
                log_context={"key_name": self._key_name},
            )
        token = await self._bao.ensure_token()
        path = f"{self._bao._transit}/decrypt/{self._key_name}"  # noqa: SLF001
        status, body = await self._bao._transport.request(  # noqa: SLF001
            "POST",
            path,
            token=token,
            json_body={"ciphertext": ciphertext},
        )
        if status != 200 or body is None:
            log.warning("OpenBao Transit decrypt failed (HTTP %s)", status)
            raise SecretsUnavailable(
                f"OpenBao Transit decrypt failed (HTTP {status})",
                log_context={"path": path, "status_code": status, "key_name": self._key_name},
            )
        data = body.get("data")
        b64_plaintext = data.get("plaintext") if isinstance(data, dict) else None
        if not isinstance(b64_plaintext, str):
            raise SecretsUnavailable(
                "Malformed OpenBao Transit decrypt response",
                log_context={"path": path, "key_name": self._key_name},
            )
        try:
            return base64.b64decode(b64_plaintext.encode("ascii")).decode("utf-8")
        except (ValueError, UnicodeDecodeError) as exc:
            raise SecretsUnavailable(
                "Failed decoding Transit decrypted plaintext",
                log_context={"path": path, "key_name": self._key_name},
            ) from exc


class InMemoryGrantCipher:
    """Deterministic test double implementing GrantCipherPort without OpenBao."""

    _PREFIX = "vault:v1:inmem:"

    async def encrypt(self, plaintext: str) -> str:
        encoded = base64.urlsafe_b64encode(plaintext.encode("utf-8")).decode("ascii")
        return f"{self._PREFIX}{encoded}"

    async def decrypt(self, ciphertext: str) -> str:
        if not ciphertext.startswith(self._PREFIX):
            raise SecretsUnavailable("Invalid in-memory Transit ciphertext")
        raw = ciphertext.removeprefix(self._PREFIX)
        try:
            return base64.urlsafe_b64decode(raw.encode("ascii")).decode("utf-8")
        except (ValueError, UnicodeDecodeError) as exc:
            raise SecretsUnavailable("Malformed in-memory Transit ciphertext") from exc
