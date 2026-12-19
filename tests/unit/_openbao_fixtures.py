"""Shared fakes and helpers for OpenBaoClient unit tests."""

from __future__ import annotations

import base64
import secrets
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from src.shared.config import AppConfig
from src.shared.openbao_client import OpenBaoClient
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

