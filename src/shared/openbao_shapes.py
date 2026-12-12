"""Strict fail-fast OpenBao wire response parsers (shared by openbao_init and OpenBaoClient)."""

from __future__ import annotations

from typing import Any

from src.shared.schemas import DbLease


def extract_kv_v2_data(doc: dict[str, Any] | None) -> dict[str, Any] | None:
    """Extract the inner KV v2 data payload (`data.data`), failing fast on malformed shapes."""
    if doc is None:
        return None
    if not isinstance(doc, dict):
        raise ValueError("Unexpected OpenBao KV v2 read response shape: missing 'data.data' object")
    inner = doc.get("data")
    if not isinstance(inner, dict):
        raise ValueError("Unexpected OpenBao KV v2 read response shape: missing 'data.data' object")
    nested = inner.get("data")
    if not isinstance(nested, dict):
        raise ValueError("Unexpected OpenBao KV v2 read response shape: missing 'data.data' object")
    return dict(nested)


def extract_transit_key_type(doc: dict[str, Any]) -> str:
    """Extract Transit key type (`data.type`), failing fast on malformed shapes."""
    if not isinstance(doc, dict):
        raise ValueError("Unexpected OpenBao Transit key response shape: missing 'data.type' string")
    inner = doc.get("data")
    key_type = inner.get("type") if isinstance(inner, dict) else None
    if not isinstance(key_type, str) or not key_type:
        raise ValueError("Unexpected OpenBao Transit key response shape: missing 'data.type' string")
    return key_type


def extract_transit_public_keys(doc: dict[str, Any]) -> tuple[int, dict[int, str]]:
    """Extract `(latest_version, {version: public_key_pem})` from `GET /v1/<transit>/keys/<name>`."""
    if not isinstance(doc, dict):
        raise ValueError("Unexpected OpenBao Transit key response shape: root must be an object")
    inner = doc.get("data")
    if not isinstance(inner, dict):
        raise ValueError("Unexpected OpenBao Transit key response shape: missing 'data' object")
    latest_version = inner.get("latest_version")
    if isinstance(latest_version, bool) or not isinstance(latest_version, int) or latest_version < 1:
        raise ValueError("Unexpected OpenBao Transit key response shape: invalid 'data.latest_version'")
    keys = inner.get("keys")
    if not isinstance(keys, dict) or not keys:
        raise ValueError("Unexpected OpenBao Transit key response shape: missing 'data.keys' object")

    parsed: dict[int, str] = {}
    for raw_ver, ver_entry in keys.items():
        if not isinstance(raw_ver, str) or not raw_ver.isdigit():
            raise ValueError(
                f"Unexpected OpenBao Transit key response shape: invalid key version {raw_ver!r}"
            )
        ver_num = int(raw_ver)
        if ver_num < 1 or not isinstance(ver_entry, dict):
            raise ValueError(
                f"Unexpected OpenBao Transit key response shape: invalid entry for version {raw_ver!r}"
            )
        public_key = ver_entry.get("public_key")
        if not isinstance(public_key, str) or not public_key.strip():
            raise ValueError(
                f"Unexpected OpenBao Transit key response shape: missing 'public_key' PEM for v{ver_num}"
            )
        parsed[ver_num] = public_key

    if latest_version not in parsed:
        raise ValueError(
            f"Unexpected OpenBao Transit key response shape: missing 'data.keys[{latest_version!r}]'"
        )
    return latest_version, parsed


def extract_transit_public_key(doc: dict[str, Any]) -> tuple[int, str]:
    """Extract `(latest_version, public_key_pem)` from `GET /v1/<transit>/keys/<name>`."""
    latest_version, parsed = extract_transit_public_keys(doc)
    return latest_version, parsed[latest_version]


def extract_transit_signature(doc: dict[str, Any]) -> tuple[int, str]:
    """Extract `(key_version, compact_sig_b64url)` from `POST /v1/<transit>/sign/<name>`."""
    if not isinstance(doc, dict):
        raise ValueError("Unexpected OpenBao Transit sign response shape: root must be an object")
    inner = doc.get("data")
    if not isinstance(inner, dict):
        raise ValueError("Unexpected OpenBao Transit sign response shape: missing 'data' object")
    sig = inner.get("signature")
    if not isinstance(sig, str) or not sig.startswith("vault:v"):
        raise ValueError("Unexpected OpenBao Transit sign response shape: invalid 'data.signature'")
    parts = sig.split(":", 2)
    if len(parts) != 3 or not parts[1].startswith("v") or not parts[2]:
        raise ValueError("Unexpected OpenBao Transit sign response shape: malformed signature prefix")
    try:
        parsed_version = int(parts[1][1:])
    except ValueError as exc:
        raise ValueError("Unexpected OpenBao Transit sign response shape: non-numeric version") from exc
    if parsed_version < 1:
        raise ValueError("Unexpected OpenBao Transit sign response shape: key version must be >= 1")
    if "key_version" in inner:
        kv = inner["key_version"]
        if isinstance(kv, bool) or not isinstance(kv, int) or kv != parsed_version:
            raise ValueError("Unexpected OpenBao Transit sign response shape: mismatched 'key_version'")
    return parsed_version, parts[2]


def extract_db_lease(doc: dict[str, Any]) -> DbLease:
    """Extract dynamic DB credentials from `GET /v1/<db>/creds/<role>` with top-level lease fields."""
    if not isinstance(doc, dict):
        raise ValueError("Unexpected OpenBao DB creds response shape: root must be an object")
    lease_id = doc.get("lease_id")
    if not isinstance(lease_id, str) or not lease_id:
        raise ValueError("Unexpected OpenBao DB creds response shape: missing top-level 'lease_id'")
    lease_duration = doc.get("lease_duration")
    if isinstance(lease_duration, bool) or not isinstance(lease_duration, int) or lease_duration < 1:
        raise ValueError("Unexpected OpenBao DB creds response shape: invalid top-level 'lease_duration'")
    inner = doc.get("data")
    if not isinstance(inner, dict):
        raise ValueError("Unexpected OpenBao DB creds response shape: missing 'data' object")
    username = inner.get("username")
    password = inner.get("password")
    if not isinstance(username, str) or not username:
        raise ValueError("Unexpected OpenBao DB creds response shape: missing 'data.username'")
    if not isinstance(password, str) or not password:
        raise ValueError("Unexpected OpenBao DB creds response shape: missing 'data.password'")
    return DbLease(
        username=username,
        password=password,
        lease_id=lease_id,
        ttl_seconds=lease_duration,
    )


def extract_unwrap_secret_id(doc: dict[str, Any]) -> str:
    """Extract unwrapped `secret_id` from `POST /v1/sys/wrapping/unwrap`."""
    if not isinstance(doc, dict):
        raise ValueError("Unexpected OpenBao unwrap response shape: root must be an object")
    inner = doc.get("data")
    if not isinstance(inner, dict):
        raise ValueError("Unexpected OpenBao unwrap response shape: missing 'data' object")
    secret_id = inner.get("secret_id")
    if not isinstance(secret_id, str) or not secret_id:
        raise ValueError("Unexpected OpenBao unwrap response shape: missing 'data.secret_id'")
    return secret_id


def extract_approle_auth(doc: dict[str, Any]) -> tuple[str, int]:
    """Extract `(client_token, lease_duration)` from `POST /v1/auth/<mount>/login`."""
    if not isinstance(doc, dict):
        raise ValueError("Unexpected OpenBao AppRole login response shape: root must be an object")
    auth = doc.get("auth")
    if not isinstance(auth, dict):
        raise ValueError("Unexpected OpenBao AppRole login response shape: missing 'auth' object")
    client_token = auth.get("client_token")
    if not isinstance(client_token, str) or not client_token:
        raise ValueError("Unexpected OpenBao AppRole login response shape: missing 'auth.client_token'")
    lease_duration = auth.get("lease_duration")
    if isinstance(lease_duration, bool) or not isinstance(lease_duration, int) or lease_duration < 1:
        raise ValueError("Unexpected OpenBao AppRole login response shape: invalid 'auth.lease_duration'")
    return client_token, lease_duration


def extract_token_lookup_ttl(doc: dict[str, Any]) -> int:
    """Extract remaining token TTL (`data.ttl`) from `GET /v1/auth/token/lookup-self`."""
    if not isinstance(doc, dict):
        raise ValueError("Unexpected OpenBao lookup-self response shape: root must be an object")
    inner = doc.get("data")
    if not isinstance(inner, dict):
        raise ValueError("Unexpected OpenBao lookup-self response shape: missing 'data' object")
    ttl = inner.get("ttl")
    if isinstance(ttl, bool) or not isinstance(ttl, int) or ttl < 0:
        raise ValueError("Unexpected OpenBao lookup-self response shape: invalid 'data.ttl'")
    return ttl
