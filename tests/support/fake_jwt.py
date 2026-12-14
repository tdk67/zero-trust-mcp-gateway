"""Deterministic unsigned JWT helpers for offline Tier 1 unit tests."""

from __future__ import annotations

import base64
import json
from collections.abc import Mapping
from typing import Any


def _b64url(payload: Mapping[str, Any]) -> str:
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def make_unsigned_jwt(claims: Mapping[str, Any]) -> str:
    """Encode an unsigned JWT acceptable to unverified claim readers in tests."""
    header = _b64url({"alg": "none", "typ": "JWT"})
    body = _b64url(claims)
    return f"{header}.{body}."
