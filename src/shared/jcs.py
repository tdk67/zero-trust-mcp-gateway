"""Canonical deterministic sorted-key JSON (JCS-style) serialization and SHA-256 helpers.

Single source of truth shared by HITL parameter binding (DESIGN §3.4)
and full-descriptor MCP tool pinning (DESIGN §4.5). Uses Python `json.dumps`
with sorted keys and compact separators (`allow_nan=False`), relying on string/int
parameters for determinism (see DESIGN §1 ADR-7).
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from src.shared.schemas import ToolDescriptor


def jcs_canonical_json(obj: Any) -> str:
    """Serialize `obj` deterministically using sorted keys and minimal separators."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def jcs_sha256(obj: Any) -> str:
    """Return lowercase hex SHA-256 of the UTF-8 JCS canonical JSON representation."""
    canonical = jcs_canonical_json(obj).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def compute_hitl_params_hash(
    *,
    human_sub: str,
    sid: str,
    agent_client_id: str,
    ticket_id: str,
    amount_cents: int,
    reason: str,
) -> str:
    """Compute canonical SHA-256 hash binding HITL approval to subject, session, agent, and params."""
    if isinstance(amount_cents, bool) or not isinstance(amount_cents, int) or amount_cents < 1:
        raise ValueError("amount_cents must be a positive integer")
    return jcs_sha256(
        {
            "human_sub": human_sub,
            "sid": sid,
            "agent_client_id": agent_client_id,
            "ticket_id": ticket_id,
            "amount_cents": amount_cents,
            "reason": reason,
        }
    )


def canonical_tool_descriptor_payload(descriptor: ToolDescriptor) -> dict[str, Any]:
    """Build the canonical 7-field tool descriptor dict defined in DESIGN §4.5."""
    return {
        "server_id": descriptor.server_id,
        "name": descriptor.name,
        "title": descriptor.title,
        "description": descriptor.description,
        "inputSchema": descriptor.input_schema,
        "outputSchema": descriptor.output_schema,
        "annotations": descriptor.annotations,
    }


def compute_tool_pin_digest(descriptor: ToolDescriptor) -> str:
    """Compute the authoritative JCS SHA-256 pin digest for an upstream ToolDescriptor."""
    return jcs_sha256(canonical_tool_descriptor_payload(descriptor))
