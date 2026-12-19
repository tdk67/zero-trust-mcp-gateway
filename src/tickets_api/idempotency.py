"""Atomic Idempotency-Key execution helper for tickets-api (ADR-12)."""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

from src.shared.errors import BadRequestError, ConflictError, UnprocessableEntityError
from src.shared.ports import ClockPort, TicketRepositoryPort
from src.shared.schemas import IdempotencyStatus, VerifiedPrincipal


def compute_request_sha256(
    *, method: str, path: str, payload: Mapping[str, Any] | None
) -> str:
    canonical = json.dumps(
        {"method": method.upper(), "path": path, "body": payload},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


async def execute_idempotent_request(
    *,
    repo: TicketRepositoryPort,
    clock: ClockPort,
    retention_seconds: int,
    in_progress_timeout_seconds: int,
    statement_timeout_seconds: int,
    principal: VerifiedPrincipal,
    idempotency_key: str | None,
    method: str,
    path: str,
    payload: Mapping[str, Any] | None,
    action: Callable[[], Awaitable[tuple[int, dict[str, Any] | None]]],
    allow_missing_reservation: bool = False,
) -> tuple[int, dict[str, Any] | None]:
    """Reserve an Idempotency-Key atomically with a fence, execute in one DB tx, or replay/reject."""
    key = (idempotency_key or "").strip()
    if not key:
        raise BadRequestError(
            "Missing or blank Idempotency-Key header",
            code="IDEMPOTENCY_KEY_REQUIRED",
            public_message="Idempotency-Key header is required for mutating requests.",
        )
    request_sha256 = compute_request_sha256(method=method, path=path, payload=payload)
    reservation_id = uuid.uuid4().hex
    now = clock.now()

    won, existing = await repo.reserve_idempotency_key(
        key=key,
        principal_sub=principal.sub,
        azp=principal.azp,
        request_sha256=request_sha256,
        reservation_id=reservation_id,
        now=now,
        retention_seconds=retention_seconds,
        in_progress_timeout_seconds=in_progress_timeout_seconds,
    )
    if not won:
        if existing is None:
            raise ConflictError(
                "A request with this Idempotency-Key is currently in progress.",
                code="IDEMPOTENCY_IN_PROGRESS",
                public_message="Request with this Idempotency-Key is already in progress.",
            )
        if existing.request_sha256 != request_sha256:
            raise UnprocessableEntityError(
                "Idempotency-Key already used with a different request payload",
                code="IDEMPOTENCY_KEY_REUSED",
                public_message="Idempotency-Key was already used with a different request.",
            )
        if existing.status == IdempotencyStatus.IN_PROGRESS or existing.status_code is None:
            raise ConflictError(
                "A request with this Idempotency-Key is currently in progress.",
                code="IDEMPOTENCY_IN_PROGRESS",
                public_message="Request with this Idempotency-Key is already in progress.",
            )
        return existing.status_code, existing.response_body

    try:
        return await repo.run_in_idempotent_transaction(
            key=key,
            principal_sub=principal.sub,
            azp=principal.azp,
            request_sha256=request_sha256,
            reservation_id=reservation_id,
            now=now,
            statement_timeout_seconds=statement_timeout_seconds,
            allow_missing_reservation=allow_missing_reservation,
            action=action,
        )
    except BaseException:
        await repo.release_idempotency_key(
            key=key,
            principal_sub=principal.sub,
            azp=principal.azp,
            reservation_id=reservation_id,
        )
        raise
