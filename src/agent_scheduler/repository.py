"""Async grant persistence layer (`scheduler.grants`) with in-memory and asyncpg adapters."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime
from enum import Enum
from typing import Any, Protocol, runtime_checkable

import asyncpg

from src.shared.db_pool import HotSwappableAsyncpgPool
from src.shared.errors import ConflictError, NotFoundError


class GrantStatus(str, Enum):
    """Lifecycle states for a delegation grant (DESIGN §10.4)."""

    PENDING_CONSENT = "PENDING_CONSENT"
    ACTIVE = "ACTIVE"
    REVOKED = "REVOKED"
    EXPIRED = "EXPIRED"
    INVALIDATED = "INVALIDATED"


@dataclass(frozen=True, slots=True)
class GrantRecord:
    """Domain record matching `scheduler.grants`."""

    grant_id: str
    owner_sub: str
    action: str
    scopes: tuple[str, ...]
    offline_sid: str | None
    refresh_token_ciphertext: str | None
    status: GrantStatus
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None = None
    revoked_by_sub: str | None = None
    consent_state: str | None = None
    pkce_verifier_ciphertext: str | None = None

    def to_public_dict(self) -> dict[str, Any]:
        """Serialize safe API fields (never exposes ciphertexts, PKCE verifiers, or state)."""
        return {
            "grant_id": self.grant_id,
            "owner_sub": self.owner_sub,
            "action": self.action,
            "scopes": list(self.scopes),
            "offline_sid": self.offline_sid,
            "status": self.status.value,
            "created_at": self.created_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
            "revoked_at": self.revoked_at.isoformat() if self.revoked_at is not None else None,
            "revoked_by_sub": self.revoked_by_sub,
        }


@runtime_checkable
class GrantRepository(Protocol):
    """Async repository boundary for `scheduler.grants`."""

    async def create_grant(self, record: GrantRecord) -> GrantRecord: ...

    async def get_by_id(self, grant_id: str) -> GrantRecord | None: ...

    async def get_by_consent_state(self, consent_state: str) -> GrantRecord | None: ...

    async def list_for_owner(self, owner_sub: str) -> list[GrantRecord]: ...

    async def activate_grant(
        self,
        grant_id: str,
        *,
        offline_sid: str,
        refresh_token_ciphertext: str,
        scopes: Sequence[str],
    ) -> GrantRecord: ...

    async def update_refresh_token(
        self, grant_id: str, refresh_token_ciphertext: str
    ) -> GrantRecord: ...

    async def revoke_grant(
        self, grant_id: str, *, revoked_at: datetime, revoked_by_sub: str
    ) -> GrantRecord: ...

    async def mark_expired(self, grant_id: str) -> GrantRecord: ...

    async def mark_invalidated(self, grant_id: str) -> GrantRecord: ...


class InMemoryGrantRepository:
    """Async-safe in-memory GrantRepository enforcing uniqueness and state transitions."""

    def __init__(self) -> None:
        self._lock: asyncio.Lock | None = None
        self._grants: dict[str, GrantRecord] = {}

    def _get_lock(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    def _ensure_no_other_active(
        self, owner_sub: str, action: str, exclude_grant_id: str
    ) -> None:
        for existing in self._grants.values():
            if (
                existing.grant_id != exclude_grant_id
                and existing.status == GrantStatus.ACTIVE
                and existing.owner_sub == owner_sub
                and existing.action == action
            ):
                raise ConflictError(
                    "An active grant already exists for this owner and action",
                    details={"owner_sub": owner_sub, "action": action},
                )

    async def create_grant(self, record: GrantRecord) -> GrantRecord:
        if record.expires_at <= record.created_at:
            raise ValueError("expires_at must be strictly after created_at")
        async with self._get_lock():
            if record.grant_id in self._grants:
                raise ConflictError(f"Grant {record.grant_id!r} already exists")
            if record.status == GrantStatus.ACTIVE:
                self._ensure_no_other_active(record.owner_sub, record.action, record.grant_id)
            self._grants[record.grant_id] = record
            return record

    async def get_by_id(self, grant_id: str) -> GrantRecord | None:
        async with self._get_lock():
            return self._grants.get(grant_id)

    async def get_by_consent_state(self, consent_state: str) -> GrantRecord | None:
        async with self._get_lock():
            for record in self._grants.values():
                if record.consent_state == consent_state:
                    return record
            return None

    async def list_for_owner(self, owner_sub: str) -> list[GrantRecord]:
        async with self._get_lock():
            return sorted(
                (r for r in self._grants.values() if r.owner_sub == owner_sub),
                key=lambda r: r.created_at,
                reverse=True,
            )

    async def activate_grant(
        self,
        grant_id: str,
        *,
        offline_sid: str,
        refresh_token_ciphertext: str,
        scopes: Sequence[str],
    ) -> GrantRecord:
        async with self._get_lock():
            existing = self._grants.get(grant_id)
            if existing is None:
                raise NotFoundError(f"Grant {grant_id!r} not found")
            if existing.status != GrantStatus.PENDING_CONSENT:
                raise ConflictError(
                    f"Grant cannot be activated from status {existing.status.value}"
                )
            self._ensure_no_other_active(existing.owner_sub, existing.action, grant_id)
            updated = replace(
                existing,
                offline_sid=offline_sid,
                refresh_token_ciphertext=refresh_token_ciphertext,
                scopes=tuple(scopes),
                status=GrantStatus.ACTIVE,
                consent_state=None,
                pkce_verifier_ciphertext=None,
            )
            self._grants[grant_id] = updated
            return updated

    async def update_refresh_token(
        self, grant_id: str, refresh_token_ciphertext: str
    ) -> GrantRecord:
        async with self._get_lock():
            existing = self._grants.get(grant_id)
            if existing is None:
                raise NotFoundError(f"Grant {grant_id!r} not found")
            updated = replace(existing, refresh_token_ciphertext=refresh_token_ciphertext)
            self._grants[grant_id] = updated
            return updated

    async def revoke_grant(
        self, grant_id: str, *, revoked_at: datetime, revoked_by_sub: str
    ) -> GrantRecord:
        async with self._get_lock():
            existing = self._grants.get(grant_id)
            if existing is None:
                raise NotFoundError(f"Grant {grant_id!r} not found")
            if existing.status == GrantStatus.REVOKED:
                return existing
            updated = replace(
                existing,
                status=GrantStatus.REVOKED,
                revoked_at=revoked_at,
                revoked_by_sub=revoked_by_sub,
                consent_state=None,
                pkce_verifier_ciphertext=None,
            )
            self._grants[grant_id] = updated
            return updated

    async def mark_expired(self, grant_id: str) -> GrantRecord:
        async with self._get_lock():
            existing = self._grants.get(grant_id)
            if existing is None:
                raise NotFoundError(f"Grant {grant_id!r} not found")
            updated = replace(
                existing,
                status=GrantStatus.EXPIRED,
                consent_state=None,
                pkce_verifier_ciphertext=None,
            )
            self._grants[grant_id] = updated
            return updated

    async def mark_invalidated(self, grant_id: str) -> GrantRecord:
        async with self._get_lock():
            existing = self._grants.get(grant_id)
            if existing is None:
                raise NotFoundError(f"Grant {grant_id!r} not found")
            updated = replace(
                existing,
                status=GrantStatus.INVALIDATED,
                consent_state=None,
                pkce_verifier_ciphertext=None,
            )
            self._grants[grant_id] = updated
            return updated


_GRANT_COLUMNS = (
    "grant_id, owner_sub, action, scopes, offline_sid, refresh_token_ciphertext, "
    "status, created_at, expires_at, revoked_at, revoked_by_sub, consent_state, "
    "pkce_verifier_ciphertext"
)


def _row_to_grant(row: Mapping[str, Any]) -> GrantRecord:
    return GrantRecord(
        grant_id=str(row["grant_id"]),
        owner_sub=str(row["owner_sub"]),
        action=str(row["action"]),
        scopes=tuple(row["scopes"] or ()),
        offline_sid=row["offline_sid"],
        refresh_token_ciphertext=row["refresh_token_ciphertext"],
        status=GrantStatus(str(row["status"])),
        created_at=row["created_at"],
        expires_at=row["expires_at"],
        revoked_at=row["revoked_at"],
        revoked_by_sub=row["revoked_by_sub"],
        consent_state=row["consent_state"],
        pkce_verifier_ciphertext=row["pkce_verifier_ciphertext"],
    )


class PostgresGrantRepository:
    """Async asyncpg GrantRepository backed by `scheduler.grants`."""

    def __init__(self, pool: HotSwappableAsyncpgPool) -> None:
        self._pool = pool

    async def create_grant(self, record: GrantRecord) -> GrantRecord:
        try:
            row = await self._pool.fetchrow(
                "INSERT INTO scheduler.grants ("
                f"{_GRANT_COLUMNS}"
                ") VALUES ($1, $2, $3, $4::text[], $5, $6, $7, $8, $9, $10, $11, $12, $13) "
                f"RETURNING {_GRANT_COLUMNS}",
                record.grant_id,
                record.owner_sub,
                record.action,
                list(record.scopes),
                record.offline_sid,
                record.refresh_token_ciphertext,
                record.status.value,
                record.created_at,
                record.expires_at,
                record.revoked_at,
                record.revoked_by_sub,
                record.consent_state,
                record.pkce_verifier_ciphertext,
            )
        except (asyncpg.UniqueViolationError, asyncpg.CheckViolationError) as exc:
            raise ConflictError("Grant violates uniqueness or integrity constraint") from exc
        if row is None:
            raise RuntimeError("INSERT INTO scheduler.grants returned no row")
        return _row_to_grant(row)

    async def get_by_id(self, grant_id: str) -> GrantRecord | None:
        row = await self._pool.fetchrow(
            f"SELECT {_GRANT_COLUMNS} FROM scheduler.grants WHERE grant_id = $1",
            grant_id,
            idempotent=True,
        )
        return _row_to_grant(row) if row is not None else None

    async def get_by_consent_state(self, consent_state: str) -> GrantRecord | None:
        row = await self._pool.fetchrow(
            f"SELECT {_GRANT_COLUMNS} FROM scheduler.grants WHERE consent_state = $1",
            consent_state,
            idempotent=True,
        )
        return _row_to_grant(row) if row is not None else None

    async def list_for_owner(self, owner_sub: str) -> list[GrantRecord]:
        rows = await self._pool.fetch(
            f"SELECT {_GRANT_COLUMNS} FROM scheduler.grants "
            "WHERE owner_sub = $1 ORDER BY created_at DESC",
            owner_sub,
            idempotent=True,
        )
        return [_row_to_grant(r) for r in rows]

    async def activate_grant(
        self,
        grant_id: str,
        *,
        offline_sid: str,
        refresh_token_ciphertext: str,
        scopes: Sequence[str],
    ) -> GrantRecord:
        async def _tx(conn: asyncpg.Connection) -> GrantRecord:
            row = await conn.fetchrow(
                "UPDATE scheduler.grants "
                "SET offline_sid = $2, refresh_token_ciphertext = $3, scopes = $4::text[], "
                "status = $5, consent_state = NULL, pkce_verifier_ciphertext = NULL "
                "WHERE grant_id = $1 AND status = $6 "
                f"RETURNING {_GRANT_COLUMNS}",
                grant_id,
                offline_sid,
                refresh_token_ciphertext,
                list(scopes),
                GrantStatus.ACTIVE.value,
                GrantStatus.PENDING_CONSENT.value,
            )
            if row is None:
                exists = await conn.fetchval(
                    "SELECT status FROM scheduler.grants WHERE grant_id = $1",
                    grant_id,
                )
                if exists is None:
                    raise NotFoundError(f"Grant {grant_id!r} not found")
                raise ConflictError(f"Grant cannot be activated from status {exists}")
            return _row_to_grant(row)

        try:
            return await self._pool.run_in_transaction(_tx)
        except asyncpg.UniqueViolationError as exc:
            raise ConflictError(
                "An active grant already exists for this owner and action"
            ) from exc

    async def update_refresh_token(
        self, grant_id: str, refresh_token_ciphertext: str
    ) -> GrantRecord:
        row = await self._pool.fetchrow(
            "UPDATE scheduler.grants SET refresh_token_ciphertext = $2 "
            f"WHERE grant_id = $1 RETURNING {_GRANT_COLUMNS}",
            grant_id,
            refresh_token_ciphertext,
        )
        if row is None:
            raise NotFoundError(f"Grant {grant_id!r} not found")
        return _row_to_grant(row)

    async def revoke_grant(
        self, grant_id: str, *, revoked_at: datetime, revoked_by_sub: str
    ) -> GrantRecord:
        async def _tx(conn: asyncpg.Connection) -> GrantRecord:
            row = await conn.fetchrow(
                "UPDATE scheduler.grants "
                "SET status = $2, revoked_at = $3, revoked_by_sub = $4, "
                "consent_state = NULL, pkce_verifier_ciphertext = NULL "
                "WHERE grant_id = $1 AND status != $2 "
                f"RETURNING {_GRANT_COLUMNS}",
                grant_id,
                GrantStatus.REVOKED.value,
                revoked_at,
                revoked_by_sub,
            )
            if row is not None:
                return _row_to_grant(row)
            existing = await conn.fetchrow(
                f"SELECT {_GRANT_COLUMNS} FROM scheduler.grants WHERE grant_id = $1",
                grant_id,
            )
            if existing is None:
                raise NotFoundError(f"Grant {grant_id!r} not found")
            return _row_to_grant(existing)

        return await self._pool.run_in_transaction(_tx)

    async def _set_terminal_status(self, grant_id: str, status: GrantStatus) -> GrantRecord:
        row = await self._pool.fetchrow(
            "UPDATE scheduler.grants "
            "SET status = $2, consent_state = NULL, pkce_verifier_ciphertext = NULL "
            f"WHERE grant_id = $1 RETURNING {_GRANT_COLUMNS}",
            grant_id,
            status.value,
        )
        if row is None:
            raise NotFoundError(f"Grant {grant_id!r} not found")
        return _row_to_grant(row)

    async def mark_expired(self, grant_id: str) -> GrantRecord:
        return await self._set_terminal_status(grant_id, GrantStatus.EXPIRED)

    async def mark_invalidated(self, grant_id: str) -> GrantRecord:
        return await self._set_terminal_status(grant_id, GrantStatus.INVALIDATED)
