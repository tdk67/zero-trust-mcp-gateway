"""Grant persistence layer (`scheduler.grants`) with in-memory and Postgres adapters."""

from __future__ import annotations

import threading
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import datetime
from enum import Enum
from typing import Any, Protocol, runtime_checkable

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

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
    """Repository boundary for `scheduler.grants`."""

    def create_grant(self, record: GrantRecord) -> GrantRecord: ...

    def get_by_id(self, grant_id: str) -> GrantRecord | None: ...

    def get_by_consent_state(self, consent_state: str) -> GrantRecord | None: ...

    def list_for_owner(self, owner_sub: str) -> list[GrantRecord]: ...

    def activate_grant(
        self,
        grant_id: str,
        *,
        offline_sid: str,
        refresh_token_ciphertext: str,
        scopes: Sequence[str],
    ) -> GrantRecord: ...

    def update_refresh_token(
        self, grant_id: str, refresh_token_ciphertext: str
    ) -> GrantRecord: ...

    def revoke_grant(
        self, grant_id: str, *, revoked_at: datetime, revoked_by_sub: str
    ) -> GrantRecord: ...

    def mark_expired(self, grant_id: str) -> GrantRecord: ...

    def mark_invalidated(self, grant_id: str) -> GrantRecord: ...


class InMemoryGrantRepository:
    """Thread-safe in-memory GrantRepository enforcing uniqueness and state transitions."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._grants: dict[str, GrantRecord] = {}

    def create_grant(self, record: GrantRecord) -> GrantRecord:
        if record.expires_at <= record.created_at:
            raise ValueError("expires_at must be strictly after created_at")
        with self._lock:
            if record.grant_id in self._grants:
                raise ConflictError(f"Grant {record.grant_id!r} already exists")
            if record.status == GrantStatus.ACTIVE:
                self._ensure_no_other_active(record.owner_sub, record.action, record.grant_id)
            self._grants[record.grant_id] = record
            return record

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

    def get_by_id(self, grant_id: str) -> GrantRecord | None:
        with self._lock:
            return self._grants.get(grant_id)

    def get_by_consent_state(self, consent_state: str) -> GrantRecord | None:
        with self._lock:
            for record in self._grants.values():
                if record.consent_state == consent_state:
                    return record
            return None

    def list_for_owner(self, owner_sub: str) -> list[GrantRecord]:
        with self._lock:
            return sorted(
                (r for r in self._grants.values() if r.owner_sub == owner_sub),
                key=lambda r: r.created_at,
                reverse=True,
            )

    def activate_grant(
        self,
        grant_id: str,
        *,
        offline_sid: str,
        refresh_token_ciphertext: str,
        scopes: Sequence[str],
    ) -> GrantRecord:
        with self._lock:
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

    def update_refresh_token(
        self, grant_id: str, refresh_token_ciphertext: str
    ) -> GrantRecord:
        with self._lock:
            existing = self._grants.get(grant_id)
            if existing is None:
                raise NotFoundError(f"Grant {grant_id!r} not found")
            updated = replace(existing, refresh_token_ciphertext=refresh_token_ciphertext)
            self._grants[grant_id] = updated
            return updated

    def revoke_grant(
        self, grant_id: str, *, revoked_at: datetime, revoked_by_sub: str
    ) -> GrantRecord:
        with self._lock:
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

    def mark_expired(self, grant_id: str) -> GrantRecord:
        with self._lock:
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

    def mark_invalidated(self, grant_id: str) -> GrantRecord:
        with self._lock:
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


_METADATA = sa.MetaData(schema="scheduler")

_GRANTS_TABLE = sa.Table(
    "grants",
    _METADATA,
    sa.Column("grant_id", sa.Text(), primary_key=True),
    sa.Column("owner_sub", sa.Text(), nullable=False),
    sa.Column("action", sa.Text(), nullable=False),
    sa.Column("scopes", postgresql.ARRAY(sa.Text()), nullable=False),
    sa.Column("offline_sid", sa.Text(), nullable=True),
    sa.Column("refresh_token_ciphertext", sa.Text(), nullable=True),
    sa.Column("status", sa.Text(), nullable=False),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
    sa.Column("revoked_by_sub", sa.Text(), nullable=True),
    sa.Column("consent_state", sa.Text(), nullable=True),
    sa.Column("pkce_verifier_ciphertext", sa.Text(), nullable=True),
)


def _row_to_grant(row: sa.RowMapping) -> GrantRecord:
    return GrantRecord(
        grant_id=row["grant_id"],
        owner_sub=row["owner_sub"],
        action=row["action"],
        scopes=tuple(row["scopes"] or ()),
        offline_sid=row["offline_sid"],
        refresh_token_ciphertext=row["refresh_token_ciphertext"],
        status=GrantStatus(row["status"]),
        created_at=row["created_at"],
        expires_at=row["expires_at"],
        revoked_at=row["revoked_at"],
        revoked_by_sub=row["revoked_by_sub"],
        consent_state=row["consent_state"],
        pkce_verifier_ciphertext=row["pkce_verifier_ciphertext"],
    )


class PostgresGrantRepository:
    """SQLAlchemy Core GrantRepository backed by `scheduler.grants`."""

    def __init__(self, engine: sa.Engine) -> None:
        self._engine = engine

    def create_grant(self, record: GrantRecord) -> GrantRecord:
        stmt = (
            sa.insert(_GRANTS_TABLE)
            .values(
                grant_id=record.grant_id,
                owner_sub=record.owner_sub,
                action=record.action,
                scopes=list(record.scopes),
                offline_sid=record.offline_sid,
                refresh_token_ciphertext=record.refresh_token_ciphertext,
                status=record.status.value,
                created_at=record.created_at,
                expires_at=record.expires_at,
                revoked_at=record.revoked_at,
                revoked_by_sub=record.revoked_by_sub,
                consent_state=record.consent_state,
                pkce_verifier_ciphertext=record.pkce_verifier_ciphertext,
            )
            .returning(*_GRANTS_TABLE.c)
        )
        try:
            with self._engine.begin() as conn:
                row = conn.execute(stmt).mappings().one()
        except sa.exc.IntegrityError as exc:
            raise ConflictError("Grant violates uniqueness or integrity constraint") from exc
        return _row_to_grant(row)

    def get_by_id(self, grant_id: str) -> GrantRecord | None:
        stmt = sa.select(_GRANTS_TABLE).where(_GRANTS_TABLE.c.grant_id == grant_id)
        with self._engine.connect() as conn:
            row = conn.execute(stmt).mappings().one_or_none()
        return _row_to_grant(row) if row is not None else None

    def get_by_consent_state(self, consent_state: str) -> GrantRecord | None:
        stmt = sa.select(_GRANTS_TABLE).where(_GRANTS_TABLE.c.consent_state == consent_state)
        with self._engine.connect() as conn:
            row = conn.execute(stmt).mappings().one_or_none()
        return _row_to_grant(row) if row is not None else None

    def list_for_owner(self, owner_sub: str) -> list[GrantRecord]:
        stmt = (
            sa.select(_GRANTS_TABLE)
            .where(_GRANTS_TABLE.c.owner_sub == owner_sub)
            .order_by(_GRANTS_TABLE.c.created_at.desc())
        )
        with self._engine.connect() as conn:
            rows = conn.execute(stmt).mappings().all()
        return [_row_to_grant(r) for r in rows]

    def activate_grant(
        self,
        grant_id: str,
        *,
        offline_sid: str,
        refresh_token_ciphertext: str,
        scopes: Sequence[str],
    ) -> GrantRecord:
        stmt = (
            sa.update(_GRANTS_TABLE)
            .where(
                _GRANTS_TABLE.c.grant_id == grant_id,
                _GRANTS_TABLE.c.status == GrantStatus.PENDING_CONSENT.value,
            )
            .values(
                offline_sid=offline_sid,
                refresh_token_ciphertext=refresh_token_ciphertext,
                scopes=list(scopes),
                status=GrantStatus.ACTIVE.value,
                consent_state=None,
                pkce_verifier_ciphertext=None,
            )
            .returning(*_GRANTS_TABLE.c)
        )
        try:
            with self._engine.begin() as conn:
                row = conn.execute(stmt).mappings().one_or_none()
                if row is None:
                    exists = conn.execute(
                        sa.select(_GRANTS_TABLE.c.status).where(
                            _GRANTS_TABLE.c.grant_id == grant_id
                        )
                    ).scalar_one_or_none()
                    if exists is None:
                        raise NotFoundError(f"Grant {grant_id!r} not found")
                    raise ConflictError(f"Grant cannot be activated from status {exists}")
        except sa.exc.IntegrityError as exc:
            raise ConflictError(
                "An active grant already exists for this owner and action"
            ) from exc
        return _row_to_grant(row)

    def update_refresh_token(
        self, grant_id: str, refresh_token_ciphertext: str
    ) -> GrantRecord:
        stmt = (
            sa.update(_GRANTS_TABLE)
            .where(_GRANTS_TABLE.c.grant_id == grant_id)
            .values(refresh_token_ciphertext=refresh_token_ciphertext)
            .returning(*_GRANTS_TABLE.c)
        )
        with self._engine.begin() as conn:
            row = conn.execute(stmt).mappings().one_or_none()
        if row is None:
            raise NotFoundError(f"Grant {grant_id!r} not found")
        return _row_to_grant(row)

    def revoke_grant(
        self, grant_id: str, *, revoked_at: datetime, revoked_by_sub: str
    ) -> GrantRecord:
        stmt = (
            sa.update(_GRANTS_TABLE)
            .where(
                _GRANTS_TABLE.c.grant_id == grant_id,
                _GRANTS_TABLE.c.status != GrantStatus.REVOKED.value,
            )
            .values(
                status=GrantStatus.REVOKED.value,
                revoked_at=revoked_at,
                revoked_by_sub=revoked_by_sub,
                consent_state=None,
                pkce_verifier_ciphertext=None,
            )
            .returning(*_GRANTS_TABLE.c)
        )
        with self._engine.begin() as conn:
            row = conn.execute(stmt).mappings().one_or_none()
            if row is not None:
                return _row_to_grant(row)
            existing = conn.execute(
                sa.select(_GRANTS_TABLE).where(_GRANTS_TABLE.c.grant_id == grant_id)
            ).mappings().one_or_none()
        if existing is None:
            raise NotFoundError(f"Grant {grant_id!r} not found")
        return _row_to_grant(existing)

    def _set_terminal_status(self, grant_id: str, status: GrantStatus) -> GrantRecord:
        stmt = (
            sa.update(_GRANTS_TABLE)
            .where(_GRANTS_TABLE.c.grant_id == grant_id)
            .values(
                status=status.value,
                consent_state=None,
                pkce_verifier_ciphertext=None,
            )
            .returning(*_GRANTS_TABLE.c)
        )
        with self._engine.begin() as conn:
            row = conn.execute(stmt).mappings().one_or_none()
        if row is None:
            raise NotFoundError(f"Grant {grant_id!r} not found")
        return _row_to_grant(row)

    def mark_expired(self, grant_id: str) -> GrantRecord:
        return self._set_terminal_status(grant_id, GrantStatus.EXPIRED)

    def mark_invalidated(self, grant_id: str) -> GrantRecord:
        return self._set_terminal_status(grant_id, GrantStatus.INVALIDATED)
