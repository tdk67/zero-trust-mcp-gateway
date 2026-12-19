"""Bounded in-memory server-side sessions and single-use PKCE state (DESIGN §3.6)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from src.shared.config import AppConfig
from src.shared.errors import AuthError, BadRequestError
from src.shared.ports import ClockPort
from src.shared.schemas import VerifiedPrincipal

SESSION_COOKIE_NAME = "zt_session"


@dataclass
class SessionRecord:
    """Server-side authenticated BFF session (tokens never leave web-bff)."""

    session_id: str
    user_token: str
    refresh_token: str | None
    principal: VerifiedPrincipal
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime
    # Serialises refresh-token rotation so concurrent requests never reuse a rotated token.
    refresh_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    # Decoded (never raw) token claims and tool list from the latest chat, for the Inspector.
    last_agent_turn: dict[str, Any] | None = None
    # Single-use OAuth states for pending delegation grant consents bound to this session.
    pending_grant_states: set[str] = field(default_factory=set)


@dataclass(frozen=True, slots=True)
class PendingPkceState:
    state: str
    code_verifier: str
    created_at: datetime


class InMemorySessionStore:
    """Bounded server-side session & single-use PKCE state store."""

    def __init__(
        self,
        *,
        idle_ttl_seconds: int,
        max_ttl_seconds: int,
        clock: ClockPort,
        pkce_state_ttl_seconds: int,
        max_pkce_states: int,
        max_sessions: int,
    ) -> None:
        self._idle_ttl = timedelta(seconds=idle_ttl_seconds)
        self._max_ttl = timedelta(seconds=max_ttl_seconds)
        self._pkce_ttl = timedelta(seconds=pkce_state_ttl_seconds)
        self._max_pkce_states = max_pkce_states
        self._max_sessions = max_sessions
        self._clock = clock
        self._sessions: dict[str, SessionRecord] = {}
        self._pkce_states: dict[str, PendingPkceState] = {}

    @classmethod
    def from_config(cls, cfg: AppConfig, *, clock: ClockPort) -> InMemorySessionStore:
        """Construct InMemorySessionStore strictly from validated AppConfig."""
        scfg = cfg.session
        return cls(
            idle_ttl_seconds=scfg.idle_ttl_seconds,
            max_ttl_seconds=scfg.max_ttl_seconds,
            clock=clock,
            pkce_state_ttl_seconds=scfg.pkce_state_ttl_seconds,
            max_pkce_states=scfg.max_pkce_states,
            max_sessions=scfg.max_sessions,
        )

    def _sweep_pkce_states(self, now: datetime) -> None:
        expired = [k for k, v in self._pkce_states.items() if (now - v.created_at) > self._pkce_ttl]
        for k in expired:
            del self._pkce_states[k]
        while len(self._pkce_states) >= self._max_pkce_states:
            oldest_key = min(self._pkce_states, key=lambda k: self._pkce_states[k].created_at)
            del self._pkce_states[oldest_key]

    def _sweep_sessions(self, now: datetime) -> None:
        expired = [
            k
            for k, v in self._sessions.items()
            if now >= v.expires_at or (now - v.last_seen_at) >= self._idle_ttl
        ]
        for k in expired:
            del self._sessions[k]
        while len(self._sessions) >= self._max_sessions:
            oldest_key = min(self._sessions, key=lambda k: self._sessions[k].last_seen_at)
            del self._sessions[oldest_key]

    def issue_pkce_state(self) -> tuple[str, str]:
        """Return ``(state, S256 code_challenge)``; the verifier stays server-side."""
        now = self._clock.now()
        self._sweep_pkce_states(now)
        verifier = secrets.token_urlsafe(48)
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
        challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        state = secrets.token_urlsafe(24)
        self._pkce_states[state] = PendingPkceState(
            state=state, code_verifier=verifier, created_at=now
        )
        return state, challenge

    def consume_pkce_state(self, state: str) -> str:
        entry = self._pkce_states.pop(state, None)
        if entry is None:
            raise BadRequestError(
                "Invalid or replayed OIDC state",
                code="INVALID_OIDC_STATE",
                public_message="Invalid or expired login state.",
            )
        if (self._clock.now() - entry.created_at) > self._pkce_ttl:
            raise BadRequestError(
                "Expired OIDC state",
                code="EXPIRED_OIDC_STATE",
                public_message="Login state expired; please retry.",
            )
        return entry.code_verifier

    def create_session(
        self,
        *,
        user_token: str,
        refresh_token: str | None,
        principal: VerifiedPrincipal,
    ) -> SessionRecord:
        """New session bounded by the configured max TTL (the user token is refreshed within it)."""
        now = self._clock.now()
        self._sweep_sessions(now)
        sid = secrets.token_urlsafe(32)
        rec = SessionRecord(
            session_id=sid,
            user_token=user_token,
            refresh_token=refresh_token,
            principal=principal,
            created_at=now,
            last_seen_at=now,
            expires_at=now + self._max_ttl,
        )
        self._sessions[sid] = rec
        return rec

    def get_valid_session(self, session_id: str | None) -> SessionRecord:
        if not session_id or session_id not in self._sessions:
            raise AuthError(
                "Missing or unknown session",
                code="UNAUTHENTICATED",
                http_status=401,
                public_message="Authentication required.",
            )
        rec = self._sessions[session_id]
        now = self._clock.now()
        if now >= rec.expires_at or (now - rec.last_seen_at) >= self._idle_ttl:
            self._sessions.pop(session_id, None)
            raise AuthError(
                "Session expired",
                code="SESSION_EXPIRED",
                http_status=401,
                public_message="Session expired; please log in again.",
            )
        rec.last_seen_at = now
        return rec

    def delete_session(self, session_id: str | None) -> None:
        if session_id:
            self._sessions.pop(session_id, None)
