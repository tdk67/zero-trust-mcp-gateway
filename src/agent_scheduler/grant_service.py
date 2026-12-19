"""Delegation grant lifecycle orchestration service (`DESIGN §10.4, §10.5`, `ADR-10`)."""

from __future__ import annotations

import base64
import json
import logging
import secrets
import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlencode

from src.agent_scheduler.crypto import GrantCipherPort
from src.agent_scheduler.oidc_client import GrantRefreshFailedError, OfflineOidcClientPort
from src.agent_scheduler.repository import GrantRecord, GrantRepository, GrantStatus
from src.shared.config import AppConfig
from src.shared.errors import (
    BadRequestError,
    ConflictError,
    ForbiddenError,
    IdpUnavailable,
    NotFoundError,
    SecretsUnavailable,
    TokenInvalid,
)
from src.shared.oidc_pkce import pkce_pair
from src.shared.ports import ClockPort
from src.shared.schemas import VerifiedPrincipal

log = logging.getLogger(__name__)


def _decode_jwt_payload(token: str) -> dict[str, Any]:
    """Decode the JSON payload of a JWT without re-verifying the signature.

    Used strictly for tokens received directly from Keycloak's confidential
    back-channel token endpoint inside the current request.
    """
    parts = token.split(".")
    if len(parts) != 3:
        raise TokenInvalid("Malformed JWT returned by identity provider")
    payload_b64 = parts[1]
    padded = payload_b64 + "=" * (-len(payload_b64) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        payload = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise TokenInvalid("Invalid JWT payload returned by identity provider") from exc
    if not isinstance(payload, dict):
        raise TokenInvalid("JWT payload must be a JSON object")
    return payload


@dataclass(frozen=True, slots=True)
class CreateGrantResult:
    """Result returned when initiating a delegation grant consent flow."""

    grant_id: str
    status: GrantStatus
    authorize_url: str
    state: str
    expires_at: datetime

    def to_response_dict(self) -> dict[str, Any]:
        return {
            "grant_id": self.grant_id,
            "status": self.status.value,
            "authorize_url": self.authorize_url,
            "state": self.state,
            "expires_at": self.expires_at.isoformat(),
        }


@dataclass(frozen=True, slots=True)
class RefreshedGrantToken:
    """Fresh access token obtained by refreshing an ACTIVE delegation grant."""

    grant_id: str
    access_token: str
    offline_sid: str
    expires_at: datetime
    scopes: tuple[str, ...]


class GrantService:
    """Orchestrates delegation grant creation, consent completion, refresh, and revocation."""

    def __init__(
        self,
        *,
        cfg: AppConfig,
        repository: GrantRepository,
        cipher: GrantCipherPort,
        oidc_client: OfflineOidcClientPort,
        clock: ClockPort,
        active_run_finder: Callable[[str], Awaitable[Sequence[str]]] | None = None,
        workflow_canceller: Callable[[str], Awaitable[None]] | None = None,
        on_grant_revoked: Callable[[str, Sequence[str]], Awaitable[None]] | None = None,
    ) -> None:
        self._cfg = cfg
        self._repo = repository
        self._cipher = cipher
        self._oidc = oidc_client
        self._clock = clock
        self._active_run_finder = active_run_finder
        self._workflow_canceller = workflow_canceller
        self._on_grant_revoked = on_grant_revoked

    def _requested_scopes_for_action(self, action_scopes: Sequence[str]) -> tuple[str, ...]:
        ordered = [
            "openid",
            self._cfg.oidc.offline_scope,
            f"aud-{self._cfg.oidc.client_ids.mcp_gateway}",
            *action_scopes,
        ]
        deduped: list[str] = []
        seen: set[str] = set()
        for scope in ordered:
            if scope not in seen:
                seen.add(scope)
                deduped.append(scope)
        return tuple(deduped)

    def _build_authorize_url(
        self,
        *,
        redirect_uri: str,
        code_challenge: str,
        state: str,
        scopes: Sequence[str],
    ) -> str:
        front = self._cfg.oidc.front_url.rstrip("/")
        realm = self._cfg.oidc.realm
        base = f"{front}/realms/{realm}/protocol/openid-connect/auth"
        query = urlencode(
            {
                "client_id": self._cfg.oidc.client_ids.agent_scheduler,
                "response_type": "code",
                "prompt": "consent",
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
                "state": state,
                "redirect_uri": redirect_uri,
                "scope": " ".join(scopes),
            }
        )
        return f"{base}?{query}"

    async def create_grant(
        self,
        *,
        principal: VerifiedPrincipal,
        action: str,
        lifetime_seconds: int,
        redirect_uri: str,
    ) -> CreateGrantResult:
        """Create a PENDING_CONSENT grant and return the Keycloak PKCE consent URL."""
        action_cfg = self._cfg.scheduler.actions.get(action)
        if action_cfg is None:
            raise BadRequestError(
                f"Unknown scheduler action: {action!r}",
                details={"action": action},
            )

        eligible_roles = set(self._cfg.oidc.offline_eligible_roles)
        if not (principal.roles & eligible_roles):
            raise ForbiddenError(
                "Caller role is not eligible for offline delegation grants",
                details={"action": action},
            )
        if action_cfg.required_role not in principal.roles:
            raise ForbiddenError(
                "Caller lacks required role for requested scheduler action",
                details={"action": action, "required_role": action_cfg.required_role},
            )

        max_lifetime = self._cfg.scheduler.max_grant_lifetime_seconds
        if not (1 <= lifetime_seconds <= max_lifetime):
            raise BadRequestError(
                f"lifetime_seconds must be between 1 and {max_lifetime}",
                details={"max_grant_lifetime_seconds": max_lifetime},
            )
        if not redirect_uri.strip():
            raise BadRequestError("redirect_uri must be non-empty")

        code_verifier, code_challenge = pkce_pair()
        consent_state = secrets.token_urlsafe(32)
        pkce_ciphertext = await self._cipher.encrypt(code_verifier)

        created_at = self._clock.now()
        expires_at = created_at + timedelta(seconds=lifetime_seconds)
        grant_id = f"gr_{uuid.uuid4().hex}"
        action_scopes = tuple(action_cfg.scopes)
        requested_scopes = self._requested_scopes_for_action(action_scopes)

        record = GrantRecord(
            grant_id=grant_id,
            owner_sub=principal.sub,
            action=action,
            scopes=action_scopes,
            offline_sid=None,
            refresh_token_ciphertext=None,
            status=GrantStatus.PENDING_CONSENT,
            created_at=created_at,
            expires_at=expires_at,
            consent_state=consent_state,
            pkce_verifier_ciphertext=pkce_ciphertext,
        )
        await self._repo.create_grant(record)

        authorize_url = self._build_authorize_url(
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            state=consent_state,
            scopes=requested_scopes,
        )
        return CreateGrantResult(
            grant_id=grant_id,
            status=GrantStatus.PENDING_CONSENT,
            authorize_url=authorize_url,
            state=consent_state,
            expires_at=expires_at,
        )

    async def complete_consent(
        self,
        *,
        code: str,
        state: str,
        redirect_uri: str,
    ) -> GrantRecord:
        """Exchange the Keycloak authorization code and activate the pending grant."""
        if not code.strip() or not state.strip() or not redirect_uri.strip():
            raise BadRequestError("code, state, and redirect_uri are required")

        grant = await self._repo.get_by_consent_state(state)
        if grant is None:
            raise NotFoundError("No pending grant found for consent state")
        if grant.status != GrantStatus.PENDING_CONSENT:
            raise ConflictError(f"Grant is not pending consent (status={grant.status.value})")
        if grant.expires_at <= self._clock.now():
            await self._repo.mark_expired(grant.grant_id)
            raise BadRequestError("Grant expired before consent was completed")
        if not grant.pkce_verifier_ciphertext:
            raise ConflictError("Pending grant is missing PKCE verifier ciphertext")

        code_verifier = await self._cipher.decrypt(grant.pkce_verifier_ciphertext)
        token_result = await self._oidc.exchange_authorization_code(
            code, code_verifier, redirect_uri
        )
        if not token_result.refresh_token:
            raise TokenInvalid("Identity provider did not issue an offline refresh token")

        refresh_payload = _decode_jwt_payload(token_result.refresh_token)
        if refresh_payload.get("typ") != "Offline":
            raise TokenInvalid(
                "Refresh token is not an Offline token",
                details={"typ": refresh_payload.get("typ")},
            )

        access_payload = _decode_jwt_payload(token_result.access_token)
        if access_payload.get("sub") != grant.owner_sub:
            raise ForbiddenError(
                "Consent token subject does not match grant owner"
            )

        requested_set = set(self._requested_scopes_for_action(grant.scopes))
        granted_set = set(token_result.scope.split())
        extra_scopes = granted_set - requested_set
        if extra_scopes:
            raise ForbiddenError(
                "Granted scopes exceed requested delegation scopes",
                details={"extra_scopes": sorted(extra_scopes)},
            )
        missing_action_scopes = set(grant.scopes) - granted_set
        if missing_action_scopes:
            raise ForbiddenError(
                "Granted scopes are missing required action scopes",
                details={"missing_scopes": sorted(missing_action_scopes)},
            )

        offline_sid = refresh_payload.get("sid") or access_payload.get("sid")
        if not isinstance(offline_sid, str) or not offline_sid:
            raise TokenInvalid("Offline grant tokens are missing 'sid' claim")

        refresh_ciphertext = await self._cipher.encrypt(token_result.refresh_token)
        return await self._repo.activate_grant(
            grant.grant_id,
            offline_sid=offline_sid,
            refresh_token_ciphertext=refresh_ciphertext,
            scopes=grant.scopes,
        )

    async def refresh_grant_token(self, grant_id: str) -> RefreshedGrantToken:
        """Refresh an ACTIVE grant's offline token, handling expiry, rotation, and invalidation."""
        grant = await self._repo.get_by_id(grant_id)
        if grant is None:
            raise NotFoundError(f"Grant {grant_id!r} not found")
        if grant.status != GrantStatus.ACTIVE:
            raise ConflictError(
                f"Grant is not active (status={grant.status.value})"
            )
        now = self._clock.now()
        if grant.expires_at <= now:
            await self._repo.mark_expired(grant_id)
            raise GrantRefreshFailedError("Delegation grant has expired")
        if not grant.refresh_token_ciphertext or not grant.offline_sid:
            await self._repo.mark_invalidated(grant_id)
            raise GrantRefreshFailedError("Delegation grant is missing stored credentials")

        refresh_token = await self._cipher.decrypt(grant.refresh_token_ciphertext)
        try:
            refreshed = await self._oidc.refresh_offline_token(refresh_token)
        except GrantRefreshFailedError:
            await self._repo.mark_invalidated(grant_id)
            raise

        if refreshed.refresh_token and refreshed.refresh_token != refresh_token:
            new_ciphertext = await self._cipher.encrypt(refreshed.refresh_token)
            await self._repo.update_refresh_token(grant_id, new_ciphertext)

        try:
            exchanged = await self._oidc.exchange_token_for_audience(
                refreshed.access_token,
                audience=self._cfg.oidc.client_ids.mcp_gateway,
                scopes=grant.scopes,
            )
        except GrantRefreshFailedError:
            await self._repo.mark_invalidated(grant_id)
            raise

        token_expires_at = self._clock.now() + timedelta(seconds=exchanged.expires_in)
        return RefreshedGrantToken(
            grant_id=grant.grant_id,
            access_token=exchanged.access_token,
            offline_sid=grant.offline_sid,
            expires_at=token_expires_at,
            scopes=grant.scopes,
        )

    async def revoke_grant(
        self,
        grant_id: str,
        *,
        actor_sub: str,
        is_admin: bool = False,
    ) -> GrantRecord:
        """Revoke a grant idempotently, cancel active runs, and best-effort revoke at Keycloak."""
        grant = await self._repo.get_by_id(grant_id)
        if grant is None:
            raise NotFoundError(f"Grant {grant_id!r} not found")
        if not is_admin and grant.owner_sub != actor_sub:
            raise ForbiddenError("Only the grant owner or an admin may revoke this grant")
        if grant.status == GrantStatus.REVOKED:
            return grant

        ciphertext = grant.refresh_token_ciphertext
        revoked = await self._repo.revoke_grant(
            grant_id,
            revoked_at=self._clock.now(),
            revoked_by_sub=actor_sub,
        )

        active_run_ids: list[str] = []
        if self._active_run_finder is not None:
            active_run_ids = list(await self._active_run_finder(grant_id))
            if self._workflow_canceller is not None:
                for run_id in active_run_ids:
                    try:
                        await self._workflow_canceller(run_id)
                    except Exception:
                        log.exception(
                            "Failed cancelling active workflow run %s for revoked grant %s",
                            run_id,
                            grant_id,
                        )
        if self._on_grant_revoked is not None:
            try:
                await self._on_grant_revoked(grant_id, active_run_ids)
            except Exception:
                log.exception(
                    "Failed post-revoke schedule/run cleanup for revoked grant %s",
                    grant_id,
                )

        if ciphertext:
            try:
                refresh_token = await self._cipher.decrypt(ciphertext)
                await self._oidc.revoke_token(refresh_token)
            except (GrantRefreshFailedError, IdpUnavailable, SecretsUnavailable) as exc:
                log.warning(
                    "Best-effort RFC 7009 revoke failed for grant %s: %s",
                    grant_id,
                    exc.message,
                )

        return revoked

    async def resolve_active_grant_action(
        self,
        *,
        grant_id: str,
        offline_sid: str,
    ) -> GrantRecord:
        """Resolve an active, unexpired grant bound to offline_sid (no secrets exposed)."""
        grant = await self._repo.get_by_id(grant_id)
        if grant is None:
            raise NotFoundError(f"Grant {grant_id!r} not found")
        if (
            grant.status != GrantStatus.ACTIVE
            or grant.offline_sid != offline_sid
            or grant.expires_at <= self._clock.now()
        ):
            raise NotFoundError(f"Active grant {grant_id!r} not found for session")
        return grant

    async def list_grants(self, owner_sub: str) -> list[GrantRecord]:
        return await self._repo.list_for_owner(owner_sub)

    async def get_grant(
        self, grant_id: str, *, actor_sub: str, is_admin: bool = False
    ) -> GrantRecord:
        grant = await self._repo.get_by_id(grant_id)
        if grant is None:
            raise NotFoundError(f"Grant {grant_id!r} not found")
        if not is_admin and grant.owner_sub != actor_sub:
            raise ForbiddenError("Only the grant owner or an admin may view this grant")
        return grant
