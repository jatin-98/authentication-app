"""Repository protocols and thread/async-safe in-memory implementations."""

import asyncio
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID

from auth_service.exceptions import UserAlreadyExistsError


@dataclass
class UserRecord:
    """Internal persisted user entity."""

    id: UUID
    email: str
    username: str
    password_hash: str
    roles: list[str] = field(default_factory=lambda: ["user"])
    is_active: bool = True
    created_at: datetime = field(default_factory=lambda: datetime.now(tz=UTC))


class UserRepository(Protocol):
    """Storage abstraction for user accounts."""

    async def create(self, user: UserRecord) -> UserRecord:
        """Persist a new user account."""
        ...

    async def get_by_id(self, user_id: UUID) -> UserRecord | None:
        """Fetch a user by unique ID."""
        ...

    async def get_by_identifier(self, identifier: str) -> UserRecord | None:
        """Fetch a user by normalized email or username."""
        ...

    async def update_password_hash(self, user_id: UUID, password_hash: str) -> None:
        """Update a user's stored password hash."""
        ...

    async def set_active(self, user_id: UUID, is_active: bool) -> None:
        """Enable or disable a user account."""
        ...


class TokenRevocationStore(Protocol):
    """Storage abstraction for revoked JTIs and refresh token rotation families."""

    async def revoke_jti(self, jti: str, expires_at: int) -> None:
        """Mark a token JTI as revoked until its expiration time."""
        ...

    async def is_jti_revoked(self, jti: str) -> bool:
        """Return True if the JTI has been revoked."""
        ...

    async def mark_refresh_token_used(self, jti: str, expires_at: int) -> bool:
        """Record a refresh token JTI as consumed; return False if already used."""
        ...

    async def revoke_family(self, family_id: str, expires_at: int) -> None:
        """Revoke an entire refresh token family."""
        ...

    async def is_family_revoked(self, family_id: str) -> bool:
        """Return True if the token family has been revoked."""
        ...


class InMemoryUserRepository:
    """Async-safe in-memory user store for sidecar/standalone deployments and tests."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._users_by_id: dict[UUID, UserRecord] = {}
        self._id_by_email: dict[str, UUID] = {}
        self._id_by_username: dict[str, UUID] = {}

    async def create(self, user: UserRecord) -> UserRecord:
        """Persist a new user while enforcing email and username uniqueness."""
        email = user.email.strip().lower()
        username = user.username.strip().lower()
        async with self._lock:
            if email in self._id_by_email:
                raise UserAlreadyExistsError("A user with this email already exists")
            if username in self._id_by_username:
                raise UserAlreadyExistsError("A user with this username already exists")
            stored = UserRecord(
                id=user.id,
                email=email,
                username=username,
                password_hash=user.password_hash,
                roles=list(user.roles),
                is_active=user.is_active,
                created_at=user.created_at,
            )
            self._users_by_id[stored.id] = stored
            self._id_by_email[email] = stored.id
            self._id_by_username[username] = stored.id
            return stored

    async def get_by_id(self, user_id: UUID) -> UserRecord | None:
        """Return user by UUID if present."""
        async with self._lock:
            return self._users_by_id.get(user_id)

    async def get_by_identifier(self, identifier: str) -> UserRecord | None:
        """Return user matching email or username."""
        normalized = identifier.strip().lower()
        async with self._lock:
            user_id = self._id_by_email.get(normalized) or self._id_by_username.get(normalized)
            if user_id is None:
                return None
            return self._users_by_id.get(user_id)

    async def update_password_hash(self, user_id: UUID, password_hash: str) -> None:
        """Upgrade or replace a user's stored password hash."""
        async with self._lock:
            user = self._users_by_id.get(user_id)
            if user is not None:
                user.password_hash = password_hash

    async def set_active(self, user_id: UUID, is_active: bool) -> None:
        """Activate or deactivate a user account."""
        async with self._lock:
            user = self._users_by_id.get(user_id)
            if user is not None:
                user.is_active = is_active


class InMemoryTokenRevocationStore:
    """Async-safe in-memory store with TTL pruning for revoked tokens and families."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._revoked_jtis: dict[str, int] = {}
        self._used_refresh_jtis: dict[str, int] = {}
        self._revoked_families: dict[str, int] = {}

    def _prune_expired(self, now_ts: int) -> None:
        self._revoked_jtis = {k: v for k, v in self._revoked_jtis.items() if v > now_ts}
        self._used_refresh_jtis = {k: v for k, v in self._used_refresh_jtis.items() if v > now_ts}
        self._revoked_families = {k: v for k, v in self._revoked_families.items() if v > now_ts}

    async def revoke_jti(self, jti: str, expires_at: int) -> None:
        """Revoke a specific token JTI until its expiry."""
        now_ts = int(time.time())
        async with self._lock:
            self._prune_expired(now_ts)
            if expires_at > now_ts:
                self._revoked_jtis[jti] = expires_at

    async def is_jti_revoked(self, jti: str) -> bool:
        """Check whether a token JTI is currently revoked."""
        now_ts = int(time.time())
        async with self._lock:
            self._prune_expired(now_ts)
            return jti in self._revoked_jtis

    async def mark_refresh_token_used(self, jti: str, expires_at: int) -> bool:
        """Mark refresh JTI as consumed; return False if already consumed (reuse)."""
        now_ts = int(time.time())
        async with self._lock:
            self._prune_expired(now_ts)
            if jti in self._used_refresh_jtis:
                return False
            self._used_refresh_jtis[jti] = max(expires_at, now_ts + 1)
            return True

    async def revoke_family(self, family_id: str, expires_at: int) -> None:
        """Revoke a refresh token family to block all descendant tokens."""
        now_ts = int(time.time())
        async with self._lock:
            self._prune_expired(now_ts)
            if expires_at > now_ts:
                self._revoked_families[family_id] = expires_at

    async def is_family_revoked(self, family_id: str) -> bool:
        """Check whether a refresh token family has been revoked."""
        now_ts = int(time.time())
        async with self._lock:
            self._prune_expired(now_ts)
            return family_id in self._revoked_families
