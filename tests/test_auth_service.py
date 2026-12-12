"""Unit tests for AuthService business logic and edge cases."""

from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from src.exceptions import (
    InactiveUserError,
    InvalidCredentialsError,
    InvalidTokenError,
    TokenReuseDetectedError,
    TokenRevokedError,
    UserNotFoundError,
    WeakPasswordError,
)
from src.repositories import InMemoryTokenRevocationStore, InMemoryUserRepository
from src.schemas import TokenClaims, UserRegisterRequest
from src.security.jwt import JWTManager
from src.services.auth_service import AuthService


async def test_auth_service_register_and_authenticate_flows(
    auth_service: AuthService,
    user_repo: InMemoryUserRepository,
) -> None:
    """AuthService should register users, verify credentials, and upgrade hashes if needed."""
    user = await auth_service.register(
        UserRegisterRequest(
            email="dev@example.com",
            username="dev_user",
            password="Password123",
        )
    )
    assert user.roles == ["user"]

    admin = await auth_service.register(
        UserRegisterRequest(
            email="admin@example.com",
            username="admin_user",
            password="Password123",
        ),
        roles=["user", "admin"],
    )
    assert admin.roles == ["user", "admin"]

    with pytest.raises(WeakPasswordError):
        await auth_service.register(
            UserRegisterRequest(
                email="weak@example.com",
                username="weak_user",
                password="alllowercase1",
            )
        )

    # Authenticate by email and username
    pair_email = await auth_service.authenticate("dev@example.com", "Password123")
    pair_username = await auth_service.authenticate("dev_user", "Password123")
    assert pair_email.access_token
    assert pair_username.refresh_token

    # Unknown user & wrong password
    with pytest.raises(InvalidCredentialsError):
        await auth_service.authenticate("nobody@example.com", "Password123")
    with pytest.raises(InvalidCredentialsError):
        await auth_service.authenticate("dev@example.com", "WrongPass123")

    # Inactive user cannot authenticate or verify
    await user_repo.set_active(user.id, False)
    with pytest.raises(InactiveUserError):
        await auth_service.authenticate("dev@example.com", "Password123")
    with pytest.raises(InactiveUserError):
        await auth_service.verify_access_token(pair_email.access_token)


async def test_auth_service_password_hash_upgrade_on_login(
    auth_service: AuthService,
    user_repo: InMemoryUserRepository,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AuthService should persist upgraded password hashes returned by verify_and_update."""
    user = await auth_service.register(
        UserRegisterRequest(
            email="upgrade@example.com",
            username="upgrade_user",
            password="Password123",
        )
    )
    monkeypatch.setattr(
        auth_service._passwords,
        "verify_and_update",
        lambda _plain, _hashed: (True, "$argon2id$upgraded-hash"),
    )
    await auth_service.authenticate("upgrade_user", "Password123")
    stored = await user_repo.get_by_id(user.id)
    assert stored is not None
    assert stored.password_hash == "$argon2id$upgraded-hash"


async def test_auth_service_refresh_rotation_reuse_and_logout(
    auth_service: AuthService,
    revocation_store: InMemoryTokenRevocationStore,
) -> None:
    """Refresh rotation, reuse detection, revocation, and logout should behave securely."""
    await auth_service.register(
        UserRegisterRequest(
            email="rot@example.com",
            username="rot_user",
            password="Password123",
        )
    )
    tokens = await auth_service.authenticate("rot_user", "Password123")

    # Rotate once -> succeeds
    rotated = await auth_service.refresh_tokens(tokens.refresh_token)
    assert rotated.access_token != tokens.access_token
    assert rotated.refresh_token != tokens.refresh_token

    # Reuse old refresh token -> triggers TokenReuseDetectedError and revokes family
    with pytest.raises(TokenReuseDetectedError):
        await auth_service.refresh_tokens(tokens.refresh_token)

    # Subsequent use of rotated descendant refresh token is now blocked via family revocation
    with pytest.raises(TokenRevokedError, match="family"):
        await auth_service.refresh_tokens(rotated.refresh_token)

    # New login -> test explicit logout revoking access + refresh
    fresh = await auth_service.authenticate("rot_user", "Password123")
    await auth_service.logout(access_token=fresh.access_token, refresh_token=fresh.refresh_token)

    with pytest.raises(TokenRevokedError, match="Access token"):
        await auth_service.verify_access_token(fresh.access_token)
    with pytest.raises(TokenRevokedError, match="Refresh token"):
        await auth_service.refresh_tokens(fresh.refresh_token)

    # Logout with neither token is a safe no-op
    await auth_service.logout()

    # Revoked jti directly
    assert await revocation_store.is_jti_revoked("nonexistent") is False


async def test_auth_service_introspect_and_edge_cases(
    auth_service: AuthService,
    jwt_manager: JWTManager,
    user_repo: InMemoryUserRepository,
) -> None:
    """Introspection and get_user should handle active, revoked, missing, and invalid UUID cases."""
    user = await auth_service.register(
        UserRegisterRequest(
            email="intro@example.com",
            username="intro_user",
            password="Password123",
        )
    )
    tokens = await auth_service.authenticate("intro_user", "Password123")

    active_res = await auth_service.introspect_token(
        tokens.access_token,
        token_type_hint="access",
    )
    assert active_res.active is True
    assert active_res.sub == str(user.id)
    assert active_res.token_type == "access"

    bad_res = await auth_service.introspect_token("not.a.jwt")
    assert bad_res.active is False

    # Logout and check introspect for both access (revoked jti) and refresh (revoked family)
    await auth_service.logout(access_token=tokens.access_token, refresh_token=tokens.refresh_token)
    assert (await auth_service.introspect_token(tokens.access_token)).active is False
    assert (await auth_service.introspect_token(tokens.refresh_token)).active is False

    # Refresh token whose family was revoked without revoking the second jti directly
    fresh = await auth_service.authenticate("intro_user", "Password123")
    rotated = await auth_service.refresh_tokens(fresh.refresh_token)
    with pytest.raises(TokenReuseDetectedError):
        await auth_service.refresh_tokens(fresh.refresh_token)
    assert (await auth_service.introspect_token(rotated.refresh_token)).active is False

    # Valid get_user vs invalid UUID vs non-existent user
    fetched = await auth_service.get_user(str(user.id))
    assert fetched.username == "intro_user"

    with pytest.raises(InvalidTokenError, match="UUID"):
        await auth_service.get_user("not-a-uuid")

    missing_token, _, _ = jwt_manager.create_access_token(
        user_id=str(uuid4()),
        email="ghost@example.com",
        username="ghost",
        roles=["user"],
    )
    with pytest.raises(UserNotFoundError):
        await auth_service.verify_access_token(missing_token)

    # Edge branch: refresh_tokens when decoded claims unexpectedly have family_id=None
    mock_jwt = MagicMock(spec=JWTManager)
    mock_jwt.decode_token.return_value = TokenClaims(
        sub=str(user.id),
        email="intro@example.com",
        username="intro_user",
        roles=["user"],
        type="refresh",
        iss="iss",
        aud="aud",
        jti="jti-x",
        family_id=None,
        iat=1,
        nbf=1,
        exp=9999999999,
    )
    service_with_mock = AuthService(
        settings=auth_service._settings,
        user_repo=user_repo,
        revocation_store=auth_service._revocations,
        password_manager=auth_service._passwords,
        jwt_manager=mock_jwt,
    )
    with pytest.raises(InvalidTokenError, match="family_id"):
        await service_with_mock.refresh_tokens("dummy")

    await service_with_mock.logout(refresh_token="dummy")
    assert await auth_service._revocations.is_jti_revoked("jti-x") is True
