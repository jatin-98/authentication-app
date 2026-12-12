"""Core authentication and token lifecycle business logic."""

from typing import Literal
from uuid import UUID, uuid4

from auth_service.config import Settings
from auth_service.exceptions import (
    InactiveUserError,
    InvalidCredentialsError,
    InvalidTokenError,
    TokenReuseDetectedError,
    TokenRevokedError,
    UserNotFoundError,
)
from auth_service.repositories import TokenRevocationStore, UserRecord, UserRepository
from auth_service.schemas import (
    TokenClaims,
    TokenIntrospectResponse,
    TokenPairResponse,
    UserRegisterRequest,
    UserResponse,
)
from auth_service.security.jwt import JWTManager
from auth_service.security.passwords import PasswordManager, validate_password_strength


class AuthService:
    """Coordinates user registration, authentication, JWT issuance, rotation, and revocation."""

    def __init__(
        self,
        *,
        settings: Settings,
        user_repo: UserRepository,
        revocation_store: TokenRevocationStore,
        password_manager: PasswordManager,
        jwt_manager: JWTManager,
    ) -> None:
        self._settings = settings
        self._users = user_repo
        self._revocations = revocation_store
        self._passwords = password_manager
        self._jwt = jwt_manager

    async def register(
        self,
        payload: UserRegisterRequest,
        *,
        roles: list[str] | None = None,
    ) -> UserResponse:
        """Register a new user after enforcing password policy and uniqueness."""
        validate_password_strength(
            payload.password,
            min_length=self._settings.password_min_length,
            max_length=self._settings.password_max_length,
        )
        password_hash = self._passwords.hash_password(payload.password)
        user = UserRecord(
            id=uuid4(),
            email=str(payload.email),
            username=payload.username,
            password_hash=password_hash,
            roles=list(roles) if roles is not None else ["user"],
        )
        created = await self._users.create(user)
        return UserResponse.model_validate(created)

    async def authenticate(self, identifier: str, password: str) -> TokenPairResponse:
        """Authenticate a user by email or username and issue an access/refresh token pair."""
        user = await self._users.get_by_identifier(identifier)
        if user is None:
            self._passwords.verify_dummy(password)
            raise InvalidCredentialsError("Invalid username/email or password")

        verified, upgraded_hash = self._passwords.verify_and_update(password, user.password_hash)
        if not verified:
            raise InvalidCredentialsError("Invalid username/email or password")

        if not user.is_active:
            raise InactiveUserError("User account is disabled")

        if upgraded_hash is not None:
            await self._users.update_password_hash(user.id, upgraded_hash)

        return self._issue_token_pair(user)

    async def refresh_tokens(self, refresh_token: str) -> TokenPairResponse:
        """Validate and rotate a refresh token, detecting token reuse."""
        claims = self._jwt.decode_token(refresh_token, expected_type="refresh")

        if await self._revocations.is_jti_revoked(claims.jti):
            raise TokenRevokedError("Refresh token has been revoked")

        family_id = claims.family_id
        if family_id is None:
            raise InvalidTokenError("Refresh token is missing family_id")

        if await self._revocations.is_family_revoked(family_id):
            raise TokenRevokedError("Refresh token family has been revoked")

        first_use = await self._revocations.mark_refresh_token_used(claims.jti, claims.exp)
        if not first_use:
            await self._revocations.revoke_family(family_id, claims.exp)
            raise TokenReuseDetectedError("Refresh token reuse detected; session revoked")

        user = await self._load_active_user(claims.sub)
        return self._issue_token_pair(user, family_id=family_id)

    async def logout(
        self,
        *,
        access_token: str | None = None,
        refresh_token: str | None = None,
    ) -> None:
        """Revoke the supplied access and/or refresh tokens."""
        if access_token is not None:
            access_claims = self._jwt.decode_token(access_token, expected_type="access")
            await self._revocations.revoke_jti(access_claims.jti, access_claims.exp)

        if refresh_token is not None:
            refresh_claims = self._jwt.decode_token(refresh_token, expected_type="refresh")
            await self._revocations.revoke_jti(refresh_claims.jti, refresh_claims.exp)
            if refresh_claims.family_id is not None:
                await self._revocations.revoke_family(refresh_claims.family_id, refresh_claims.exp)

    async def verify_access_token(self, token: str) -> TokenClaims:
        """Verify an access token's signature, claims, revocation, and user status."""
        claims = self._jwt.decode_token(token, expected_type="access")
        if await self._revocations.is_jti_revoked(claims.jti):
            raise TokenRevokedError("Access token has been revoked")
        await self._load_active_user(claims.sub)
        return claims

    async def introspect_token(
        self,
        token: str,
        *,
        token_type_hint: Literal["access", "refresh"] | None = None,
    ) -> TokenIntrospectResponse:
        """Inspect a token and return active=True/False with claims for microservices."""
        try:
            claims = self._jwt.decode_token(token, expected_type=token_type_hint)
            if await self._revocations.is_jti_revoked(claims.jti):
                return TokenIntrospectResponse(active=False)
            if claims.family_id and await self._revocations.is_family_revoked(claims.family_id):
                return TokenIntrospectResponse(active=False)
            await self._load_active_user(claims.sub)
        except Exception:
            return TokenIntrospectResponse(active=False)

        return TokenIntrospectResponse(
            active=True,
            sub=claims.sub,
            email=claims.email,
            username=claims.username,
            roles=claims.roles,
            token_type=claims.type,
            iss=claims.iss,
            aud=claims.aud,
            jti=claims.jti,
            exp=claims.exp,
            iat=claims.iat,
        )

    async def get_user(self, user_id: str) -> UserResponse:
        """Fetch an active user profile by string UUID."""
        user = await self._load_active_user(user_id)
        return UserResponse.model_validate(user)

    def _issue_token_pair(
        self,
        user: UserRecord,
        *,
        family_id: str | None = None,
    ) -> TokenPairResponse:
        user_id = str(user.id)
        access_token, _, access_expires = self._jwt.create_access_token(
            user_id=user_id,
            email=user.email,
            username=user.username,
            roles=user.roles,
        )
        refresh_token, _, _, refresh_expires = self._jwt.create_refresh_token(
            user_id=user_id,
            email=user.email,
            username=user.username,
            roles=user.roles,
            family_id=family_id,
        )
        return TokenPairResponse(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_in=access_expires,
            refresh_expires_in=refresh_expires,
        )

    async def _load_active_user(self, user_id_raw: str) -> UserRecord:
        try:
            user_id = UUID(user_id_raw)
        except ValueError as exc:
            raise InvalidTokenError("Invalid subject UUID in token") from exc

        user = await self._users.get_by_id(user_id)
        if user is None:
            raise UserNotFoundError("User associated with token does not exist")
        if not user.is_active:
            raise InactiveUserError("User account is disabled")
        return user
