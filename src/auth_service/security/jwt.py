"""JWT creation and strict verification."""

from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import uuid4

import jwt
from jwt import PyJWTError
from pydantic import ValidationError

from auth_service.config import Settings
from auth_service.exceptions import InvalidTokenError, TokenExpiredError
from auth_service.schemas import TokenClaims
from auth_service.security.keys import KeyMaterial

TokenType = Literal["access", "refresh"]


class JWTManager:
    """Issues and verifies strictly validated JWT access and refresh tokens."""

    def __init__(self, settings: Settings, key_material: KeyMaterial) -> None:
        self._settings = settings
        self._keys = key_material

    def create_access_token(
        self,
        *,
        user_id: str,
        email: str,
        username: str,
        roles: list[str],
    ) -> tuple[str, str, int]:
        """Mint a signed short-lived JWT access token."""
        expires_seconds = self._settings.jwt_access_token_expire_minutes * 60
        token, jti, _ = self._mint_token(
            user_id=user_id,
            email=email,
            username=username,
            roles=roles,
            token_type="access",  # noqa: S106
            expires_delta=timedelta(seconds=expires_seconds),
            family_id=None,
        )
        return token, jti, expires_seconds

    def create_refresh_token(
        self,
        *,
        user_id: str,
        email: str,
        username: str,
        roles: list[str],
        family_id: str | None = None,
    ) -> tuple[str, str, str, int]:
        """Mint a signed JWT refresh token bound to a rotation family."""
        expires_seconds = self._settings.jwt_refresh_token_expire_days * 86400
        resolved_family_id = family_id or str(uuid4())
        token, jti, _ = self._mint_token(
            user_id=user_id,
            email=email,
            username=username,
            roles=roles,
            token_type="refresh",  # noqa: S106
            expires_delta=timedelta(seconds=expires_seconds),
            family_id=resolved_family_id,
        )
        return token, jti, resolved_family_id, expires_seconds

    def decode_token(
        self,
        token: str,
        *,
        expected_type: TokenType | None = None,
    ) -> TokenClaims:
        """Decode and validate a JWT signature, standard claims, and token type."""
        try:
            payload: dict[str, Any] = jwt.decode(
                token,
                key=self._keys.verifying_key,
                algorithms=[self._keys.algorithm],
                issuer=self._settings.jwt_issuer,
                audience=self._settings.jwt_audience,
                leeway=self._settings.jwt_leeway_seconds,
                options={
                    "require": ["sub", "exp", "iat", "nbf", "jti", "iss", "aud", "type"],
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_nbf": True,
                    "verify_iat": True,
                    "verify_iss": True,
                    "verify_aud": True,
                },
            )
            claims = TokenClaims.model_validate(payload)
        except jwt.ExpiredSignatureError as exc:
            raise TokenExpiredError("Token has expired") from exc
        except (PyJWTError, ValidationError) as exc:
            raise InvalidTokenError("Invalid or malformed token") from exc

        if expected_type is not None and claims.type != expected_type:
            raise InvalidTokenError(f"Expected {expected_type} token, got {claims.type}")

        if claims.type == "refresh" and not claims.family_id:
            raise InvalidTokenError("Refresh token is missing family_id")

        return claims

    def _mint_token(
        self,
        *,
        user_id: str,
        email: str,
        username: str,
        roles: list[str],
        token_type: TokenType,
        expires_delta: timedelta,
        family_id: str | None,
    ) -> tuple[str, str, int]:
        now = datetime.now(tz=UTC)
        now_ts = int(now.timestamp())
        exp_ts = int((now + expires_delta).timestamp())
        jti = str(uuid4())

        payload: dict[str, Any] = {
            "sub": user_id,
            "email": email,
            "username": username,
            "roles": list(roles),
            "type": token_type,
            "iss": self._settings.jwt_issuer,
            "aud": self._settings.jwt_audience,
            "jti": jti,
            "iat": now_ts,
            "nbf": now_ts,
            "exp": exp_ts,
        }
        if family_id is not None:
            payload["family_id"] = family_id

        headers = {"kid": self._keys.key_id, "typ": "JWT"}
        encoded = jwt.encode(
            payload,
            key=self._keys.signing_key,
            algorithm=self._keys.algorithm,
            headers=headers,
        )
        return encoded, jti, exp_ts
