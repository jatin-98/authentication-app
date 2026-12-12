"""Pydantic request, response, and token claim schemas."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


class StrictBaseModel(BaseModel):
    """Base schema rejecting unknown input fields."""

    model_config = ConfigDict(extra="forbid")


class UserRegisterRequest(StrictBaseModel):
    """Payload for registering a new user account."""

    email: EmailStr
    username: str = Field(min_length=3, max_length=50, pattern=r"^[a-zA-Z0-9_-]+$")
    password: str = Field(min_length=8, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        """Normalize email address to lowercase."""
        return str(value).strip().lower()

    @field_validator("username")
    @classmethod
    def normalize_username(cls, value: str) -> str:
        """Normalize username whitespace and lowercase."""
        return value.strip().lower()


class UserLoginRequest(StrictBaseModel):
    """Payload for JSON-based user login."""

    identifier: str = Field(min_length=1, max_length=254)
    password: str = Field(min_length=1, max_length=128)

    @field_validator("identifier")
    @classmethod
    def normalize_identifier(cls, value: str) -> str:
        """Normalize login identifier."""
        return value.strip().lower()


class UserResponse(BaseModel):
    """Public representation of a user account."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    email: EmailStr
    username: str
    roles: list[str]
    is_active: bool
    created_at: datetime


class TokenPairResponse(BaseModel):
    """Access and refresh token bundle returned on login or refresh."""

    access_token: str
    refresh_token: str
    token_type: Literal["bearer"] = "bearer"  # noqa: S105
    expires_in: int
    refresh_expires_in: int


class RefreshTokenRequest(StrictBaseModel):
    """Payload for rotating a refresh token."""

    refresh_token: str = Field(min_length=1)


class LogoutRequest(StrictBaseModel):
    """Optional payload for also revoking a refresh token during logout."""

    refresh_token: str | None = Field(default=None, min_length=1)


class TokenIntrospectRequest(StrictBaseModel):
    """RFC 7662-style token introspection payload."""

    token: str = Field(min_length=1)
    token_type_hint: Literal["access", "refresh"] | None = None


class TokenIntrospectResponse(BaseModel):
    """Result of token introspection for downstream microservices."""

    active: bool
    sub: str | None = None
    email: str | None = None
    username: str | None = None
    roles: list[str] = Field(default_factory=list)
    token_type: Literal["access", "refresh"] | None = None
    iss: str | None = None
    aud: str | None = None
    jti: str | None = None
    exp: int | None = None
    iat: int | None = None


class VerifyResponse(BaseModel):
    """Response returned by the sidecar verification endpoint."""

    valid: bool
    user_id: str
    email: str
    username: str
    roles: list[str]
    jti: str
    exp: int


class TokenClaims(BaseModel):
    """Validated JWT claims payload."""

    sub: str
    email: str
    username: str
    roles: list[str]
    type: Literal["access", "refresh"]
    iss: str
    aud: str
    jti: str
    family_id: str | None = None
    iat: int
    nbf: int
    exp: int


class HealthResponse(BaseModel):
    """Service health check payload."""

    status: Literal["ok"]
    service: str
    version: str
    algorithm: str


class ErrorResponse(BaseModel):
    """Standard error payload."""

    detail: str
    code: str
