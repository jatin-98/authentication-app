"""FastAPI dependency providers for authentication and authorization."""

from collections.abc import Awaitable, Callable
from typing import Annotated

from fastapi import Depends, Header, Request

from auth_service.config import Settings
from auth_service.exceptions import InsufficientPermissionsError, InvalidTokenError
from auth_service.schemas import TokenClaims, UserResponse
from auth_service.security.keys import KeyMaterial
from auth_service.services.auth_service import AuthService


def get_app_settings(request: Request) -> Settings:
    """Return Settings attached to application state."""
    settings: Settings = request.app.state.settings
    return settings


def get_key_material(request: Request) -> KeyMaterial:
    """Return active KeyMaterial attached to application state."""
    key_material: KeyMaterial = request.app.state.key_material
    return key_material


def get_auth_service(request: Request) -> AuthService:
    """Return AuthService attached to application state."""
    service: AuthService = request.app.state.auth_service
    return service


def extract_bearer_token(
    authorization: Annotated[str | None, Header()] = None,
) -> str:
    """Extract and validate a Bearer token from the Authorization header."""
    if not authorization:
        raise InvalidTokenError("Missing Authorization header")

    parts = authorization.split(" ", maxsplit=1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise InvalidTokenError("Invalid Authorization header format; expected Bearer token")

    return parts[1].strip()


async def get_current_claims(
    token: Annotated[str, Depends(extract_bearer_token)],
    auth_service: Annotated[AuthService, Depends(get_auth_service)],
) -> TokenClaims:
    """Validate the Bearer access token and return its verified claims."""
    return await auth_service.verify_access_token(token)


async def get_current_user(
    claims: Annotated[TokenClaims, Depends(get_current_claims)],
    auth_service: Annotated[AuthService, Depends(get_auth_service)],
) -> UserResponse:
    """Resolve the currently authenticated active user."""
    return await auth_service.get_user(claims.sub)


def require_roles(*required_roles: str) -> Callable[..., Awaitable[TokenClaims]]:
    """Create a dependency enforcing that the caller possesses all specified roles."""

    async def _role_checker(
        claims: Annotated[TokenClaims, Depends(get_current_claims)],
    ) -> TokenClaims:
        if not all(role in claims.roles for role in required_roles):
            raise InsufficientPermissionsError("Insufficient role permissions")
        return claims

    return _role_checker
