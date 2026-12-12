"""Authentication, token lifecycle, and sidecar verification endpoints."""

from typing import Annotated

from fastapi import APIRouter, Depends, Response, status
from fastapi.security import OAuth2PasswordRequestForm

from auth_service.dependencies import (
    extract_bearer_token,
    get_auth_service,
    get_current_claims,
    get_current_user,
    require_roles,
)
from auth_service.schemas import (
    LogoutRequest,
    RefreshTokenRequest,
    TokenClaims,
    TokenIntrospectRequest,
    TokenIntrospectResponse,
    TokenPairResponse,
    UserLoginRequest,
    UserRegisterRequest,
    UserResponse,
    VerifyResponse,
)
from auth_service.services.auth_service import AuthService

router = APIRouter(prefix="/api/v1/auth", tags=["authentication"])


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
)
async def register_user(
    payload: UserRegisterRequest,
    auth_service: Annotated[AuthService, Depends(get_auth_service)],
) -> UserResponse:
    """Register a new user account with default standard user role."""
    return await auth_service.register(payload)


@router.post("/login", response_model=TokenPairResponse)
async def login_user(
    payload: UserLoginRequest,
    auth_service: Annotated[AuthService, Depends(get_auth_service)],
) -> TokenPairResponse:
    """Authenticate via JSON credentials and issue access and refresh JWTs."""
    return await auth_service.authenticate(payload.identifier, payload.password)


@router.post("/token", response_model=TokenPairResponse)
async def oauth2_token(
    form_data: Annotated[OAuth2PasswordRequestForm, Depends()],
    auth_service: Annotated[AuthService, Depends(get_auth_service)],
) -> TokenPairResponse:
    """OAuth2 password-flow compatible token endpoint."""
    return await auth_service.authenticate(form_data.username, form_data.password)


@router.post("/refresh", response_model=TokenPairResponse)
async def refresh_tokens(
    payload: RefreshTokenRequest,
    auth_service: Annotated[AuthService, Depends(get_auth_service)],
) -> TokenPairResponse:
    """Rotate a refresh token and return a new access/refresh token pair."""
    return await auth_service.refresh_tokens(payload.refresh_token)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout_user(
    token: Annotated[str, Depends(extract_bearer_token)],
    auth_service: Annotated[AuthService, Depends(get_auth_service)],
    payload: LogoutRequest | None = None,
) -> Response:
    """Revoke the caller's access token and optional refresh token."""
    refresh_token = payload.refresh_token if payload is not None else None
    await auth_service.logout(access_token=token, refresh_token=refresh_token)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/verify", response_model=VerifyResponse)
async def verify_for_sidecar(
    response: Response,
    claims: Annotated[TokenClaims, Depends(get_current_claims)],
) -> VerifyResponse:
    """Verify a Bearer token for API gateways/sidecars and emit identity headers."""
    response.headers["X-User-Id"] = claims.sub
    response.headers["X-User-Email"] = claims.email
    response.headers["X-User-Username"] = claims.username
    response.headers["X-User-Roles"] = ",".join(claims.roles)
    response.headers["X-Token-Jti"] = claims.jti

    return VerifyResponse(
        valid=True,
        user_id=claims.sub,
        email=claims.email,
        username=claims.username,
        roles=claims.roles,
        jti=claims.jti,
        exp=claims.exp,
    )


@router.post("/introspect", response_model=TokenIntrospectResponse)
async def introspect_token(
    payload: TokenIntrospectRequest,
    auth_service: Annotated[AuthService, Depends(get_auth_service)],
) -> TokenIntrospectResponse:
    """Introspect a JWT for downstream microservices without leaking validation errors."""
    return await auth_service.introspect_token(
        payload.token,
        token_type_hint=payload.token_type_hint,
    )


@router.get("/me", response_model=UserResponse)
async def get_me(
    current_user: Annotated[UserResponse, Depends(get_current_user)],
) -> UserResponse:
    """Return the authenticated user's profile."""
    return current_user


@router.get("/admin/check")
async def admin_role_check(
    claims: Annotated[TokenClaims, Depends(require_roles("admin"))],
) -> dict[str, str]:
    """Verify caller has admin role (demonstrates RBAC dependency)."""
    return {"status": "authorized", "user_id": claims.sub}
