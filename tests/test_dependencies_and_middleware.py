"""Unit tests for FastAPI dependencies, middleware, and app configuration."""

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from auth_service.config import Settings
from auth_service.dependencies import (
    extract_bearer_token,
    get_app_settings,
    get_auth_service,
    get_current_claims,
    get_current_user,
    get_key_material,
    require_roles,
)
from auth_service.exceptions import InsufficientPermissionsError, InvalidTokenError
from auth_service.main import create_app
from auth_service.schemas import TokenClaims, UserRegisterRequest
from auth_service.services.auth_service import AuthService


def test_extract_bearer_token_variants() -> None:
    """extract_bearer_token should accept valid Bearer headers and reject malformed ones."""
    assert extract_bearer_token("Bearer abc.def.ghi") == "abc.def.ghi"
    assert extract_bearer_token("bearer   tok123  ") == "tok123"

    for invalid in (None, "", "Basic abc", "Bearer", "Bearer   ", "TokenOnly"):
        with pytest.raises(InvalidTokenError):
            extract_bearer_token(invalid)


async def test_dependency_providers_and_role_checks(
    app: FastAPI,
    auth_service: AuthService,
) -> None:
    """Dependency helpers should resolve state objects, current claims/user, and RBAC."""

    class _FakeRequest:
        def __init__(self, target_app: FastAPI) -> None:
            self.app = target_app

    fake_req = _FakeRequest(app)
    assert get_app_settings(fake_req) is app.state.settings  # type: ignore[arg-type]
    assert get_key_material(fake_req) is app.state.key_material  # type: ignore[arg-type]
    assert get_auth_service(fake_req) is app.state.auth_service  # type: ignore[arg-type]

    user = await auth_service.register(
        UserRegisterRequest(
            email="dep@example.com",
            username="dep_user",
            password="Password123",
        )
    )
    tokens = await auth_service.authenticate("dep_user", "Password123")

    claims = await get_current_claims(token=tokens.access_token, auth_service=auth_service)
    assert claims.sub == str(user.id)

    resolved_user = await get_current_user(claims=claims, auth_service=auth_service)
    assert resolved_user.email == "dep@example.com"

    user_checker = require_roles("user")
    checked_claims: TokenClaims = await user_checker(claims=claims)
    assert checked_claims.sub == str(user.id)

    admin_checker = require_roles("admin")
    with pytest.raises(InsufficientPermissionsError):
        await admin_checker(claims=claims)


def test_security_headers_and_cors_middleware() -> None:
    """SecurityHeadersMiddleware and optional CORS middleware should attach expected headers."""
    app_with_cors = create_app(
        Settings(cors_origins=["https://app.example.com"]),
    )
    with TestClient(app_with_cors) as cors_client:
        health_res = cors_client.get("/health", headers={"X-Request-ID": "req-42"})
        assert health_res.status_code == 200
        assert health_res.headers["X-Request-ID"] == "req-42"
        assert health_res.headers["X-Content-Type-Options"] == "nosniff"
        assert health_res.headers["X-Frame-Options"] == "DENY"
        assert health_res.headers["Referrer-Policy"] == "no-referrer"
        assert "Cache-Control" not in health_res.headers

        preflight = cors_client.options(
            "/api/v1/auth/login",
            headers={
                "Origin": "https://app.example.com",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert preflight.status_code == 200
        assert preflight.headers["access-control-allow-origin"] == "https://app.example.com"
