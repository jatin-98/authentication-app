"""End-to-end integration tests for all FastAPI routes."""

from fastapi.testclient import TestClient

from auth_service.schemas import UserRegisterRequest
from auth_service.services.auth_service import AuthService


def test_health_ready_and_jwks_endpoints(client: TestClient) -> None:
    """Infrastructure probes and JWKS endpoint should respond with valid payloads."""
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["algorithm"] == "RS256"

    ready = client.get("/ready")
    assert ready.status_code == 200
    assert ready.json()["status"] == "ok"

    jwks = client.get("/.well-known/jwks.json")
    assert jwks.status_code == 200
    keys = jwks.json()["keys"]
    assert len(keys) == 1
    assert keys[0]["kty"] == "RSA"
    assert keys[0]["alg"] == "RS256"


def test_full_auth_lifecycle_and_sidecar_verify(client: TestClient) -> None:
    """Register, login, verify sidecar headers, introspect, refresh, me, and logout."""
    # Register
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "Sidecar@Example.com",
            "username": "sidecar_user",
            "password": "StrongPassword1",
        },
    )
    assert reg.status_code == 201
    assert reg.headers["Cache-Control"] == "no-store"
    user_data = reg.json()
    assert user_data["email"] == "sidecar@example.com"
    assert user_data["roles"] == ["user"]

    # Duplicate registration -> 409
    dup = client.post(
        "/api/v1/auth/register",
        json={
            "email": "sidecar@example.com",
            "username": "other_user",
            "password": "StrongPassword1",
        },
    )
    assert dup.status_code == 409
    assert dup.json()["code"] == "user_already_exists"

    # Login (JSON)
    login = client.post(
        "/api/v1/auth/login",
        json={"identifier": "sidecar_user", "password": "StrongPassword1"},
    )
    assert login.status_code == 200
    tokens = login.json()
    assert tokens["token_type"] == "bearer"

    # Login (OAuth2 form)
    oauth_login = client.post(
        "/api/v1/auth/token",
        data={"username": "sidecar@example.com", "password": "StrongPassword1"},
    )
    assert oauth_login.status_code == 200
    assert "access_token" in oauth_login.json()

    # Invalid login -> 401 with WWW-Authenticate
    bad_login = client.post(
        "/api/v1/auth/login",
        json={"identifier": "sidecar_user", "password": "WrongPassword1"},
    )
    assert bad_login.status_code == 401
    assert bad_login.headers["WWW-Authenticate"].startswith("Bearer")

    auth_headers = {"Authorization": f"Bearer {tokens['access_token']}"}

    # Sidecar verify endpoint
    verify = client.get("/api/v1/auth/verify", headers=auth_headers)
    assert verify.status_code == 200
    assert verify.headers["X-User-Id"] == user_data["id"]
    assert verify.headers["X-User-Email"] == "sidecar@example.com"
    assert verify.headers["X-User-Username"] == "sidecar_user"
    assert verify.headers["X-User-Roles"] == "user"
    assert verify.headers["X-Token-Jti"]
    assert verify.json()["valid"] is True

    # Profile /me
    me = client.get("/api/v1/auth/me", headers=auth_headers)
    assert me.status_code == 200
    assert me.json()["username"] == "sidecar_user"

    # Introspect active & invalid tokens
    intro_ok = client.post(
        "/api/v1/auth/introspect",
        json={"token": tokens["access_token"], "token_type_hint": "access"},
    )
    assert intro_ok.status_code == 200
    assert intro_ok.json()["active"] is True
    assert intro_ok.json()["sub"] == user_data["id"]

    intro_bad = client.post(
        "/api/v1/auth/introspect",
        json={"token": "invalid.token.value"},
    )
    assert intro_bad.status_code == 200
    assert intro_bad.json()["active"] is False

    # Refresh token rotation
    refreshed = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": tokens["refresh_token"]},
    )
    assert refreshed.status_code == 200
    new_tokens = refreshed.json()
    assert new_tokens["refresh_token"] != tokens["refresh_token"]

    # Reuse old refresh token -> 401 token_reuse_detected
    reuse = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": tokens["refresh_token"]},
    )
    assert reuse.status_code == 401
    assert reuse.json()["code"] == "token_reuse_detected"

    # Logout revokes current access + refresh token
    fresh_login = client.post(
        "/api/v1/auth/login",
        json={"identifier": "sidecar_user", "password": "StrongPassword1"},
    ).json()
    logout = client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {fresh_login['access_token']}"},
        json={"refresh_token": fresh_login["refresh_token"]},
    )
    assert logout.status_code == 204

    verify_revoked = client.get(
        "/api/v1/auth/verify",
        headers={"Authorization": f"Bearer {fresh_login['access_token']}"},
    )
    assert verify_revoked.status_code == 401
    assert verify_revoked.json()["code"] == "token_revoked"


async def test_admin_rbac_route(client: TestClient) -> None:
    """Admin check endpoint should return 403 for standard users and 200 for admins."""
    client.post(
        "/api/v1/auth/register",
        json={
            "email": "regular@example.com",
            "username": "regular_user",
            "password": "StrongPassword1",
        },
    )
    regular_tokens = client.post(
        "/api/v1/auth/login",
        json={"identifier": "regular_user", "password": "StrongPassword1"},
    ).json()
    forbidden = client.get(
        "/api/v1/auth/admin/check",
        headers={"Authorization": f"Bearer {regular_tokens['access_token']}"},
    )
    assert forbidden.status_code == 403
    assert forbidden.json()["code"] == "insufficient_permissions"

    auth_service: AuthService = client.app.state.auth_service  # type: ignore[attr-defined]
    await auth_service.register(
        UserRegisterRequest(
            email="boss@example.com",
            username="boss_admin",
            password="StrongPassword1",
        ),
        roles=["user", "admin"],
    )
    admin_tokens = client.post(
        "/api/v1/auth/login",
        json={"identifier": "boss_admin", "password": "StrongPassword1"},
    ).json()
    allowed = client.get(
        "/api/v1/auth/admin/check",
        headers={"Authorization": f"Bearer {admin_tokens['access_token']}"},
    )
    assert allowed.status_code == 200
    assert allowed.json()["status"] == "authorized"
