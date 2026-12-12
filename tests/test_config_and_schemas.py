"""Unit tests for configuration, exceptions, schemas, and CLI."""

import pytest
from pydantic import SecretStr, ValidationError

from auth_service.cli import format_env_keys
from auth_service.cli import main as cli_main
from auth_service.config import Settings, get_settings
from auth_service.exceptions import (
    AuthServiceError,
    InactiveUserError,
    InsufficientPermissionsError,
    InvalidCredentialsError,
    InvalidTokenError,
    TokenExpiredError,
    TokenReuseDetectedError,
    TokenRevokedError,
    UserAlreadyExistsError,
    UserNotFoundError,
    WeakPasswordError,
)
from auth_service.schemas import UserLoginRequest, UserRegisterRequest
from auth_service.security.keys import generate_rsa_keypair


def test_settings_defaults_and_cache() -> None:
    """Settings should initialize with secure defaults and cache via get_settings."""
    get_settings.cache_clear()
    first = get_settings()
    second = get_settings()
    assert first is second
    assert first.jwt_algorithm == "RS256"
    assert first.jwt_access_token_expire_minutes == 15
    get_settings.cache_clear()


def test_settings_validation_rules() -> None:
    """Settings should enforce secret length and production key rules."""
    with pytest.raises(ValidationError, match="password_min_length"):
        Settings(password_min_length=40, password_max_length=32)

    with pytest.raises(ValidationError, match="at least 32 bytes"):
        Settings(jwt_algorithm="HS256", jwt_secret_key=SecretStr("too-short"))

    with pytest.raises(ValidationError, match="AUTH_JWT_SECRET_KEY must be set in production"):
        Settings(environment="production", jwt_algorithm="HS256", jwt_secret_key=None)

    with pytest.raises(ValidationError, match="AUTH_JWT_PRIVATE_KEY must be set in production"):
        Settings(environment="production", jwt_algorithm="RS256", jwt_private_key=None)

    private_pem, _ = generate_rsa_keypair()
    prod_rsa = Settings(
        environment="production",
        jwt_algorithm="RS256",
        jwt_private_key=SecretStr(private_pem),
    )
    assert prod_rsa.environment == "production"

    prod_hs = Settings(
        environment="production",
        jwt_algorithm="HS256",
        jwt_secret_key=SecretStr("a" * 32),
    )
    assert prod_hs.jwt_algorithm == "HS256"


def test_domain_exceptions_metadata() -> None:
    """Every domain exception should expose expected status_code and error_code."""
    cases = [
        (AuthServiceError("err"), 500, "internal_error"),
        (InvalidCredentialsError("bad"), 401, "invalid_credentials"),
        (InvalidTokenError("bad"), 401, "invalid_token"),
        (TokenExpiredError("exp"), 401, "token_expired"),
        (TokenRevokedError("rev"), 401, "token_revoked"),
        (TokenReuseDetectedError("reuse"), 401, "token_reuse_detected"),
        (InactiveUserError("inactive"), 403, "inactive_user"),
        (InsufficientPermissionsError("perm"), 403, "insufficient_permissions"),
        (UserAlreadyExistsError("dup"), 409, "user_already_exists"),
        (UserNotFoundError("missing"), 404, "user_not_found"),
        (WeakPasswordError("weak"), 422, "weak_password"),
    ]
    for exc, status_code, error_code in cases:
        assert exc.status_code == status_code
        assert exc.error_code == error_code
        assert exc.message


def test_schema_normalization_and_extra_forbid() -> None:
    """Input schemas should normalize identifiers and reject unknown fields."""
    reg = UserRegisterRequest(
        email="Alice@Example.COM",
        username="Alice_01",
        password="Password123",
    )
    assert reg.email == "alice@example.com"
    assert reg.username == "alice_01"

    login = UserLoginRequest(identifier="  Alice@Example.COM ", password="Password123")
    assert login.identifier == "alice@example.com"

    with pytest.raises(ValidationError):
        UserRegisterRequest(
            email="a@b.com",
            username="alice",
            password="Password123",
            roles=["admin"],  # type: ignore[call-arg]
        )


@pytest.mark.parametrize("algorithm", ["RS256", "ES256", "EdDSA", "HS256"])
def test_cli_format_env_keys_and_main(
    algorithm: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """CLI should generate valid env key blocks for every supported algorithm."""
    formatted = format_env_keys(algorithm)  # type: ignore[arg-type]
    assert f"AUTH_JWT_ALGORITHM={algorithm}" in formatted

    exit_code = cli_main(["--algorithm", algorithm])
    assert exit_code == 0
    captured = capsys.readouterr()
    assert f"AUTH_JWT_ALGORITHM={algorithm}" in captured.out
