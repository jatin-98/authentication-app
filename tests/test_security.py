"""Unit tests for password hashing, key management, JWKS, and JWT security."""

from datetime import UTC, datetime, timedelta

import jwt
import pytest
from pydantic import SecretStr

from auth_service.config import JwtAlgorithm, Settings
from auth_service.exceptions import InvalidTokenError, TokenExpiredError, WeakPasswordError
from auth_service.security.jwt import JWTManager
from auth_service.security.keys import (
    _derive_public_pem,
    _public_pem_to_jwk,
    build_jwks,
    generate_ec_keypair,
    generate_ed25519_keypair,
    generate_rsa_keypair,
    load_key_material,
)
from auth_service.security.passwords import PasswordManager, validate_password_strength


def test_validate_password_strength() -> None:
    """Password strength validator should enforce length and character classes."""
    validate_password_strength("StrongPass1")

    with pytest.raises(WeakPasswordError, match="at least 8"):
        validate_password_strength("Short1A")
    with pytest.raises(WeakPasswordError, match="at most 10"):
        validate_password_strength("A1a" + "x" * 20, min_length=8, max_length=10)
    with pytest.raises(WeakPasswordError, match="uppercase"):
        validate_password_strength("lowercase123")
    with pytest.raises(WeakPasswordError, match="lowercase"):
        validate_password_strength("UPPERCASE123")
    with pytest.raises(WeakPasswordError, match="digit"):
        validate_password_strength("NoDigitsHere")


def test_password_manager_hash_verify_and_dummy(password_manager: PasswordManager) -> None:
    """PasswordManager should hash with Argon2id, verify, and execute dummy checks."""
    hashed = password_manager.hash_password("SecurePass123")
    assert hashed.startswith("$argon2")
    assert password_manager.verify_password("SecurePass123", hashed) is True
    assert password_manager.verify_password("WrongPass123", hashed) is False

    verified, upgraded = password_manager.verify_and_update("SecurePass123", hashed)
    assert verified is True
    assert upgraded is None

    password_manager.verify_dummy("anything")


@pytest.mark.parametrize("algorithm", ["RS256", "ES256", "EdDSA", "HS256"])
def test_load_key_material_and_jwks_all_algorithms(algorithm: JwtAlgorithm) -> None:
    """All supported JWT algorithms should load keys, sign tokens, and export JWKS."""
    settings = Settings(jwt_algorithm=algorithm)
    km = load_key_material(settings)
    manager = JWTManager(settings, km)

    token, jti, ttl = manager.create_access_token(
        user_id="00000000-0000-0000-0000-000000000001",
        email="user@example.com",
        username="user1",
        roles=["user"],
    )
    assert ttl == 900
    claims = manager.decode_token(token, expected_type="access")
    assert claims.jti == jti
    assert claims.sub == "00000000-0000-0000-0000-000000000001"

    jwks = build_jwks(km)
    if algorithm == "HS256":
        assert jwks == {"keys": []}
    else:
        assert len(jwks["keys"]) == 1
        assert jwks["keys"][0]["kid"] == settings.jwt_key_id
        assert jwks["keys"][0]["alg"] == algorithm
        assert jwks["keys"][0]["use"] == "sig"


def test_load_key_material_with_explicit_pems_and_secret() -> None:
    """Explicit PEMs and HS256 secrets should be honored and public keys derived."""
    priv_rsa, pub_rsa = generate_rsa_keypair()
    assert _derive_public_pem(priv_rsa) == pub_rsa

    rsa_settings = Settings(
        jwt_algorithm="RS256",
        jwt_private_key=SecretStr(priv_rsa.replace("\n", "\\n")),
    )
    km_rsa = load_key_material(rsa_settings)
    assert km_rsa.verifying_key == pub_rsa

    hs_settings = Settings(
        jwt_algorithm="HS256",
        jwt_secret_key=SecretStr("super-secret-hmac-key-at-least-32-bytes"),
    )
    km_hs = load_key_material(hs_settings)
    assert km_hs.signing_key == "super-secret-hmac-key-at-least-32-bytes"

    _, pub_ec = generate_ec_keypair()
    _, pub_ed = generate_ed25519_keypair()
    assert "BEGIN PUBLIC KEY" in pub_ec
    assert "BEGIN PUBLIC KEY" in pub_ed

    with pytest.raises(ValueError, match="does not match algorithm"):
        _public_pem_to_jwk(pub_ec, "RS256", "bad-kid")


def test_jwt_manager_security_checks(test_settings: Settings, jwt_manager: JWTManager) -> None:
    """JWTManager should reject expired, tampered, alg=none, wrong type, and missing family tokens."""
    access, _, _ = jwt_manager.create_access_token(
        user_id="user-1",
        email="u@example.com",
        username="u1",
        roles=["user"],
    )
    refresh, _, family_id, _ = jwt_manager.create_refresh_token(
        user_id="user-1",
        email="u@example.com",
        username="u1",
        roles=["user"],
    )
    assert family_id

    # Token confusion check: refresh token rejected where access expected & vice versa
    with pytest.raises(InvalidTokenError, match="Expected access token"):
        jwt_manager.decode_token(refresh, expected_type="access")
    with pytest.raises(InvalidTokenError, match="Expected refresh token"):
        jwt_manager.decode_token(access, expected_type="refresh")

    # Tampered signature
    header, payload, _sig = access.split(".")
    with pytest.raises(InvalidTokenError):
        jwt_manager.decode_token(f"{header}.{payload}.tampered")

    # alg=none attack
    unsigned_token = jwt.encode(
        {
            "sub": "user-1",
            "email": "u@example.com",
            "username": "u1",
            "roles": ["admin"],
            "type": "access",
            "iss": test_settings.jwt_issuer,
            "aud": test_settings.jwt_audience,
            "jti": "jti-1",
            "iat": 1,
            "nbf": 1,
            "exp": int((datetime.now(tz=UTC) + timedelta(minutes=5)).timestamp()),
        },
        key="",
        algorithm="none",
    )
    with pytest.raises(InvalidTokenError):
        jwt_manager.decode_token(unsigned_token)

    # Expired token
    km = load_key_material(test_settings)
    expired_payload = {
        "sub": "user-1",
        "email": "u@example.com",
        "username": "u1",
        "roles": ["user"],
        "type": "access",
        "iss": test_settings.jwt_issuer,
        "aud": test_settings.jwt_audience,
        "jti": "jti-exp",
        "iat": 100,
        "nbf": 100,
        "exp": 200,
    }
    expired_jwt = jwt.encode(
        expired_payload,
        key=km.signing_key,
        algorithm=km.algorithm,
        headers={"kid": km.key_id},
    )
    mgr = JWTManager(test_settings, km)
    with pytest.raises(TokenExpiredError, match="expired"):
        mgr.decode_token(expired_jwt)

    # Refresh token missing family_id
    no_family_payload = {
        "sub": "user-1",
        "email": "u@example.com",
        "username": "u1",
        "roles": ["user"],
        "type": "refresh",
        "iss": test_settings.jwt_issuer,
        "aud": test_settings.jwt_audience,
        "jti": "jti-nofam",
        "iat": int(datetime.now(tz=UTC).timestamp()),
        "nbf": int(datetime.now(tz=UTC).timestamp()),
        "exp": int((datetime.now(tz=UTC) + timedelta(minutes=5)).timestamp()),
    }
    no_family_jwt = jwt.encode(
        no_family_payload,
        key=km.signing_key,
        algorithm=km.algorithm,
        headers={"kid": km.key_id},
    )
    with pytest.raises(InvalidTokenError, match="family_id"):
        mgr.decode_token(no_family_jwt, expected_type="refresh")
