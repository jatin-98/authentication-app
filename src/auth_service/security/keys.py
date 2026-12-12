"""Cryptographic key generation, loading, and JWKS serialization."""

import secrets
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from jwt.algorithms import ECAlgorithm, OKPAlgorithm, RSAAlgorithm

from auth_service.config import JwtAlgorithm, Settings

SigningKey = str | bytes
VerifyingKey = str | bytes


@dataclass(frozen=True)
class KeyMaterial:
    """Active signing and verification keys with optional public JWK."""

    algorithm: JwtAlgorithm
    key_id: str
    signing_key: SigningKey
    verifying_key: VerifyingKey
    public_jwk: dict[str, Any] | None


def generate_rsa_keypair() -> tuple[str, str]:
    """Generate a 2048-bit RSA private/public PEM keypair for RS256."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    public_pem = (
        private_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )
    return private_pem, public_pem


def generate_ec_keypair() -> tuple[str, str]:
    """Generate a P-256 EC private/public PEM keypair for ES256."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    public_pem = (
        private_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )
    return private_pem, public_pem


def generate_ed25519_keypair() -> tuple[str, str]:
    """Generate an Ed25519 private/public PEM keypair for EdDSA."""
    private_key = ed25519.Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    public_pem = (
        private_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )
    return private_pem, public_pem


def _derive_public_pem(private_pem: str) -> str:
    """Derive a SubjectPublicKeyInfo PEM public key from a private PEM key."""
    private_key = serialization.load_pem_private_key(
        private_pem.encode("utf-8"),
        password=None,
    )
    return (
        private_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )


def _public_pem_to_jwk(public_pem: str, algorithm: JwtAlgorithm, key_id: str) -> dict[str, Any]:
    """Convert an asymmetric public PEM key into an RFC 7517 JWK dictionary."""
    public_key = serialization.load_pem_public_key(public_pem.encode("utf-8"))
    if algorithm == "RS256" and isinstance(public_key, rsa.RSAPublicKey):
        jwk = dict(RSAAlgorithm.to_jwk(public_key, as_dict=True))
    elif algorithm == "ES256" and isinstance(public_key, ec.EllipticCurvePublicKey):
        jwk = dict(ECAlgorithm.to_jwk(public_key, as_dict=True))
    elif algorithm == "EdDSA" and isinstance(public_key, ed25519.Ed25519PublicKey):
        jwk = dict(OKPAlgorithm.to_jwk(public_key, as_dict=True))
    else:
        raise ValueError(f"Public key type does not match algorithm {algorithm}")

    jwk["kid"] = key_id
    jwk["use"] = "sig"
    jwk["alg"] = algorithm
    return jwk


def load_key_material(settings: Settings) -> KeyMaterial:
    """Load configured signing/verifying keys or generate ephemeral dev keys."""
    alg = settings.jwt_algorithm

    if alg == "HS256":
        secret = (
            settings.jwt_secret_key.get_secret_value()
            if settings.jwt_secret_key is not None
            else secrets.token_urlsafe(48)
        )
        return KeyMaterial(
            algorithm=alg,
            key_id=settings.jwt_key_id,
            signing_key=secret,
            verifying_key=secret,
            public_jwk=None,
        )

    if settings.jwt_private_key is not None:
        private_pem = settings.jwt_private_key.get_secret_value().replace("\\n", "\n")
        public_pem = (
            settings.jwt_public_key.replace("\\n", "\n")
            if settings.jwt_public_key is not None
            else _derive_public_pem(private_pem)
        )
    elif alg == "RS256":
        private_pem, public_pem = generate_rsa_keypair()
    elif alg == "ES256":
        private_pem, public_pem = generate_ec_keypair()
    else:
        private_pem, public_pem = generate_ed25519_keypair()

    public_jwk = _public_pem_to_jwk(public_pem, alg, settings.jwt_key_id)
    return KeyMaterial(
        algorithm=alg,
        key_id=settings.jwt_key_id,
        signing_key=private_pem,
        verifying_key=public_pem,
        public_jwk=public_jwk,
    )


def build_jwks(key_material: KeyMaterial) -> dict[str, list[dict[str, Any]]]:
    """Build a JSON Web Key Set (JWKS) response payload."""
    if key_material.public_jwk is None:
        return {"keys": []}
    return {"keys": [key_material.public_jwk]}
