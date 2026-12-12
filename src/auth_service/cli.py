"""CLI utilities for key generation and operational helpers."""

import argparse
import secrets
import sys
from collections.abc import Sequence

from auth_service.config import JwtAlgorithm
from auth_service.security.keys import (
    generate_ec_keypair,
    generate_ed25519_keypair,
    generate_rsa_keypair,
)


def format_env_keys(algorithm: JwtAlgorithm) -> str:
    """Generate key material formatted as environment variable assignments."""
    if algorithm == "HS256":
        secret = secrets.token_urlsafe(48)
        return f"AUTH_JWT_ALGORITHM=HS256\nAUTH_JWT_SECRET_KEY={secret}\n"

    if algorithm == "RS256":
        private_pem, public_pem = generate_rsa_keypair()
    elif algorithm == "ES256":
        private_pem, public_pem = generate_ec_keypair()
    else:
        private_pem, public_pem = generate_ed25519_keypair()

    escaped_private = private_pem.strip().replace("\n", "\\n")
    escaped_public = public_pem.strip().replace("\n", "\\n")
    return (
        f"AUTH_JWT_ALGORITHM={algorithm}\n"
        f'AUTH_JWT_PRIVATE_KEY="{escaped_private}"\n'
        f'AUTH_JWT_PUBLIC_KEY="{escaped_public}"\n'
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Entrypoint for the auth-service key generation CLI."""
    parser = argparse.ArgumentParser(description="Auth service cryptographic key helper")
    parser.add_argument(
        "--algorithm",
        choices=["RS256", "ES256", "EdDSA", "HS256"],
        default="RS256",
        help="JWT signing algorithm",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)
    sys.stdout.write(format_env_keys(args.algorithm))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
