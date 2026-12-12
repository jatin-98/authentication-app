"""Password hashing, verification, and strength validation using Argon2id."""

from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher

from auth_service.exceptions import WeakPasswordError


def validate_password_strength(
    password: str,
    min_length: int = 8,
    max_length: int = 128,
) -> None:
    """Validate password length and character diversity requirements."""
    if len(password) < min_length:
        raise WeakPasswordError(f"Password must be at least {min_length} characters long")
    if len(password) > max_length:
        raise WeakPasswordError(f"Password must be at most {max_length} characters long")
    if not any(ch.isupper() for ch in password):
        raise WeakPasswordError("Password must include at least one uppercase letter")
    if not any(ch.islower() for ch in password):
        raise WeakPasswordError("Password must include at least one lowercase letter")
    if not any(ch.isdigit() for ch in password):
        raise WeakPasswordError("Password must include at least one digit")


class PasswordManager:
    """Argon2id password hasher with constant-time dummy verification."""

    def __init__(self) -> None:
        self._hasher = PasswordHash((Argon2Hasher(),))
        # Precomputed hash prevents timing-based user enumeration on unknown accounts.
        self._dummy_hash = self._hasher.hash("Dummy-Timing-Guard-99!")

    def hash_password(self, password: str) -> str:
        """Hash a plaintext password using Argon2id."""
        return self._hasher.hash(password)

    def verify_password(self, plain_password: str, hashed_password: str) -> bool:
        """Verify a plaintext password against a stored Argon2id hash."""
        return self._hasher.verify(plain_password, hashed_password)

    def verify_and_update(
        self, plain_password: str, hashed_password: str
    ) -> tuple[bool, str | None]:
        """Verify password and return an upgraded hash if parameters changed."""
        return self._hasher.verify_and_update(plain_password, hashed_password)

    def verify_dummy(self, plain_password: str) -> None:
        """Run a dummy verification to equalize timing when a user does not exist."""
        self._hasher.verify(plain_password, self._dummy_hash)
