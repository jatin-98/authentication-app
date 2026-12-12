"""Domain exceptions for the authentication service."""


class AuthServiceError(Exception):
    """Base exception for authentication service errors."""

    status_code: int = 500
    error_code: str = "internal_error"

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class InvalidCredentialsError(AuthServiceError):
    """Raised when login credentials are invalid."""

    status_code = 401
    error_code = "invalid_credentials"


class InvalidTokenError(AuthServiceError):
    """Raised when a JWT fails signature, structure, or claim validation."""

    status_code = 401
    error_code = "invalid_token"


class TokenExpiredError(InvalidTokenError):
    """Raised when a JWT has expired."""

    error_code = "token_expired"


class TokenRevokedError(InvalidTokenError):
    """Raised when a JWT has been explicitly revoked."""

    error_code = "token_revoked"


class TokenReuseDetectedError(InvalidTokenError):
    """Raised when an already rotated refresh token is reused."""

    error_code = "token_reuse_detected"


class InactiveUserError(AuthServiceError):
    """Raised when a disabled or inactive user attempts to authenticate."""

    status_code = 403
    error_code = "inactive_user"


class InsufficientPermissionsError(AuthServiceError):
    """Raised when an authenticated principal lacks required roles."""

    status_code = 403
    error_code = "insufficient_permissions"


class UserAlreadyExistsError(AuthServiceError):
    """Raised when registering with an email or username already in use."""

    status_code = 409
    error_code = "user_already_exists"


class UserNotFoundError(AuthServiceError):
    """Raised when a requested user cannot be found."""

    status_code = 404
    error_code = "user_not_found"


class WeakPasswordError(AuthServiceError):
    """Raised when a password violates password strength rules."""

    status_code = 422
    error_code = "weak_password"
