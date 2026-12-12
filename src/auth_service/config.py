"""Application configuration loaded from environment variables."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

JwtAlgorithm = Literal["RS256", "ES256", "EdDSA", "HS256"]
Environment = Literal["development", "staging", "production"]
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]

_MIN_HMAC_SECRET_BYTES = 32


class Settings(BaseSettings):
    """Typed runtime configuration for the authentication service."""

    model_config = SettingsConfigDict(
        env_prefix="AUTH_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "auth-service"
    environment: Environment = "development"
    debug: bool = False
    host: str = "0.0.0.0"  # noqa: S104
    port: int = Field(default=8000, ge=1, le=65535)
    log_level: LogLevel = "INFO"
    cors_origins: list[str] = Field(default_factory=list)

    # JWT configuration
    jwt_algorithm: JwtAlgorithm = "RS256"
    jwt_issuer: str = "auth-service"
    jwt_audience: str = "microservices"
    jwt_key_id: str = "auth-key-1"
    jwt_access_token_expire_minutes: int = Field(default=15, ge=1, le=1440)
    jwt_refresh_token_expire_days: int = Field(default=7, ge=1, le=90)
    jwt_leeway_seconds: int = Field(default=10, ge=0, le=120)

    # Asymmetric keys (PEM format) for RS256 / ES256 / EdDSA
    jwt_private_key: SecretStr | None = None
    jwt_public_key: str | None = None

    # Symmetric key for HS256 (must be >= 32 bytes)
    jwt_secret_key: SecretStr | None = None

    # Password policy
    password_min_length: int = Field(default=8, ge=8, le=64)
    password_max_length: int = Field(default=128, ge=32, le=512)

    @model_validator(mode="after")
    def validate_key_configuration(self) -> Settings:
        """Ensure cryptographic keys meet production and algorithm requirements."""
        if self.password_min_length > self.password_max_length:
            raise ValueError("password_min_length cannot exceed password_max_length")

        if self.jwt_algorithm == "HS256":
            if self.jwt_secret_key is not None:
                secret_bytes = self.jwt_secret_key.get_secret_value().encode("utf-8")
                if len(secret_bytes) < _MIN_HMAC_SECRET_BYTES:
                    raise ValueError(
                        f"HS256 jwt_secret_key must be at least {_MIN_HMAC_SECRET_BYTES} bytes"
                    )
            elif self.environment == "production":
                raise ValueError("AUTH_JWT_SECRET_KEY must be set in production for HS256")
        elif self.environment == "production" and self.jwt_private_key is None:
            raise ValueError(
                f"AUTH_JWT_PRIVATE_KEY must be set in production for {self.jwt_algorithm}"
            )

        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
