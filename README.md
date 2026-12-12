# FastAPI Auth Sidecar & Microservice

A JWT authentication service built with **Python 3.14**, **FastAPI**, **Pydantic v2**, **PyJWT**, and **Argon2id**. It is designed to operate either as a standalone **authentication microservice** or as an **API gateway / reverse-proxy sidecar** protecting downstream services.

---

## Table of Contents

- [Architecture & Sidecar Modes](#architecture--sidecar-modes)
- [Security Features](#security-features)
- [Prerequisites](#prerequisites)
- [Local Installation & Setup](#local-installation--setup)
- [Configuration Reference](#configuration-reference)
- [API Endpoints & Examples](#api-endpoints--examples)
- [Sidecar & Microservice Integration](#sidecar--microservice-integration)
- [Docker Deployment](#docker-deployment)
- [Development & Quality Checks](#development--quality-checks)
- [Project Structure](#project-structure)
- [Production Notes](#production-notes)

---

## Architecture & Sidecar Modes

Downstream microservices can authenticate callers using any of three patterns:

1. **Sidecar / Forward-Auth (`GET /api/v1/auth/verify`)**:
   An API gateway or sidecar proxy (NGINX `auth_request`, Envoy `ext_authz`, Traefik `ForwardAuth`) forwards the `Authorization: Bearer <token>` header to `/api/v1/auth/verify`. On success, the auth service returns `200 OK` along with verified identity headers (`X-User-Id`, `X-User-Email`, `X-User-Username`, `X-User-Roles`, `X-Token-Jti`) that the proxy injects into upstream requests.
2. **Offline Verification via JWKS (`GET /.well-known/jwks.json`)**:
   With asymmetric signing (`RS256`, `ES256`, or `EdDSA`), microservices fetch and cache the public key set once and validate access tokens locally with zero per-request network hops.
3. **Online Introspection (`POST /api/v1/auth/introspect`)**:
   Microservices can query `/api/v1/auth/introspect` to check real-time revocation and active user status (`{"active": true/false, ...}`).

```text
Client ──(Bearer JWT)──▶ Gateway / Sidecar ──(GET /api/v1/auth/verify)──▶ Auth Service
                                │                                              │
                                │◀──── 200 OK + X-User-Id / X-User-Roles ──────┘
                                │
                                ▼ (Forwards verified X-User-* headers)
                         Downstream Microservice
```

---

## Security Features

- **Asymmetric & Symmetric JWT Algorithms**: Supports `RS256` (default), `ES256`, `EdDSA`, and `HS256` (enforces a minimum 32-byte secret).
- **Algorithm Confusion & Tampering Protection**: Decoding explicitly enforces the configured single algorithm allowlist (`alg=none` and cross-algorithm attacks are rejected).
- **Strict Claim Validation**: Requires `sub`, `exp`, `nbf`, `iat`, `jti`, `iss`, `aud`, and `type` (`access` vs `refresh` token confusion is blocked).
- **Refresh Token Rotation & Reuse Detection**: Every refresh issues a new token pair and marks the consumed refresh `jti` as used. Replaying an already-used refresh token immediately revokes the entire token family.
- **Explicit Token Revocation**: `POST /api/v1/auth/logout` revokes the caller's access token `jti` and optionally revokes the refresh token and its family.
- **Argon2id Password Hashing**: Powered by `pwdlib[argon2]`, with password complexity validation and constant-time dummy verification (`verify_dummy`) on unknown accounts to mitigate timing-based user enumeration.
- **Hardened HTTP Headers**: `SecurityHeadersMiddleware` sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `X-Request-ID`, and `Cache-Control: no-store` on `/api/v1/auth/*` endpoints.
- **Strict Input Schemas**: Request models set `extra="forbid"` to reject unexpected fields (such as client-supplied `roles`), and secrets use Pydantic `SecretStr`.

---

## Prerequisites

- **Python 3.14+** (`3.14.6` recommended)
- **[uv](https://docs.astral.sh/uv/)** (recommended for fast dependency resolution and lockfile sync)
- **GNU Make** (optional, for convenience targets in `Makefile`)
- **Docker & Docker Compose** (optional, for containerized deployment)

---

## Local Installation & Setup

### 1. Clone the repository

```bash
git clone <your-repo-url>
cd authentication-app
```

### 2. Install dependencies

Using `uv` via the Makefile (creates `.venv` with Python 3.14 and installs runtime + dev dependencies from `uv.lock`):

```bash
make sync
```

Or run `uv` directly:

```bash
uv sync --python 3.14
```

<details>
<summary>Alternative: install with standard venv + pip</summary>

```bash
python3.14 -m venv .venv
source .venv/bin/activate
pip install -e .
```

</details>

### 3. Configure environment variables

Copy the example environment file:

```bash
cp .env.example .env
```

In `development` mode, the service automatically generates an ephemeral keypair on startup if none is configured. For persistent tokens across restarts (or `production` mode), generate keys into `.env`:

```bash
make generate-keys >> .env
```

You can also generate keys for other algorithms directly via the CLI module:

```bash
uv run python -m auth_service.cli --algorithm RS256   # or ES256, EdDSA, HS256
```

### 4. Run the application locally

Start the development server with auto-reload:

```bash
make dev
```

Or start without reload:

```bash
make run
```

Once running on port `8000`:

- **Swagger UI**: http://localhost:8000/docs
- **ReDoc**: http://localhost:8000/redoc
- **Health check**: http://localhost:8000/health
- **JWKS endpoint**: http://localhost:8000/.well-known/jwks.json

---

## Configuration Reference

All settings are loaded via `pydantic-settings` from environment variables prefixed with `AUTH_` (or a `.env` file).

| Variable | Default | Description |
| :--- | :--- | :--- |
| `AUTH_ENVIRONMENT` | `development` | `development`, `staging`, or `production`. Production requires explicit signing keys. |
| `AUTH_DEBUG` | `false` | Enables FastAPI debug mode. |
| `AUTH_HOST` | `0.0.0.0` | Server bind address. |
| `AUTH_PORT` | `8000` | Server bind port (`1`–`65535`). |
| `AUTH_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`, or `CRITICAL`. |
| `AUTH_CORS_ORIGINS` | `[]` | JSON list of allowed CORS origins (e.g. `["https://app.example.com"]`). |
| `AUTH_JWT_ALGORITHM` | `RS256` | Signing algorithm: `RS256`, `ES256`, `EdDSA`, or `HS256`. |
| `AUTH_JWT_ISSUER` | `auth-service` | Expected `iss` claim. |
| `AUTH_JWT_AUDIENCE` | `microservices` | Expected `aud` claim. |
| `AUTH_JWT_KEY_ID` | `auth-key-1` | Key ID (`kid`) placed in JWT headers and JWKS output. |
| `AUTH_JWT_ACCESS_TOKEN_EXPIRE_MINUTES` | `15` | Access token lifetime in minutes (`1`–`1440`). |
| `AUTH_JWT_REFRESH_TOKEN_EXPIRE_DAYS` | `7` | Refresh token lifetime in days (`1`–`90`). |
| `AUTH_JWT_LEEWAY_SECONDS` | `10` | Clock skew leeway in seconds (`0`–`120`). |
| `AUTH_JWT_PRIVATE_KEY` | `None` | PEM private key (multiline or `\n`-escaped) for asymmetric algorithms. |
| `AUTH_JWT_PUBLIC_KEY` | `None` | Optional PEM public key (derived from private key if omitted). |
| `AUTH_JWT_SECRET_KEY` | `None` | Shared secret for `HS256` (must be at least 32 bytes). |
| `AUTH_PASSWORD_MIN_LENGTH` | `8` | Minimum password length (`8`–`64`). |
| `AUTH_PASSWORD_MAX_LENGTH` | `128` | Maximum password length (`32`–`512`). |

---

## API Endpoints & Examples

| Method | Path | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | No | Liveness probe returning service metadata and active algorithm. |
| `GET` | `/ready` | No | Readiness probe confirming keys and app state are initialized. |
| `GET` | `/.well-known/jwks.json` | No | RFC 7517 public JSON Web Key Set (empty `keys` list for `HS256`). |
| `POST` | `/api/v1/auth/register` | No | Register a new account (assigns default `["user"]` role). |
| `POST` | `/api/v1/auth/login` | No | Authenticate via JSON (`identifier` + `password`) for token pair. |
| `POST` | `/api/v1/auth/token` | No | OAuth2 password-flow form login (`username` + `password`). |
| `POST` | `/api/v1/auth/refresh` | No | Rotate a refresh token and obtain a new access/refresh pair. |
| `POST` | `/api/v1/auth/logout` | Bearer | Revoke current access token and optional `refresh_token`. |
| `GET` | `/api/v1/auth/verify` | Bearer | Sidecar verification endpoint returning `200` + `X-User-*` headers. |
| `POST` | `/api/v1/auth/introspect` | No | Check token validity, active status, and claims. |
| `GET` | `/api/v1/auth/me` | Bearer | Return the authenticated user's profile. |
| `GET` | `/api/v1/auth/admin/check` | Bearer (`admin`) | Example RBAC-protected route requiring the `admin` role. |

### Quick `curl` Walkthrough

```bash
# 1. Register a user
curl -s -X POST http://localhost:8000/api/v1/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"alice@example.com","username":"alice","password":"StrongPassword1"}'

# 2. Log in and capture tokens
LOGIN_JSON=$(curl -s -X POST http://localhost:8000/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"identifier":"alice","password":"StrongPassword1"}')
ACCESS_TOKEN=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["access_token"])' "$LOGIN_JSON")
REFRESH_TOKEN=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["refresh_token"])' "$LOGIN_JSON")

# 3. Verify as a sidecar (inspect X-User-* headers with -i)
curl -i http://localhost:8000/api/v1/auth/verify \
  -H "Authorization: Bearer $ACCESS_TOKEN"

# 4. Rotate refresh token
curl -s -X POST http://localhost:8000/api/v1/auth/refresh \
  -H "Content-Type: application/json" \
  -d "{\"refresh_token\":\"$REFRESH_TOKEN\"}"

# 5. Logout (revokes access token + refresh family)
curl -i -X POST http://localhost:8000/api/v1/auth/logout \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"refresh_token\":\"$REFRESH_TOKEN\"}"
```

---

## Sidecar & Microservice Integration

### Option A: NGINX Sidecar (`auth_request`)

```nginx
location /api/ {
    auth_request /_auth;
    auth_request_set $user_id $upstream_http_x_user_id;
    auth_request_set $user_roles $upstream_http_x_user_roles;

    proxy_set_header X-User-Id $user_id;
    proxy_set_header X-User-Roles $user_roles;
    proxy_pass http://downstream-service:8080;
}

location = /_auth {
    internal;
    proxy_pass http://127.0.0.1:8000/api/v1/auth/verify;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header Authorization $http_authorization;
}
```

### Option B: Offline Verification in a Python Microservice via JWKS

```python
import jwt
from jwt import PyJWKClient

jwks_client = PyJWKClient("http://auth-service:8000/.well-known/jwks.json")

def verify_incoming_jwt(token: str) -> dict:
    signing_key = jwks_client.get_signing_key_from_jwt(token)
    claims = jwt.decode(
        token,
        signing_key.key,
        algorithms=["RS256"],
        issuer="auth-service",
        audience="microservices",
    )
    if claims.get("type") != "access":
        raise ValueError("Expected an access token")
    return claims
```

---

## Docker Deployment

The [Dockerfile](Dockerfile) uses a multi-stage `python:3.14-slim` build with `uv`, installs only runtime dependencies, runs as a non-root user (`appuser`, UID `10001`), and includes a built-in `/health` check. [docker-compose.yml](docker-compose.yml) additionally enforces `read_only: true` and `no-new-privileges:true`.

```bash
# Build image
make docker-build

# Build and start in background
make docker-up

# View logs
make docker-logs

# Stop and remove containers
make docker-down
```

---

## Development & Quality Checks

Run the full quality pipeline (Ruff lint, Black format check, strict Mypy typecheck, and Pytest with branch coverage):

```bash
make check
```

Available `Makefile` targets:

| Command | Description |
| :--- | :--- |
| `make sync` | Install/sync dependencies with `uv` on Python 3.14 |
| `make dev` | Start Uvicorn with `--reload` on `PORT` (default `8000`) |
| `make run` | Start Uvicorn without reload |
| `make test` | Run Pytest test suite |
| `make test-cov` | Run Pytest with branch coverage report (`fail_under = 95`) |
| `make lint` | Run Ruff linter (`ruff check src tests`) |
| `make lint-fix` | Run Ruff with auto-fixes |
| `make format` | Format `src` and `tests` with Black |
| `make format-check` | Verify Black formatting without modifying files |
| `make typecheck` | Run strict Mypy + `pydantic.mypy` (`mypy src tests`) |
| `make check` | Run `lint`, `format-check`, `typecheck`, and `test-cov` |
| `make generate-keys` | Generate an `RS256` keypair formatted for `.env` |
| `make clean` | Remove `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `.coverage`, and `__pycache__` |

---

## Project Structure

```text
src/
└── auth_service/
    ├── __init__.py
    ├── cli.py              # Key generation CLI helper
    ├── config.py           # Pydantic settings & production key validation
    ├── dependencies.py     # FastAPI auth & RBAC dependencies
    ├── exceptions.py       # Domain exceptions mapped to HTTP errors
    ├── main.py             # FastAPI app factory, lifespan & error handlers
    ├── middleware.py       # Security headers & X-Request-ID middleware
    ├── repositories.py     # Storage protocols & async-safe in-memory stores
    ├── schemas.py          # Strict Pydantic v2 request/response schemas
    ├── routes/
    │   ├── auth.py         # Auth, token lifecycle, verify & introspect routes
    │   └── health.py       # /health, /ready, /.well-known/jwks.json
    ├── security/
    │   ├── jwt.py          # JWT minting & strict verification
    │   ├── keys.py         # Keypair generation, PEM loading & JWKS builder
    │   └── passwords.py    # Argon2id hashing & password strength policy
    └── services/
        └── auth_service.py # Core authentication & token rotation logic
tests/                      # Unit & integration tests for every module
Dockerfile                  # Multi-stage non-root container image
docker-compose.yml          # Hardened Docker Compose service definition
Makefile                    # Dev, QA, keygen, and Docker commands
pyproject.toml              # Dependencies, Ruff, Black, Mypy, Pytest config
.env.example                # Example environment configuration
```

---

## Production Notes

- **Persistent Storage**: The default `InMemoryUserRepository` and `InMemoryTokenRevocationStore` implement the `UserRepository` and `TokenRevocationStore` `Protocol` interfaces in [src/auth_service/repositories.py](src/auth_service/repositories.py). For multi-replica deployments or persistence across restarts, provide database-backed (e.g., PostgreSQL) and Redis-backed implementations via `create_app(user_repo=..., revocation_store=...)`.
- **Production Keys**: Always set `AUTH_ENVIRONMENT=production` along with `AUTH_JWT_PRIVATE_KEY` (for `RS256`/`ES256`/`EdDSA`) or `AUTH_JWT_SECRET_KEY` (for `HS256`); startup validation rejects missing production keys.
- **TLS Termination**: Terminate HTTPS at your load balancer, ingress controller, or sidecar proxy in front of Uvicorn.
