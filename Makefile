.PHONY: help sync run dev test test-cov quality check generate-keys docker-build docker-up docker-down docker-logs clean

UV := uv
APP_MODULE := src.main:app
PORT ?= 8000

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

sync: ## Install dependencies and sync virtual environment
	$(UV) sync --python 3.14

dev: ## Run FastAPI app locally with auto-reload
	$(UV) run uvicorn $(APP_MODULE) --reload --host 0.0.0.0 --port $(PORT)

run: ## Run FastAPI app in production-like mode
	$(UV) run uvicorn $(APP_MODULE) --host 0.0.0.0 --port $(PORT)

test: ## Run pytest suite
	$(UV) run pytest

test-cov: ## Run pytest suite with branch coverage report
	$(UV) run pytest --cov=src --cov-report=term-missing

quality: ## Run lint, format check, and typechecking (use FIX=1 to auto-fix)
	@./scripts/quality.sh $(if $(FIX),--fix,)

check: quality test-cov ## Run quality checks and test suite with coverage

generate-keys: ## Generate RS256 keypair formatted for .env
	$(UV) run python -m src.cli --algorithm RS256

docker-build: ## Build Docker image
	docker build -t auth-service:latest .

docker-up: ## Start services with Docker Compose
	docker compose up -d --build

docker-down: ## Stop Docker Compose services
	docker compose down

docker-logs: ## Tail Docker Compose logs
	docker compose logs -f

clean: ## Remove caches and build artifacts
	rm -rf .pytest_cache .mypy_cache .ruff_cache .coverage htmlcov dist build
	find . -type d -name "__pycache__" -exec rm -rf {} +
