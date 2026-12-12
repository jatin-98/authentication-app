#!/usr/bin/env bash
set -euo pipefail

FIX_MODE=false
if [[ "${1:-}" == "--fix" ]]; then
    FIX_MODE=true
fi

if [[ "$FIX_MODE" == true ]]; then
    echo "==> Ruff (lint + autofix)"
    uv run ruff check --fix src tests
    echo "==> Black (format)"
    uv run black src tests
else
    echo "==> Ruff (lint)"
    uv run ruff check src tests
    echo "==> Black (format check)"
    uv run black --check src tests
fi

echo "==> Mypy (typecheck)"
uv run mypy src tests
