#!/usr/bin/env bash
# Local quality gate. Hosted GitHub Actions minutes are not required.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

export PATH="${HOME}/.local/bin:${PATH}"
export PYTHONPATH="${ROOT}/src"

python3 -m pip install -e ".[dev]" >/dev/null

echo "==> ruff"
ruff check src tests
ruff format --check src tests

echo "==> mypy --strict"
mypy --strict src/heimdall

echo "==> pytest"
pytest

if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  echo "==> docker build"
  docker build -t heimdall:local "${ROOT}"
  docker run --rm --entrypoint heimdall heimdall:local --version
  docker run --rm --user heimdall --entrypoint id heimdall:local
else
  echo "==> docker not available; skipped image build"
fi

echo "All checks passed."
