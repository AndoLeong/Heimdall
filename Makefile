PYTHON ?= python3
export PATH := $(HOME)/.local/bin:$(PATH)
export PYTHONPATH := src

.PHONY: install lint typecheck test check docker-build docker-test

install:
	$(PYTHON) -m pip install -e ".[dev]"

lint:
	ruff check src tests
	ruff format --check src tests

typecheck:
	mypy --strict src/heimdall

test:
	pytest

check: lint typecheck test

docker-build:
	docker build -t heimdall:local .

docker-test: docker-build
	docker run --rm --entrypoint heimdall heimdall:local --version
	docker run --rm --entrypoint id heimdall:local
