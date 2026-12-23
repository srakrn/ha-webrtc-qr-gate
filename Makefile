.PHONY: install run test lint format typecheck check

install:
	uv sync

run:
	uv run uvicorn schimudtaccess.main:app --reload

test:
	uv run pytest

lint:
	uv run ruff check .
	uv run ruff format --check .

format:
	uv run ruff check --fix .
	uv run ruff format .

typecheck:
	uv run mypy

check: lint typecheck test
