.PHONY: test lint format curriculum curriculum-check review

test:
	uv run pytest

lint:
	uv run ruff check . && uv run ruff format --check .

format:
	uv run ruff format . && uv run ruff check --fix .

# Regenerates curriculum/README.md, curriculum/RADAR.md and the README progress table from
# curriculum/curriculum.yaml (ADR-001).
curriculum:
	uv run python scripts/curriculum.py render

curriculum-check:
	uv run python scripts/curriculum.py check

# Lists the radar entries past their review date.
review:
	uv run python scripts/curriculum.py stale
