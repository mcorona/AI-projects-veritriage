.PHONY: setup doctor test test-sandbox evals lint format curriculum curriculum-check review sandbox-build sandbox-check sandbox-shell

SANDBOX_IMAGE ?= veritriage-sandbox:local

# One-time setup: Python environment, a local .env, and the sandbox image.
setup:
	uv sync
	@test -f .env || cp .env.example .env
	$(MAKE) sandbox-build
	@./scripts/doctor.sh

# What is installed, what is missing, and which model endpoints are reachable.
doctor:
	@./scripts/doctor.sh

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

sandbox-build:
	docker build -t $(SANDBOX_IMAGE) sandbox

# Runs the sandbox self-check: every isolation property must PASS (sandbox/README.md).
sandbox-check:
	VERITRIAGE_SANDBOX_IMAGE=$(SANDBOX_IMAGE) ./sandbox/run.sh .

# The end-to-end scanner tests: the real scanners run in the sandbox image, so it must be built
# first (ADR-006, Decision 5). `make test` deselects them. A failure shows how long each scan took.
test-sandbox:
	VERITRIAGE_SANDBOX_IMAGE=$(SANDBOX_IMAGE) uv run pytest -m sandbox --log-level=INFO --durations=10

# Runs the frozen Week 4 benchmark through the real scanners in the sandbox image and grades it
# with the deterministic grader; FAIL or INVALID exits nonzero (ADR-008). Build the image first.
evals:
	VERITRIAGE_SANDBOX_IMAGE=$(SANDBOX_IMAGE) uv run python scripts/week4_eval.py

# An interactive shell in the sandbox, with this repository mounted read-only at /workspace.
sandbox-shell:
	VERITRIAGE_SANDBOX_IMAGE=$(SANDBOX_IMAGE) ./sandbox/run.sh . bash
