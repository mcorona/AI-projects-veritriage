# Changelog

All notable changes to the program and to VeriTriage. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The program (`curriculum/curriculum.yaml`)
and the package have separate versions: the program's changes at every quarterly review, the
package's with each phase release.

## [Unreleased]

## [0.1.0] - 2026-12-15

### Added

- Phase 0 agent loop (`veritriage.agent.loop`): calls the model, runs the tools it asks for after an
  allow-list and schema check, stops on a step or token budget, and traces every step.
- Phase 0 tools (`veritriage.tools`): `read_file`, `search_code` and `run_command`, each run through
  `sandbox/run.sh` with an argument list, never a shell. Paths are confined to the repository, and a
  symbolic link that leaves it is refused.
- Adapter for OpenAI-compatible endpoints (`veritriage.llm.openai_compat`), used by `misaipower`:
  standard library only, redirects not followed, replies size-limited, and errors never carry the key.
- `scripts/phase0_smoke.py` and the synthetic demo repository `fixtures/phase0-demo`.
- ADR-003 records a proposed decision: tool calls use the provider's native structured format.

- Model profile `misaipower` (the author's OmniRoute combo) as the development default, for cost
  control; `bedrock-claude` for Claude on Amazon Bedrock in the measured runs and the deployment.
  Paid runs are confirmed with an estimated cost first (CLAUDE.md, "Models, tools, and cost").
- Claude Code slash commands for the daily loop: `/start-day`, `/end-day`, `/phase-check`, and
  `/ship-phase`. The pace is set by the author day by day; progress is measured by deliverables.
- Radar: Claude Code (CLI), Amazon Bedrock AgentCore (Gateway and Policy), and automated reasoning
  in Amazon Bedrock Guardrails.

- Phase 0 environment: `make setup`, `make doctor`, a dev container for GitHub Codespaces, and
  `.env.example` with the variables of every model profile.
- `sandbox/`: a Docker sandbox run with no network, a read-only root filesystem, a non-root user, no
  Linux capabilities and no privilege escalation; `sandbox/check.py` verifies each property from
  inside the container, and a new CI job runs it on every pull request.
- `config/models.yaml` and `veritriage.llm.profiles`: model profiles resolved from the environment,
  with a data policy that refuses to send real code to `synthetic-only` profiles, and keys hidden
  from `repr`.
- `CLAUDE.md`: the learning contract, conventions, writing standard and hard rules for coding agents;
  `.claude/settings.json` denies reading `.env` and asks before pushing or merging.
- Folders for every later phase (`evals/`, `redteam/`, `specs/`, `fixtures/`, `docs/journal/`), each
  with a guide to what it will hold and the rules that apply.
- Dependabot now also updates the sandbox base image, with the same 7-day cooldown.

- Program 1.0.0: six phases over 20 weeks, each with a durable core, weekly labs and an exit test.
- The living curriculum (ADR-001): `curriculum/curriculum.yaml` generates the syllabus, the technology
  radar and the README progress table; CI fails on drift and warns on overdue entries; a scheduled
  workflow opens a quarterly review issue.
- Preregistered targets for every phase (ADR-002); the Phase 0 target is confirmed by the author and
  frozen.
- `docs/global-landscape.md`: protocols, security guidance and rules for agents in the United States,
  China and Europe, as of 2026-12-15.
- `docs/assurance-case.md`: the top-level guarantee (no change to a protected branch without explicit
  human approval, even with compromised models), five independent sub-claims, and the evidence each needs.
- `docs/threat-model.md`: assets, trust boundaries, the OWASP Top 10 for Agentic Applications applied to
  VeriTriage, and a crosswalk to NIST and the TC260 agent annex. Every control starts as planned; the
  Phase 0 controls moved to verified with their CI evidence.
- Repository hygiene: CITATION.cff, CONTRIBUTING.md, CODEOWNERS, issue forms, a pull request template,
  and Dependabot for the pinned actions and the lockfile.
- `veritriage.trace`: append-only JSONL traces with secret redaction, read by every later phase.
- CI: lint, tests, the curriculum check, and the sec-mode security gates (Semgrep, gitleaks).
- A test that pins the package version in `pyproject.toml` and `veritriage.__version__` together.

### Changed

- Phase 0 is done: its phase note records the exit test as passed, and Phase 1 is in progress. The
  package version moves to 0.1.0, and the generated syllabus, radar and README progress table follow.
