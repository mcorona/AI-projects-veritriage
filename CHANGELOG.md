# Changelog

All notable changes to the program and to VeriTriage. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The program (`curriculum/curriculum.yaml`)
and the package have separate versions: the program's changes at every quarterly review, the
package's with each phase release.

## [Unreleased]

### Added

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
- Preregistered targets for every phase (ADR-002), proposed and awaiting the author's confirmation.
- `docs/global-landscape.md`: protocols, security guidance and rules for agents in the United States,
  China and Europe, as of 2026-12-15.
- `docs/assurance-case.md`: the top-level guarantee (no change to a protected branch without explicit
  human approval, even with compromised models), five independent sub-claims, and the evidence each needs.
- `docs/threat-model.md`: assets, trust boundaries, the OWASP Top 10 for Agentic Applications applied to
  VeriTriage, and a crosswalk to NIST and the TC260 agent annex. Every control is marked as planned.
- Repository hygiene: CITATION.cff, CONTRIBUTING.md, CODEOWNERS, issue forms, a pull request template,
  and Dependabot for the pinned actions and the lockfile.
- `veritriage.trace`: append-only JSONL traces with secret redaction, read by every later phase.
- CI: lint, tests, the curriculum check, and the sec-mode security gates (Semgrep, gitleaks).

### Changed

- Phase 0 is in progress: its status in `curriculum/curriculum.yaml` moves from planned to in-progress,
  and the generated syllabus, radar and README progress table follow.
