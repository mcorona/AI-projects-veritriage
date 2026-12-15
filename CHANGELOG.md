# Changelog

All notable changes to the program and to VeriTriage. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The program (`curriculum/curriculum.yaml`)
and the package have separate versions: the program's changes at every quarterly review, the
package's with each phase release.

## [Unreleased]

### Added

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
