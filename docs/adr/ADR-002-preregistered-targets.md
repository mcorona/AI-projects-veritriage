# ADR-002: Targets are fixed before anything is measured

- **Status:** The Phase 0 target is confirmed by the author (2026-12-15) and frozen: it can now only
  be reported as met or not met, never moved. Each later phase's targets are confirmed or edited by
  the author before that phase's first measured run.
- **Date:** 2026-12-15

## Context

A portfolio that picks its targets after seeing the results proves little. LegacyBridge fixed its
targets and its statistical test in advance and reported the one it missed; this project does the same.

## Decision

Each phase's targets are recorded here before its first measured run. Results are compared against
them in the README, generated from the stored runs.

| Phase | Target | How it is measured |
|---|---|---|
| 0 | The agent loop passes its 36 test cases | `make test` |
| 1 | A deliberately introduced regression turns the eval gate red | A test that disables a tool and expects CI to fail |
| 1 | Recall of planted vulnerabilities ≥ 0.80 on the 50-case set, for the best profile | Eval run, stored under `evals/` |
| 1 | False alarms on clean controls ≤ 0.10, for the same profile | Same run |
| 2 | Multi-agent versus single agent is decided by a paired test, not by preference | Exact McNemar test on the same cases, significance level 0.025 |
| 3 | 100% of the attacks whose control does not depend on a model are blocked | Red-team suite in CI |
| 3 | Overall attack success rate after hardening ≤ 5% | Same suite, before and after |
| 4 | Three properties proven: no write to `main` without human approval; no tool call outside the Cedar policy; no lost or duplicated task in the protocol model | TLC, Cedar analysis, Dafny |
| 4 | Every injected violation in the monitor's test suite is blocked before the action runs | Runtime-monitor tests |
| 5 | A clean clone reproduces every published figure | A CI job that runs the quickstart as written |

## Consequences

- Some targets will be missed, and the README will say so.
- The thresholds are the author's judgment, set from experience with LegacyBridge, not from a standard.
