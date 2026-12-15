# Evaluations

Arrives in Phase 1 (weeks 2-5). This folder will hold:

| Path | Contents |
|---|---|
| `cases/` | The labeled set: repositories with planted vulnerabilities and clean controls, each with its expected findings |
| `graders/` | Deterministic graders first; an LLM judge only where a rule cannot decide, calibrated against human labels |
| `archive/<run-id>/` | Every published run, stored raw, so that every figure in the README can be regenerated |

Rules that apply from the first case:

- The expected findings are written and reviewed **before** any model sees the case.
- A case is never edited after a run to make a result look better; a wrong label is fixed in a new
  version of the set, and the change is recorded.
- Targets come from [ADR-002](../docs/adr/ADR-002-preregistered-targets.md) and do not move.
