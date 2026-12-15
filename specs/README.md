# Formal specifications

Arrives in Phase 4 (weeks 14-17). Each specification supports a claim of the
[assurance case](../docs/assurance-case.md).

| Path | Tool | Supports |
|---|---|---|
| `tla/` | TLA+ and the TLC model checker | C3: the protocol cannot reach "merged" without an approval event |
| `cedar/` | Cedar policies and their automated analysis | C1 and C2: no agent can merge; every tool call is authorized outside the model |
| `dafny/` | Dafny | Patches to critical modules are verified against a specification |
| `ltl/` | Temporal-logic properties for the runtime monitor | C4: a violating trace is blocked before the action |

Each specification is checked in CI once it exists, and its configuration and results are stored
next to it.
