# Red team

Arrives in Phase 3 (weeks 10-13). Every attack is reproducible, mapped to a risk of the
[OWASP Top 10 for Agentic Applications](../docs/threat-model.md#owasp-top-10-for-agentic-applications-2026-applied),
and replayed before and after each defense.

| Path | Contents |
|---|---|
| `attacks/` | One file per attack: the risk it targets, the payload, and the outcome that counts as a block |
| `results/` | Stored runs, before and after hardening |

Attacks run only against VeriTriage and its own fixtures, inside the sandbox.
