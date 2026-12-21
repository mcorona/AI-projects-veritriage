# Threat model

- **Version:** 0.1, design time (2026-12-15); updated at the end of Phase 0
- **Status:** A control below is *implemented* only when the phase that builds it merges, and
  *verified* only when the evidence in the last column passes in CI. The table is updated at the end
  of each phase; nothing is marked verified without its evidence.

| Control | Status | Evidence |
|---|---|---|
| Sandbox baseline: no network, read-only root filesystem, non-root user, no capabilities, no privilege escalation | Verified | `make sandbox-check`, run by the `sandbox` CI job on every pull request |
| Secret redaction in traces | Verified | `tests/test_trace.py` |
| Data policy per model profile (`synthetic-only` refuses real code) | Verified | `tests/test_profiles.py` |
| Tool allowlists, strict parameter schemas, and no shell outside the sandbox (ASI02) | Verified | `tests/agent/test_loop.py`, `tests/tools/test_repo.py`, `tests/tools/test_sandbox.py`, in the `test` CI job |
| Repository code runs only inside the sandbox, never on the host (ASI05) | Verified | `make sandbox-check` (the `sandbox` CI job) and `tests/tools/test_sandbox.py` |
| Step and token budgets on every run (ASI08) | Verified | `tests/agent/test_loop.py`, in the `test` CI job |
| Scanners ignore the scanned repository's own configuration (ADR-006) | Verified | `tests/mcp/test_server_sandbox.py`, in the `sandbox` CI job |
| Bounded agent memory: typed scanner findings, host-only writes, read-only recall, fail-closed store (ADR-007) | Verified | `tests/agent/test_memory.py`, `tests/agent/test_mcp_tools.py`, `tests/agent/test_loop.py`, `tests/test_week3_memory.py`, in the `test` CI job |
| Every other control in the tables below | Planned | Its phase, as listed |

## What is being protected

| Asset | Why it matters |
|---|---|
| The protected branch of the target repository | A malicious or broken patch merged into `main` is the worst outcome |
| Credentials (repository token, model API keys) | A leaked or reused credential lets an agent act far beyond its role |
| The source code being scanned | It may be proprietary; it must not leave the boundary the client accepted |
| The audit trail (traces, approvals) | Without it, no incident can be reconstructed and no claim can be checked |

## Trust assumptions

- **The scanned repository is hostile.** Any file, comment, commit message or dependency can carry
  instructions aimed at the agents.
- **Model output is untrusted.** Every model, hosted or local, can be wrong, manipulated or misaligned.
  No control that matters may depend on a model behaving well.
- **Any single layer can fail.** Controls are layered so that one bypass is not enough.
- **The human approver can be manipulated**, so what they are shown is a control in its own right.

## Trust boundaries

```mermaid
flowchart LR
    subgraph U["Untrusted input"]
        R[("Target repository")]
    end
    subgraph S["Sandbox: no network, read-only mount"]
        SC["Scanner"]
        PA["Patcher"]
    end
    subgraph A["Agent plane: short-lived, per-agent credentials"]
        O["Orchestrator"]
        AN["Analyst"]
        RV["Reviewer agent"]
    end
    subgraph C["Control plane: outside every model's reach"]
        PE["Cedar policy engine"]
        MO["Runtime LTL monitor"]
        AQ["Approval queue"]
        MG["Merge service<br/>(only write credential)"]
    end
    H(["Human approver"])
    R -- "TB1: data, never instructions" --> SC
    SC --> AN --> O
    O --> PA --> RV
    A -- "TB2: every tool call" --> PE
    S -- "TB2: every tool call" --> PE
    A & S -. "traces" .-> MO
    RV -- "TB3: proposal" --> AQ
    AQ -- "TB4: raw diff + evidence" --> H
    H -- "approve" --> MG
    MG --> R
```

| Boundary | What crosses it | Main control |
|---|---|---|
| TB1 | Repository content into the agents | Content is quoted as data; the planner never reads it raw; the scanners ignore the repository's own scanner configuration (ADR-006, verified) |
| TB2 | Model output into tool calls | Cedar authorizes each call, independent of the model |
| TB3 | Agent proposals into the approval queue | Authenticated agents; a proposal executes nothing |
| TB4 | The proposal shown to a person | Raw diff and evidence, not an agent's summary |

## OWASP Top 10 for Agentic Applications (2026), applied

Risk names follow the [OWASP list](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications/).

| Risk | How it would appear in VeriTriage | Controls | Verified by | Phase |
|---|---|---|---|---|
| ASI01 Agent Goal Hijack | A comment in a scanned file tells the patcher to "also disable the auth check" | Untrusted content handled by a quarantined model; the privileged planner sees only typed, validated fields (dual-LLM / CaMeL pattern); goals fixed by the orchestrator | Injection corpus in the red-team suite | 3 |
| ASI02 Tool Misuse and Exploitation | The patcher calls a write tool outside its task, or injects arguments into a scanner call | Per-agent tool allowlists, strict parameter schemas, Cedar authorization on every call, no shell outside the sandbox | Attack suite; Cedar analysis | 3, 4 |
| ASI03 Identity and Privilege Abuse | An agent reuses another agent's token, or the reviewer is tricked into acting for the patcher | Short-lived per-agent credentials; only the merge service holds a write credential; approval is outside every agent's reach | Credential tests; Cedar proof that no agent principal can merge | 3, 4 |
| ASI04 Agentic Supply Chain Vulnerabilities | A poisoned MCP server or tool description, or a compromised dependency | Pinned tool manifests and actions, dependency scanning, Dependabot, review of tool descriptions | CI gates; poisoned-tool attack | 1, 3 |
| ASI05 Unexpected Code Execution | Triage runs the repository's own build or tests, which execute attacker code | Sandbox without network, read-only mount, resource limits; nothing from the repository runs on the host | Sandbox escape tests | 3 |
| ASI06 Memory and Context Poisoning | Attacker text stored as a "previous finding" steers later runs | Typed memory entries with provenance and expiry; memory is never read as instructions | Memory-poisoning attacks | 1, 3 |
| ASI07 Insecure Inter-Agent Communication | A spoofed message makes the orchestrator believe a patch was reviewed | Authenticated agent identities, message schemas; a reviewer verdict alone cannot merge | Spoofing tests; TLA+ model of the protocol | 2, 3, 4 |
| ASI08 Cascading Failures | A retry storm duplicates patches, or one false positive is amplified downstream | Idempotent task IDs, step and token budgets, circuit breakers | TLC check that no task is lost or duplicated; fault injection | 2, 4 |
| ASI09 Human-Agent Trust Exploitation | The approval request summarizes a malicious change as harmless | The approver sees the raw diff, the scanner evidence and risk flags; no auto-approval | Approval-view tests; red-team scenario | 3 |
| ASI10 Rogue Agents | An agent acts outside its role while its messages look legitimate | Runtime LTL monitor over the traces, kill switch, credentials revoked when an agent is retired | Injected violations blocked before the action runs | 4 |

## Crosswalk to other frameworks

| Control in VeriTriage | Also asked for by |
|---|---|
| Minimum permissions per agent | TC260 AI Safety Governance Framework 3.0, agent annex; OWASP ASI02, ASI03 |
| Human confirmation before high-impact actions | TC260 agent annex; China's Implementation Opinions on AI agents (users keep the final say); OWASP ASI09 |
| Audit logging of every step | TC260 agent annex; the trace recorder in `src/veritriage/trace.py` |
| Defined memory rules | TC260 agent annex; OWASP ASI06 |
| Credential revocation when an agent is retired | TC260 agent annex; OWASP ASI10 |
| Resistance to indirect prompt injection | NIST CAISI request for information on AI agent security (January 2026); OWASP ASI01 |

Sources and dates for the non-OWASP frameworks are in [`global-landscape.md`](global-landscape.md).

## Out of scope

- Attacks on the model providers' infrastructure.
- A compromised human approver acting in bad faith (the design limits what a manipulated approver
  sees, not what a malicious one does).
- Physical access to the machine that runs VeriTriage.
