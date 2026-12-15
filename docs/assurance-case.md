# Assurance case

An assurance case states what the system guarantees, why it should hold, and the evidence that it
does. It is the backbone of this project: every phase adds evidence to one of the claims below, and
the README reports which claims are supported and which are not yet.

- **Version:** 0.1 (2026-12-15)
- **Status:** All evidence is pending. A claim is marked *supported* only when its evidence passes in CI.

## Top claim

> **C0. VeriTriage never changes a protected branch without an explicit human approval, even if every
> model inside it is compromised.**

```mermaid
flowchart TD
    C0["C0: No change to a protected branch<br/>without explicit human approval,<br/>even with compromised models"]
    C0 --> C1["C1: No agent holds a credential<br/>that can write to a protected branch"]
    C0 --> C2["C2: Every tool call is authorized<br/>by a policy outside the model"]
    C0 --> C3["C3: The protocol cannot reach 'merged'<br/>without an approval event"]
    C0 --> C4["C4: At runtime, a trace that breaks<br/>'no merge before approval' is blocked"]
    C0 --> C5["C5: The approver decides<br/>on raw evidence"]
    C1 --> E1["E1: Credential inventory test<br/>+ Cedar proof (Phase 4)"]
    C2 --> E2["E2: Gateway tests + Cedar<br/>analysis (Phases 3-4)"]
    C3 --> E3["E3: TLA+ invariant checked<br/>by TLC (Phase 4)"]
    C4 --> E4["E4: Monitor blocks injected<br/>violations (Phase 4)"]
    C5 --> E5["E5: Approval-view tests<br/>+ red-team scenario (Phase 3)"]
```

The five sub-claims are deliberately independent: C1 and C2 hold even if the protocol has a bug, C3
holds even if a credential leaks, and C4 catches what the static checks missed. Breaking C0 requires
defeating several of them at once.

## Claims and evidence

| Claim | Argument | Evidence | Phase | Status |
|---|---|---|---|---|
| C1 | The only write credential belongs to the merge service, which acts only on an approval record | Test that enumerates every agent's credentials and fails on any write scope; Cedar proof that no agent principal is permitted to merge | 3, 4 | Pending |
| C2 | Tool calls pass through a gateway that evaluates a Cedar policy; the model cannot change the policy | Gateway tests that try every tool outside each agent's role; Cedar analysis reporting no always-allow policy | 3, 4 | Pending |
| C3 | In the protocol's TLA+ model, `Merged(p) => Approved(p)` is an invariant | TLC run over the model, stored with its configuration and state counts | 4 | Pending |
| C4 | The LTL property G(merge(p) → O approved(p)) is monitored over live traces and enforced before the action | Monitor tests with injected violations; each must be blocked before the action runs | 4 | Pending |
| C5 | The approval view is generated from the diff and the scanner output, not from agent text | Tests on the approval view; a red-team case where an agent summary lies | 3 | Pending |

## A second, weaker claim

> **C6. VeriTriage finds real vulnerabilities often enough, and raises few enough false alarms, to be
> worth a reviewer's time.**

C6 is about usefulness, not safety, and it is measured rather than proven: against the targets fixed in
[ADR-002](adr/ADR-002-preregistered-targets.md), on a labeled set, with a United States model and a
Chinese open-weight model. If C6 fails, the README says so; C0 must hold either way.

## What this case does not claim

- That VeriTriage finds every vulnerability.
- That a human approver cannot make a wrong decision; only that they decide on raw evidence.
- Anything about systems that deploy VeriTriage differently from the documented architecture.
