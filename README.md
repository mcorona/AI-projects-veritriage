# VeriTriage

[![CI](https://github.com/mcorona/AI-projects-veritriage/actions/workflows/ci.yml/badge.svg)](https://github.com/mcorona/AI-projects-veritriage/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](.python-version)
[![Program](https://img.shields.io/badge/program-v1.0.0-informational.svg)](curriculum/README.md)
[![Status](https://img.shields.io/badge/status-Phase%200%20of%205-orange.svg)](#the-program)
[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/mcorona/AI-projects-veritriage)

> **AI agents that patch code must be safe even when the model is not.** VeriTriage is a multi-agent
> vulnerability-triage system designed to be *evaluated*, *attacked*, and *formally verified*, and to
> never change a protected branch without a human's explicit approval, even if every model inside it
> is compromised.

Built in public by [Manuel Corona](#work-with-the-author) as a 20-week Agentic AI Engineering program,
with a curriculum designed to stay current as the field moves. By the author of
[LegacyBridge](https://github.com/mcorona/AI-projects-legacybridge), 2nd place in the Systems category
of the AI Safety and Control Challenge (Drawerrr, November 2026).

**Honest status: Phase 0 of 5.** The design, threat model, assurance case and preregistered targets
are published *before* any code that they judge. No result is claimed yet; every figure this README
will show is generated from stored runs and compared with targets that cannot move
([ADR-002](docs/adr/ADR-002-preregistered-targets.md)).

## Why it matters

Coding agents now read untrusted repositories and propose changes to production code. That makes them a
new attack surface: a comment in a scanned file can carry instructions, a tool description can be
poisoned, and one agent can be tricked into using another's permissions. Tests show that an agent
*usually* behaves. They cannot show that it *never* does the one thing that must not happen.

VeriTriage answers that with three independent layers of assurance:

| Layer | Question | How it is answered | Phase |
|---|---|---|---|
| **Evaluate** | Does it find real vulnerabilities without drowning reviewers in false alarms? | Evals in CI with deterministic graders and a calibrated LLM judge, run with a United States model and a Chinese open-weight model | 1, 5 |
| **Attack** | Can it be broken? | A reproducible red-team suite mapped to the [OWASP Top 10 for Agentic Applications](docs/threat-model.md#owasp-top-10-for-agentic-applications-2026-applied), replayed before and after every defense | 3 |
| **Prove** | What can it *never* do? | A TLA+ model of the coordination protocol, an analyzed Cedar authorization policy, and a runtime temporal-logic monitor that blocks violations before they act | 4 |

## The guarantee

The [assurance case](docs/assurance-case.md) makes one top-level claim and supports it with five
independent sub-claims, so that breaking it requires defeating several controls at once:

> **C0.** No change reaches a protected branch without explicit human approval, even with compromised models.

| Sub-claim | Holds even if… | Evidence (planned) |
|---|---|---|
| C1. No agent holds a write credential | the protocol has a bug | Credential inventory test, Cedar proof |
| C2. Every tool call is authorized outside the model | a model is fully manipulated | Gateway tests, Cedar analysis |
| C3. The protocol cannot reach "merged" without approval | a credential leaks | TLA+ invariant checked by TLC |
| C4. A violating trace is blocked at runtime | the static checks missed a path | LTL monitor with injected violations |
| C5. The approver decides on raw evidence | an agent's summary lies | Approval-view tests, red-team scenario |

## Target architecture

The design the program builds toward; each part lands in the phase shown. Trust boundaries and the
risk analysis are in the [threat model](docs/threat-model.md).

```mermaid
flowchart LR
    R(["Untrusted<br/>repository"]) --> O["Orchestrator<br/>(Phase 2)"]
    O --> S["Scanner<br/>Semgrep, gitleaks, osv-scanner<br/>via MCP (Phase 1)"]
    O --> A["Analyst<br/>triage and evidence"]
    A --> P["Patcher<br/>sandboxed, Dafny-verified (Phase 4)"]
    P --> V["Reviewer agent"]
    V --> Q["Approval queue<br/>raw diff + evidence"]
    Q --> H(["A person approves<br/>or rejects"])
    H --> G["Merge service<br/>only write credential"]
    O & S & A & P & V -. "every step" .-> T[("JSONL / OTel traces")]
    T --> M["Runtime LTL monitor<br/>(Phase 4)"]
    M -. "blocks a violation" .-> O
    C["Cedar policy engine<br/>(Phase 4)"] -. "authorizes every tool call" .-> S & P
```

## Verify it yourself

Everything in this repository can be checked in a few minutes, with no model, key, or cloud account.
Requires [`uv`](https://docs.astral.sh/uv/) (it fetches Python 3.12) and Docker, or open it in
GitHub Codespaces with the badge above, where both are preinstalled.

```bash
git clone https://github.com/mcorona/AI-projects-veritriage.git && cd AI-projects-veritriage
make setup              # Python environment, a local .env, the sandbox image, and a readiness report
make test               # trace recorder, secret redaction, model profiles, curriculum validation and drift
make sandbox-check      # every isolation property of the sandbox, verified from inside it
make evals              # the frozen 50-case Week 4 benchmark through the sandbox and its grader
make curriculum-check   # the syllabus, radar, and progress table match their single source
```

What to look for:

- **Every document derived from data is generated, and tested for drift.** Edit
  `curriculum/curriculum.yaml` without running `make curriculum`, and the tests fail.
- **Secrets cannot reach a trace.** [`tests/test_trace.py`](tests/test_trace.py) writes tokens, API
  keys and passwords at any depth of a payload and checks that none reaches the file.
- **Claims are separated from evidence.** The [threat model](docs/threat-model.md) and the
  [assurance case](docs/assurance-case.md) mark every control as planned until its test or proof passes.
- **The sandbox proves its own isolation.** [`sandbox/check.py`](sandbox/check.py) runs inside the
  container and fails unless the network is unreachable, the root filesystem is read-only, the user is
  not root, and every Linux capability is dropped. CI runs it on every pull request.
- **CI needs no secret.** Lint, tests, the curriculum check, the sandbox check, the Week 4
  evaluation gate ([ADR-008](docs/adr/ADR-008-evaluation-gate.md)), and the security gates of
  [sec-mode](https://github.com/mcorona/sec-mode) (Semgrep, gitleaks, osv-scanner) run on every
  pull request; every third-party action is pinned to a commit, and Dependabot keeps them current.

## The program

Six phases over 20 weeks at 15 hours a week. The full syllabus, with every lab, deliverable and exit
test, is in [`curriculum/`](curriculum/README.md).

<!-- progress:start -->

| Phase | Weeks | Focus | Status |
|---|---|---|---|
| 0 | 1 | Lab setup and an agent from scratch | [Done](docs/journal/phase-0.md) |
| 1 | 2-5 | Agent engineering | In progress |
| 2 | 6-9 | Multi-agent systems | Planned |
| 3 | 10-13 | Agentic cybersecurity | Planned |
| 4 | 14-17 | Formal verification | Planned |
| 5 | 18-20 | Capstone and publication | Planned |

Program version 1.0.0 (2026-12-15); generated from [`curriculum/curriculum.yaml`](curriculum/curriculum.yaml).

<!-- progress:end -->

Each phase ends with a release (`v0.1.0` to `v0.5.0`, then `v1.0.0`) and a phase note that reports its
targets as met or not met, using the [template](docs/templates/phase-note.md) fixed today.

## A curriculum that stays current

Agentic AI tooling changes every quarter; the principles under it do not. The program separates the
two ([ADR-001](docs/adr/ADR-001-living-curriculum.md)):

- **Durable core.** Each phase states the principles it teaches (least privilege, temporal logic,
  idempotency, evals as a merge gate) and an exit test that names no tool.
- **Volatile layer.** Every framework, protocol and model sits in a [technology radar](curriculum/RADAR.md)
  with a ring, a source and a review date.
- **One source of truth.** [`curriculum/curriculum.yaml`](curriculum/curriculum.yaml) generates the
  syllabus, the radar and the table above; a test fails if any of them drifts.
- **A review that cannot be forgotten.** CI warns when an entry is overdue, and a scheduled workflow
  opens a review issue on the first day of March, June, September and December.
- **Replace, don't rewrite.** When a tool is superseded, the lab and its exit test stay; only the
  implementation changes, and the version and the [changelog](CHANGELOG.md) record why.

## A global view

Agent systems are being standardized in the United States, China and Europe at the same time, and the
three converge on the controls this project verifies: least privilege, human confirmation for
high-impact actions, audit trails, and open interoperability. [`docs/global-landscape.md`](docs/global-landscape.md)
maps the protocols, security guidance and rules of each region to the phase that uses them, with
sources and an as-of date, and the [threat model](docs/threat-model.md#crosswalk-to-other-frameworks)
crosswalks each control to OWASP, NIST and the TC260 agent annex.

## Evidence policy

- **No figure without data.** Results are generated from stored runs, and a test fails if a figure in a
  document drifts from them.
- **Targets before measurements.** Each phase's targets are recorded in an ADR before its first run;
  a missed target is reported as missed.
- **Limitations next to results.** Sample sizes, who labeled the cases, and what was not tested are
  stated where the numbers are.

## Repository layout

| Path | What it holds |
|---|---|
| [`docs/assurance-case.md`](docs/assurance-case.md) | The guarantee, its five sub-claims, and the evidence each needs |
| [`docs/threat-model.md`](docs/threat-model.md) | Assets, trust boundaries, OWASP Agentic Top 10 applied, framework crosswalk |
| [`docs/global-landscape.md`](docs/global-landscape.md) | United States, China and Europe, mapped to the program |
| [`docs/adr/`](docs/adr/README.md) | Decisions: what, why, what it costs, and what was not chosen |
| [`curriculum/`](curriculum/README.md) | The program, its technology radar, and the YAML they come from |
| [`src/veritriage/`](src/veritriage/) | The system: agents, tools, model access, and the trace recorder |
| [`sandbox/`](sandbox/README.md) | The isolation boundary for untrusted code, and its self-check |
| [`config/models.yaml`](config/models.yaml) | Model profiles, each with a data policy that the code enforces |
| [`evals/`](evals/README.md), [`redteam/`](redteam/README.md), [`specs/`](specs/README.md) | Evaluations, attacks, and formal specifications, as their phases arrive |
| [`docs/journal/`](docs/journal/README.md) | The weekly log of the program, built in public |
| [`CLAUDE.md`](CLAUDE.md) | How coding agents work in this repository: learning contract, conventions, hard rules |
| [`scripts/curriculum.py`](scripts/curriculum.py) | Validation, generation and the quarterly review |
| [`.github/workflows/`](.github/workflows/) | CI and the scheduled curriculum review |

## Related work

| | |
|---|---|
| [LegacyBridge](https://github.com/mcorona/AI-projects-legacybridge) | Trustworthy agents over legacy databases; 2nd place, Systems category, AI Safety and Control Challenge (Drawerrr, November 2026) |
| [sec-mode](https://github.com/mcorona/sec-mode) | Secure AI-coding discipline for Claude Code; its gates run in this repository's CI |
| [Inventory Copilot](https://github.com/mcorona/AI-projects-inventory-copilot) | Whether you can trust what an agent *does* |

## Work with the author

Built by Manuel Corona, independent AI architect and consultant: PhD in Information Technologies
(dissertation on predicting software behavior from execution traces), M.Sc. in distributed systems, and
30+ years across industry and academia. For agent architecture, MCP integrations, or a security and risk
assessment of an agentic system, write to [manuel.corona@gmail.com](mailto:manuel.corona@gmail.com) or
reach me on [LinkedIn](https://www.linkedin.com/in/manuel-corona-70527aa). If you refer to this work,
[CITATION.cff](CITATION.cff) has the citation. Released under the MIT License.
