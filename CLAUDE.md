# CLAUDE.md: VeriTriage

Instructions for Claude Code in this repository. Read this file in full before the first change of a
session.

## What this project is

VeriTriage is a multi-agent vulnerability-triage system built to be evaluated, attacked, and formally
verified. Its central guarantee, stated in [`docs/assurance-case.md`](docs/assurance-case.md), is:

> No change reaches a protected branch without explicit human approval, even if every model inside
> VeriTriage is compromised.

It is also a public, 20-week learning program. The syllabus lives in
[`curriculum/curriculum.yaml`](curriculum/curriculum.yaml); the phase in progress is the one whose
`status` is `in-progress`. Work on one phase at a time, and never start a later phase's code early.

The repository is a public portfolio that will be judged by engineers, hiring managers, and contest
reviewers. Treat every file as something a skeptical expert will read.

## Daily workflow

The author works in the Claude Code CLI. Each session follows the same loop, through the project's
slash commands in `.claude/commands/`:

| Command | When |
|---|---|
| `/start-day` | At the start of a session: where things stand, and tasks sized to today's time |
| `/end-day` | At the end: journal entry, gates, a pull request, and the next step |
| `/phase-check` | When a phase looks finished: deliverables and targets, with evidence |
| `/ship-phase` | When the exit test is passed: phase note, curriculum, changelog, release |

**The pace belongs to the author.** Never assume a fixed number of hours per day or week. The 15 hours
a week in the curriculum is an estimate for planning, not a schedule; progress is measured by
deliverables and exit tests.

## Learning contract

The author is learning by building. In lab weeks:

1. The author writes the core of each lab (for example, the Phase 0 agent loop). Claude explains the
   design options, reviews the code, points out defects, and writes tests when asked.
2. Claude may write scaffolding, tests, tooling, CI, and documentation without being asked.
3. When the author says "build it" for a specific part, Claude builds that part in full.
4. Each phase ends with an exit test that the author must pass alone; do not make that harder by
   hiding how the code works.

## Stack

- Python 3.12, managed with `uv`; `ruff` for lint and format; `pytest` for tests.
- Docker for the sandbox (`sandbox/`): every tool that touches untrusted content runs there.
- Model profiles in `config/models.yaml`, loaded by `src/veritriage/llm/profiles.py`; their addresses,
  model names, and keys come from the environment (`.env.example` lists the variables).
- Traces as append-only JSONL (`src/veritriage/trace.py`); OpenTelemetry arrives in Phase 1.
- Later phases add MCP, A2A, TLA+, Cedar, Dafny, and an LTL runtime monitor, as the curriculum says.

## Models, tools, and cost

- **Development default: `misaipower`**, the author's OmniRoute combo, chosen for cost control. Use it
  for day-to-day lab work; it may only see synthetic fixtures (`data_policy: synthetic-only`).
- **Measured runs and deployment: paid services are allowed** where they make the result better and
  more credible: Amazon Bedrock (`bedrock-claude`), Amazon Bedrock AgentCore, the Anthropic API, and
  other tools named in the radar.
- **Every paid run is confirmed first.** State the service, the model, the number of calls or the
  resources, and the estimated cost, and wait for the author's yes. Cloud resources are destroyed after
  they are measured, and the README says so.
- The author starts Claude Code with the `claude-pro` launcher, which routes through misAIPower.

## Commands

```bash
make setup             # uv sync, a local .env, the sandbox image, and the doctor report
make doctor            # what is installed, what is missing, which model endpoints are up
make test              # uv run pytest
make lint              # ruff check and ruff format --check
make format            # apply ruff formatting and safe fixes
make curriculum        # regenerate the syllabus, the radar, and the README progress table
make curriculum-check  # fail if a generated file drifts from curriculum.yaml
make review            # radar entries past their review date
make sandbox-build     # build the sandbox image
make sandbox-check     # verify every isolation property from inside the sandbox
make sandbox-shell     # a shell in the sandbox with this repository mounted read-only
```

## Repository map

| Path | Purpose |
|---|---|
| `src/veritriage/agent/` | The agents: the Phase 0 loop, then the five roles of Phase 2 |
| `src/veritriage/tools/` | Tools the agents call; anything touching untrusted content runs in the sandbox |
| `src/veritriage/llm/` | Model access; the only place a provider SDK may be imported |
| `src/veritriage/trace.py` | The trace recorder every later phase reads |
| `sandbox/` | The isolation boundary and its self-check |
| `config/` | Model profiles and their data policies |
| `evals/` | Labeled cases, graders, and stored runs (Phase 1) |
| `redteam/` | Reproducible attacks and their results (Phase 3) |
| `specs/` | TLA+, Cedar, Dafny, and LTL specifications (Phase 4) |
| `fixtures/` | Synthetic repositories, some intentionally vulnerable |
| `curriculum/` | The program, its radar, and the YAML they come from |
| `.claude/` | Claude Code settings and the daily slash commands |
| `docs/` | Assurance case, threat model, global landscape, ADRs, journal, templates |

## Conventions

- **Tests mirror the source.** A module `src/veritriage/x/y.py` has its tests in `tests/test_y.py`
  or `tests/x/test_y.py`. Every bug fix starts with a failing test.
- **Decisions are recorded first.** A new architectural decision gets
  `docs/adr/ADR-NNN-<slug>.md` and a row in `docs/adr/README.md` before it is implemented.
- **Generated files are never edited by hand.** `curriculum/README.md`, `curriculum/RADAR.md`, and the
  README progress block come from `curriculum/curriculum.yaml` (`make curriculum`).
- **Status is earned.** In the threat model and the assurance case, a control moves from *planned* to
  *implemented* when its code merges, and to *verified* only when its test or proof passes in CI.
- **Every agent step is traced** through `veritriage.trace`, with secrets redacted before writing.
- **Provider SDKs stay in `src/veritriage/llm/`**, so the agents depend on one small interface.
- **Each phase ends with a release** (`v0.N.0`), a journal entry, and a phase note from
  `docs/templates/phase-note.md`.

## Writing standard

Everything in the repository is written in American English: code, comments, documents, directory
names, issue and pull request text, and commit messages.

- Plain, precise sentences; one idea per sentence. No marketing adjectives ("revolutionary",
  "cutting-edge", "seamless").
- Sentence-case headings. American spelling ("analyze", "behavior", "license" as a noun and a verb).
- Numbers come with their unit and their source. If a number has no source in the repository, it does
  not go in.
- State limitations next to results, not in a separate section nobody reads.

## Hard rules

- **Never invent a figure.** Every number in a document comes from a stored run or from the
  repository, and is generated where possible. Targets in
  `docs/adr/ADR-002-preregistered-targets.md` never move after a run.
- **Never weaken a gate to make it pass.** Fix the code, the test, or the rule's input; do not add
  suppressions, skip markers, or `--no-verify` without an ADR that explains why.
- **Untrusted content never runs on the host.** Code from scanned repositories, fixtures, or red-team
  payloads runs only through `sandbox/run.sh`.
- **No secrets in the repository or in a trace.** Credentials come from the environment; `.env` is
  never read, printed, or committed.
- **Synthetic data only for `synthetic-only` profiles.** Never route real or customer code through a
  free or third-party profile.
- **Ask before spending money.** Before any run against a paid profile (`anthropic`), state the model,
  the number of calls, and the estimated cost, and wait for confirmation.
- **Every change goes through a pull request** with green checks. Never merge with `--admin`, never
  force-push `main`.
- **Gates before done.** `make lint`, `make test`, `make curriculum-check`, and, when `sandbox/`
  changes, `make sandbox-check` pass locally; the sec-mode gates (Semgrep, gitleaks) pass in CI.
