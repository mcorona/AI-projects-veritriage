# ADR-010: Use Claude Sonnet 5.6 through the Anthropic API as the paid judge

- **Status:** Accepted by the author on 2026-12-23, with a $5 spending cap for the first pass.
  No paid call has run.
- **Proposed:** 2026-12-23
- **Accepted:** 2026-12-23
- **Related:** [ADR-002](ADR-002-preregistered-targets.md),
  [ADR-003](ADR-003-tool-call-protocol.md), [ADR-008](ADR-008-evaluation-gate.md),
  [ADR-009](ADR-009-rationale-for-judge.md)

## Context

ADR-008 D5 requires a frozen judge model, prompt, parameters, agreement metric, acceptance
criterion, and split by case family before validation. ADR-009 adds the optional `rationale` and
the three-level rubric in `evals/judge/rubric.md`. The author asked for a paid frontier model as
the judge rather than the development `misaipower` combo.

`config/models.yaml` already defines the paid profiles `anthropic` and `bedrock-claude`, but
`src/veritriage/llm/` currently has only the `openai_compat` adapter. ADR-003 deferred the other
adapters. The benchmark is synthetic, so a synthetic-only profile would be policy-compliant, but
the author wants the credibility of a paid model for the calibration record.

Anthropic's published prices on 2026-12-23 are $2 per million input tokens and $10 per million
output tokens for Claude Sonnet 5.6, and $4 and $20 for Claude Opus 5.6
(<https://platform.claude.com/docs/en/about-claude/pricing>).

## Decision

Use the `anthropic` profile with model `claude-sonnet-5-6` as the judge for the rationale rubric.

- **Adapter first.** Add an Anthropic Messages API adapter in `src/veritriage/llm/`, behind the
  existing `ChatClient` interface, using only the standard library and tests with a scripted
  transport. Read `ANTHROPIC_API_KEY` and `ANTHROPIC_MODEL` from the environment; never log a key.
  Do not call the paid endpoint until this is merged and the author confirms the run.
- **Frozen judge contract.** The judge receives the rubric, the answer, and the relevant scan
  evidence. It never receives labels, human ratings, or another profile's answer. It returns one
  score per finding in the answer, in order. Freeze the prompt, `temperature: 0`, maximum output
  length, agreement metric, and acceptance criterion in the calibration record before validation.
- **Split by family.** Keep every case family in one split: calibration uses `python-eval` (6),
  `secret-api-key` (6), `dep-pypi` (4), `mixed` (3), and `clean-config` (5), for 24 cases; held-out
  validation uses `python-subprocess` (6), `secret-pat` (6), `dep-npm` (4), `clean-code` (5), and
  `clean-dep` (5), for 26 cases. These counts come from the
  [benchmark README](../../evals/cases/week4-benchmark/README.md).
- **Human reference ratings.** The author provides the reference ratings, blind to the judge's
  scores. A model does not supply human ratings. Until the judge meets the frozen criterion, a
  person reviews subjective rationales.
- **Call count.** One judge call per case answer, with all findings in that answer scored in the
  same call. One pass over the 50 answers is 50 calls: 24 calibration and 26 held-out validation.
  Repeat for all three Week 5 model profiles only after the first pass is reviewed: at most 150
  calls. The actual number of findings is known after the Week 5 runs.

### Cost estimate before any paid call

These are planning estimates, not measured usage. The Anthropic page lists $2 per MTok input and
$10 per MTok output for Sonnet 5.6. A conservative plan of 5,000 input tokens and 500 output
tokens per call gives:

| Calls | Input tokens | Output tokens | Estimated cost |
|---|---|---|---|
| 50 | 250,000 | 25,000 | $0.75 |
| 150 | 750,000 | 75,000 | $2.25 |

The estimate uses the 3,388-byte rubric, the 4,000-character tool-output clip in
`src/veritriage/agent/loop.py`, and archived answers of 518 to 562 bytes as bounds; actual usage
will be recorded from each API response. Ask the author for a spending cap before the first call;
the proposal is a cap of $5 for the first pass, well above the estimate.

## Not chosen

- **`misaipower`:** no USD price is recorded, and the author wants a paid frontier model for the
  calibration record.
- **`bedrock-claude`:** aligns with the curriculum's measured-run path, but the public Bedrock
  pricing page does not list a per-token price for these models, and the Bedrock adapter and AWS
  signing path are not built. Revisit for the final measured runs.
- **Claude Opus 5.6:** $4 and $20 per MTok, twice the estimated cost for a three-level rubric;
  the author can choose it if they prefer the stronger model.

## Consequences

- The judge model is a paid US frontier model, and its cost is recorded from actual usage.
- The `anthropic` adapter adds one network trust boundary: HTTP only, no redirects, strict JSON
  parsing, and errors that never include the key or reply body.
- The rubric, split, and call count are frozen before human ratings; changing them requires a
  new calibration record.

## Follow-up

Confirm the profile, model, and spending cap; implement and test the adapter; freeze the judge
prompt and metric; then collect the Week 5 answers and the author's human ratings before the
first paid call.
