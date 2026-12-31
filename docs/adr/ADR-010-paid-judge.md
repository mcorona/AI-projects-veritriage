# ADR-010: Use Claude Sonnet 5.6 through the Anthropic API as the paid judge

- **Status:** Accepted by the author on 2026-12-23, revised on 2026-12-24, with a $5 spending cap
  for the first pass. No paid call has run.
- **Proposed:** 2026-12-23
- **Accepted:** 2026-12-23
- **Revised:** 2026-12-24
- **Related:** [ADR-002](ADR-002-preregistered-targets.md),
  [ADR-003](ADR-003-tool-call-protocol.md), [ADR-008](ADR-008-evaluation-gate.md),
  [ADR-009](ADR-009-rationale-for-judge.md)

## Context

ADR-008 D5 requires a frozen judge model, prompt, parameters, agreement metric, acceptance
criterion, and split by case family before validation. ADR-009 adds the optional `rationale` and
the three-level rubric in `evals/judge/rubric.md`. The author asked for a paid frontier model as
the judge rather than the development `misaipower` combo.

`config/models.yaml` defines the paid profiles `anthropic` and `bedrock-claude`. The Anthropic
Messages API adapter is now in `src/veritriage/llm/anthropic.py`. It sends API version 2026-10-21,
uses a 4096-token default output limit, reports separate input and output token counts in
`Reply.usage`, and refuses an unfinished reply. API version 2026-10-21 rejects `temperature`,
`top_p`, and `top_k`, so the adapter does not send them; the only steering parameter is
`output_config.effort`. The benchmark is synthetic, so a synthetic-only profile would be
policy-compliant, but the author wants the credibility of a paid model for the calibration record.

Anthropic's published prices on 2026-12-23 are $2 per million input tokens and $10 per million
output tokens for Claude Sonnet 5.6, and $4 and $20 for Claude Opus 5.6
(<https://platform.claude.com/docs/en/about-claude/pricing>).

## Decision

Use the `anthropic` profile with model `claude-sonnet-5-6` as the judge for the rationale rubric.

- **Adapter.** The adapter stays behind the existing `ChatClient` interface, uses only the standard
  library, and has tests with a scripted transport. It reads `VERITRIAGE_ANTHROPIC_API_KEY`
  from the environment, takes the model name from `config/models.yaml`, and never logs a key. The
  names changed on 2026-12-26, before any paid call, because Claude Code reads `ANTHROPIC_API_KEY`
  and `ANTHROPIC_MODEL` itself. Do not call the paid endpoint until the author confirms the run.
- **Frozen judge contract.** The judge receives the rubric, the answer, and the scan evidence
  defined in `evals/judge/rubric.md`. It never receives labels, human ratings, or another profile's
  answer. It returns one integer score per answer item in order and shows no reasoning. Freeze the
  prompt, API version 2026-10-21, `output_config.effort: medium`, the 4096-token output limit, the
  agreement metric, and the acceptance criterion in the calibration record before validation.
- **Split by family.** Keep every case family in one split, and exclude `mixed` and all clean
  controls from judge calibration. Calibration uses `python-eval` (6 cases) and `dep-pypi` (4), for
  10 cases and 22 accepted findings; held-out validation uses `python-subprocess` (6),
  `dep-npm` (4), `secret-pat` (6), and `secret-api-key` (6), for 22 cases and 57 accepted
  findings. These counts come from `evals/cases/week4-benchmark/cases/*/expected.json`; the other
  18 cases are 3 `mixed` cases and 15 clean controls.
- **Human reference ratings.** The author rates the natural rationales from the held-out runs
  blind to the judge's scores, using the same 0/1/2 scale. The items are shuffled and a repeat
  subset records consistency; the procedure is in `evals/judge/calibration.md`. A model does not
  supply human ratings.
- **Sample of the ratings.** On 2026-12-28, before any judge call, the author reduced the ratings to
  a random sample: 24 of the 88 rationales of the calibration split and 60 of the 228 of the held-out
  split, plus a second pass over a fifth of each. All of them would be too many for one person to rate
  with care. The price is precision: at an agreement of 0.80, 60 items give a 95% interval of about
  10 points on each side, and it is wider in practice because items of one case are not independent.
  The judge scores only the answers that hold a sampled item: 19 calls for calibration and 42 for
  validation, over the four models at once. This replaces the call count and the passes below.
- **Coverage.** Fixed on 2026-12-29, before any judge call: if fewer than 90% of the sampled items
  have a judge score, the result is inconclusive.
- **One validation.** The program allows a single held-out run, after a finished calibration with the
  same settings. It records that run outside its output folder, so another folder cannot repeat it.
- **Acceptance criterion.** On the held-out natural rationales, exact agreement between the judge
  and the author's blind ratings must be at least 0.80, and at least 75% of items the author rated
  0 or 1 must receive a judge score below 2. If fewer than 4 human-rated 0/1 items exist, report
  the result as inconclusive. Items that a rubric rule already fixes at 0, such as a missing
  rationale, do not count toward any of these numbers. Every result includes the 3x3 score table;
  quadratic weighted kappa is a secondary number when defined, with undefined cases reported as
  undefined (expected disagreement is zero).
- **Call count.** One judge call per case answer, with all findings in that answer scored in the
  same call. One pass over the 32 judge cases is 32 calls: 10 calibration and 22 held-out
  validation. Repeat for all four Week 5 models of ADR-011 only after the first pass is reviewed:
  at most 128 calls (four passes of 32). The actual number of findings is known after the Week 5
  runs.

### Cost estimate before any paid call

These are planning estimates, not measured usage. The Anthropic page lists $2 per MTok input and
$10 per MTok output for Sonnet 5.6. The table assumes 5,000 input tokens per call. The expected
column assumes 500 output tokens per call. The model's thinking is billed as output, so the ceiling
column assumes that every call uses the full 4,096-token output limit:

| Calls | Input tokens | Expected cost | Ceiling at the output limit |
|---|---|---|---|
| 32 | 160,000 | $0.48 | $1.63 |
| 128 | 640,000 | $1.92 | $6.52 |

The ceiling for 128 calls is above the $5 cap. The cap stays, so the spending guard would stop the
judge before the last pass if every call used the full output limit.

The estimate uses the rubric, the 4,000-character tool-output clip in
`src/veritriage/agent/loop.py`, and archived answers of 518 to 562 bytes as bounds; actual usage
will be recorded from each API response. The author set a cap of $5 for the first pass, well above
the estimate.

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
- `src/veritriage/llm/budget.py` enforces the cap. It reserves the worst case of each call in a
  ledger on disk before the call, and it refuses a call that could pass the cap. Deleting the ledger
  resets the count, so a paid run also needs a spending limit at the provider.
- Without a temperature setting, the judge can score the same item differently in two runs. One
  pass does not measure that variation.
- The calibration cases contain no secrets, so the judge meets secret findings for the first time
  in validation. The two secret families share a Semgrep rule and stay in the same split.
- The `anthropic` adapter adds one network trust boundary: HTTPS only, no redirects, strict JSON
  parsing, and errors that never include the key or reply body.
- The rubric, split, prompt, parameters, and acceptance criterion are frozen before validation;
  calibration revisions are recorded and frozen first, and a held-out failure needs new data.
  Changing the frozen contract requires a new calibration record.
- The 3x3 table and low-score share determine acceptance; quadratic weighted kappa is reported as a
  secondary number when defined.

## Calibration result

On 2026-12-30 the judge scored the 24 sampled calibration rationales: 19 calls, $0.173. It gave 2
to all of them. Against the author's final ratings, exact agreement was 21 of 24 (0.875), above the
0.80 limit, but the author rated only 3 items 0 or 1, below the minimum of 4, and the judge scored
none of those low. The outcome is **inconclusive**, not met. No prompt or rubric change was made.
The frozen record, the ratings, and the three rating attempts are in
[`evals/archive/week5-judge-calibration/`](../../evals/archive/week5-judge-calibration/judge-calibration.md).

## Follow-up

Rate the 60 sampled held-out rationales and run the validation once. That run decides whether the
judge is calibrated.
No paid call runs before the author confirms the run.
