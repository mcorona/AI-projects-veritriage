# Judge calibration record: week4-benchmark-v1

Template for the frozen protocol record required by
[ADR-008](../../docs/adr/ADR-008-evaluation-gate.md) D5 and
[ADR-010](../../docs/adr/ADR-010-paid-judge.md). Fill each placeholder from the frozen files and the
recorded run. This template contains no scores and does not claim that a run happened; no paid call
has run.

## Freeze record

- **Record ID:** `<run-id>` (planned path `evals/archive/<run-id>/judge-calibration.md`)
- **Protocol status:** `<draft | calibrated | frozen | validated>`
- **Benchmark version:** `week4-benchmark-v1`, frozen 2026-12-22
- **Date frozen:** `<YYYY-MM-DD>`
- **Git commit:** `<40-character SHA>`
- **Rubric SHA-256:** `<sha256 of evals/judge/rubric.md>`
- **Judge prompt SHA-256:** `<sha256>`; prompt text stored at `<path>`
- **Judge model:** `claude-sonnet-5-6`
- **Profile:** `anthropic`
- **API version:** `2026-10-21`
- **Sampling parameters:** none (`temperature`, `top_p`, and `top_k` are not sent)
- **Effort:** `output_config.effort = medium`
- **Output limit:** `max_tokens = 4096`
- **Output shape:** JSON array of integer scores, one per answer item in array order; no reasoning
  or other text
- **Calls:** one per answer that holds a sampled item, all findings in that answer scored in the same
  call: 19 for calibration and 42 for validation, over the answers of the four models
- **Spending cap:** $5 for both splits; the estimate is $0.29 for the 19 calls and $0.63 for the 42,
  at 5,000 input and 500 output tokens per call and $2 and $10 per MTok. If every call used the full
  4,096-token output limit, the 61 calls would cost $3.11. All are estimates, not measured usage;
  record actual input and output tokens from each response.

## Split

Counts verified in `evals/cases/week4-benchmark/cases/*/expected.json`. Ranges are inclusive.

| Split | Family | Cases | Case IDs | Planted vulnerabilities | Accepted findings |
|---|---|---:|---|---:|---:|
| Calibration | `python-eval` | 6 | `w4-001`-`w4-006` | 6 | 6 |
| Calibration | `dep-pypi` | 4 | `w4-025`-`w4-028` | 4 | 16 |
| Calibration total | | 10 | | 10 | 22 |
| Held-out | `python-subprocess` | 6 | `w4-007`-`w4-012` | 6 | 15 |
| Held-out | `secret-pat` | 6 | `w4-013`-`w4-018` | 6 | 18 |
| Held-out | `secret-api-key` | 6 | `w4-019`-`w4-024` | 6 | 14 |
| Held-out | `dep-npm` | 4 | `w4-029`-`w4-032` | 4 | 10 |
| Held-out total | | 22 | | 22 | 57 |
| Excluded from judge calibration | `mixed` | 3 | `w4-033`-`w4-035` | 6 | 16 |
| Excluded | `clean-code` | 5 | `w4-036`-`w4-040` | 0 | 0 |
| Excluded | `clean-config` | 5 | `w4-041`-`w4-045` | 0 | 0 |
| Excluded | `clean-dep` | 5 | `w4-046`-`w4-050` | 0 | 0 |

## Human-rating procedure

- **Rater:** the author only; no model supplies a rating.
- **Items:** a random sample of the natural rationale items in the answers for the split being
  rated: 24 from the 10 calibration cases and 60 from the 22 held-out cases (ADR-010). Natural means
  the model's own text, not an anchor or a rewritten explanation.
- **Help during the calibration ratings:** the author made 23 of the 24 calibration ratings before the
  task was fully clear, and asked about the last one. Claude Code explained the task with invented
  examples, and it translated that last item and showed the anchors of `rubric.md` for it, without
  suggesting a score. The ratings were kept. The held-out ratings start with the task clear.
- **Blind sheet:** each row shows an opaque item ID, the item's reported fields, its rationale, and
  the matching scan evidence. It hides labels, expected identities, case family or kind, model or
  profile names, and all judge scores.
- **Order:** items are shuffled with recorded seed `<seed>` before the author sees them.
- **Rating:** the author assigns 0, 1, or 2 with the rubric and anchors in `rubric.md`, without
  seeing any judge result.
- **Repeat subset:** `<n>` items (target at least 20% of rated items) chosen by a recorded seed
  `<repeat-seed>` are rated again in a second pass after the first pass; record both ratings,
  exact agreement on the repeats, and any disagreement resolved blind to the judge before freezing.
- **Freeze:** the author's final ratings are frozen before the judge scores are unblinded.

## Judge prompt and parameters

- **Prompt text:** the whole of [`prompt.md`](prompt.md), sent unchanged; SHA-256 `<hash>`.
- **Prompt inputs per case:** rubric text, answer items with exact fields, and scan evidence as
  defined in `rubric.md`. No labels, expected identities, human ratings, or other profile answers.
- **Rubric text:** the rubric up to, but not including, "Calibration protocol". That section names
  the case families and the held-out split, which the judge must never receive.
- **Prompt instruction on output:** return only the JSON array of integer scores, in answer-item
  order, with no reasoning or other text.
- **Model and parameters:** `claude-sonnet-5-6` through `anthropic`, API version `2026-10-21`,
  effort `medium`, `max_tokens` 4096, no `temperature`, `top_p`, or `top_k`.
- **Reply handling:** a reply that is not a JSON array of one integer in `0..2` per answer item,
  or that has an unfinished stop reason, is a failed judge call and is recorded as an error, not a
  score.

## Agreement calculation

The unit is one answer item with both a human rating and a judge score. Report `N`, the number of
such items, and every exclusion with its reason. If fewer than 90% of the sampled items have a judge
score, the result is inconclusive, because the items that are left may be the easy ones.

Exclude every item whose score a rule in `rubric.md` already fixes at 0: a missing or empty
rationale, an invalid item, a hallucinated item, or an item without scan evidence. Report their
count. Counting them would raise agreement without testing judgment, and could fill the minimum of
four human-rated 0/1 items.

Items from one case describe the same planted code, so they are not independent. Also report exact
agreement for each case.

- **Exact agreement:** items where judge score equals author score, divided by `N`. Report the
  numerator, `N`, and the decimal.
- **3x3 score table:** rows are judge scores and columns are author scores. Fill each cell with a
  count; include row and column totals.

| Judge \ Author | 0 | 1 | 2 | Total |
|---|---:|---:|---:|---:|
| 0 | `<n>` | `<n>` | `<n>` | `<n>` |
| 1 | `<n>` | `<n>` | `<n>` | `<n>` |
| 2 | `<n>` | `<n>` | `<n>` | `<n>` |
| Total | `<n>` | `<n>` | `<n>` | `<n>` |

- **Low-score capture:** among items the author rated 0 or 1, the share the judge scored below 2.
  Report the numerator and denominator.
- **Quadratic weighted kappa (secondary):** with observed counts `O`, row totals `R`, column
  totals `C`, and `N` items, weights `w(i, j) = (i - j)^2 / 4`, expected counts
  `E(i, j) = R_i * C_j / N`, and `kappa = 1 - sum(w * O) / sum(w * E)`. If `sum(w * E)` is 0 (for
  example, all ratings fall in one score), report `undefined` and do not use it for acceptance.
- **Acceptance:** if fewer than 4 human-rated 0/1 items exist, report the result as inconclusive.
  Otherwise it is met only when exact agreement is at least 0.80 and low-score capture is at least
  0.75. Report every disagreement with its item ID.

## What is stored

Store a completed copy of this record and its inputs under `evals/archive/<run-id>/` beside the
answers and traces they come from:

- the frozen record, split, rubric and prompt text with their SHA-256 hashes, model, profile, API
  version, effort, and `max_tokens`;
- the raw judge reply for each case, including the score array, stop reason, input and output token
  counts, and any error;
- the blind human rating sheets, shuffle seed, opaque IDs, ratings, repeat subset, repeat ratings,
  and the frozen final ratings;
- the 3x3 table, exact agreement, low-score capture, kappa or its undefined reason, the criterion
  outcome, and every disagreement;
- the calibration revision log with every rubric or prompt change, its date, and its reason.

Never store an API key or secret. Never place labels or human scores inside a judge request.

## Freeze order

1. Draft the rubric and prompt.
2. Calibrate on the 10 calibration cases; rubric or prompt revisions are allowed only here and
   each change is recorded.
3. Freeze the rubric, prompt, model, parameters, split, agreement metric, and acceptance criterion.
4. Validate once on the 22 held-out cases. Do not revise after validation starts; a held-out
   failure needs new data, not a prompt tuned on the same held-out items.
