# Judge calibration record: week4-benchmark-v1

Completed copy of [`evals/judge/calibration.md`](../../../evals/judge/calibration.md). It holds the
calibration outcome only. No held-out validation has run.

## Freeze record

- **Record ID:** `week5-judge-calibration`
- **Protocol status:** frozen after an inconclusive calibration; ready for validation
- **Benchmark version:** `week4-benchmark-v1`, frozen 2026-12-22
- **Date frozen:** 2026-12-30
- **Git commit:** `f0ccca936946cbd28ccd8840a8d9e276190354ee`, the judge program that made the calls
- **Rubric SHA-256:** `7dd2f40c16987fdc6e136a1583d821f1d0db050cd8fade26c86743d1f121a625`, the whole
  file, copied in `rubric.md`
- **Judge prompt SHA-256:** `5845d3f8263e96ec25dd45098b8bc037435c32444d2a76f39e73fd274b9ac149`,
  copied in `prompt.md`
- **Rubric sent to the judge, SHA-256:**
  `f4992443cad1b765f681ae570e76920692e46b42ab09994e12796a57be9681b8`, the rubric up to but not
  including "Calibration protocol"
- **Answers sent to the judge, SHA-256:**
  `2930e0e8da905485759b58366b0269632749fc5db6e6fe8687e94241779c1fc7`
- **Sample:** 24 of the 88 calibration rationales and 60 of the 228 held-out rationales, seed
  `20261228`, fixed before any judge call (ADR-010)
- **Judge model:** `claude-sonnet-5-6`
- **Profile:** `anthropic`
- **API version:** `2026-10-21`
- **Sampling parameters:** none (`temperature`, `top_p`, and `top_k` are not sent)
- **Effort:** `output_config.effort = medium`
- **Output limit:** `max_tokens = 4096`
- **Output shape:** JSON array of integer scores, one per answer item in array order; no reasoning
  or other text
- **Calls:** 19 for calibration, one per answer that holds a sampled item; 42 planned for validation
- **Spending cap:** $5 for both splits. Calibration cost $0.173094: 19 calls, 74,287 input tokens,
  and 2,452 output tokens. The ledger is `judge/ledger.jsonl`. Nothing has been spent on validation.

## Calibration result

Every one of the 24 sampled calibration items received 2 from the judge.

| Judge \ Author | 0 | 1 | 2 | Total |
|---|---:|---:|---:|---:|
| 0 | 0 | 0 | 0 | 0 |
| 1 | 0 | 0 | 0 | 0 |
| 2 | 1 | 2 | 21 | 24 |
| Total | 1 | 2 | 21 | 24 |

- **Exact agreement:** 21 of 24 (0.875); needs 0.80
- **Low-score capture:** 0 of 3 (0.000); needs 0.75
- **Quadratic weighted kappa:** 0.000
- **Same rating in the second pass:** 4 of 5
- **Judge calls without a score:** 0 of 19
- **Items without a judge score:** none
- **Outcome: inconclusive**, because the author rated only 3 items 0 or 1, below the minimum of 4
- **Disagreements:** `claude-haiku/w4-026/3` (judge 2, author 1), `claude-opus/w4-026/2` (2, 1), and
  `claude-opus/w4-026/3` (2, 0)

The three low ratings are the only evidence of whether the judge can tell a weak explanation from a
strong one, and in all three the judge chose 2. With fewer than 4 low ratings the protocol calls the
result inconclusive. No rubric or prompt change was made: the sample is too small to show that a
change would help or hurt. The held-out validation is the run that decides.

The full report is `report.md`, made by `uv run python scripts/week5_judge.py report calibration`
with the ratings in `ratings/`.

## Human-rating revision log

All revisions were made during calibration, before freezing, and none after.

| Date | Change | Rating | Why |
|---|---|---:|---|
| 2026-12-28 and 12-29 | First rating | 24 of 24 | The author rated before the task was fully clear |
| 2026-12-29 | Explained the rubric with worked examples, from the anchor cases only | – | The first ratings did not follow the rubric's anchors consistently |
| 2026-12-29 | Second rating | 24 of 24 | After the explanation; the author then chose a written standard, called A |
| 2026-12-30 | Third rating under standard A | 24 of 24 | Standard A: score 2 when the text names the evidence and states a risk, that the package is affected or vulnerable, or that it is a known vulnerability; 1 when it only reports what the scanner found |
| 2026-12-30 | Review of 8 disagreed items | 8 of 24 | The author saw the judge's scores for the first time, because the report shows them; this part was no longer blind |

The rating files are under `ratings/`: `calibration.jsonl` is the final first pass, with the last
score of each item counting; `calibration-repeat.jsonl` is the second pass;
`intento-1/` and `intento-2/` keep the first two attempts. The author rated
all files through `scripts/week5_ratings.py`. Its instructions are in Spanish and English; the
evidence and rationales are not translated.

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

## Judge prompt and parameters

- **Prompt text:** `prompt.md` (a copy of `evals/judge/prompt.md`), sent unchanged; SHA-256 above.
- **Prompt inputs per case:** the rubric text up to "Calibration protocol", the answer, and the scan
  evidence as defined in `evals/judge/rubric.md`. No labels, expected identities, human ratings,
  model names, or case IDs. A rationale is sent as JSON on one line, so it cannot open another block.
- **Prompt instruction on output:** return only the JSON array of integer scores, in answer-item
  order, with no reasoning or other text.
- **Model and parameters:** `claude-sonnet-5-6` through `anthropic`, API version `2026-10-21`,
  effort `medium`, `max_tokens` 4096, no `temperature`, `top_p`, or `top_k`.
- **Reply handling:** a reply that is not one JSON array of one integer in `0..2` per answer item, or
  that has an unfinished stop reason, is a failed judge call and is recorded as an error, not a
  score.
- **Coverage:** fixed before any judge call. If fewer than 90% of the sampled items have a judge
  score, the result is inconclusive.

## Agreement calculation

The unit is one answer item with both a human rating and a judge score. For calibration, N is 24 and
no item was excluded: none of the sampled calibration items was fixed at 0 by a rule of the rubric.
Items from one case are not independent. Exact agreement by case is in `report.md`.

## What is stored

| Path | Contents |
|---|---|
| `settings.json` | The frozen settings and hashes used by the judge program |
| `judge/<model>-<case>.json` | Each judge reply: scores or error, raw text, model, token usage, cost |
| `judge/ledger.jsonl` | The spending ledger of the judge |
| `ratings/calibration.jsonl` | The final first pass of the author |
| `ratings/calibration-repeat.jsonl` | The final second pass of the author |
| `ratings/intento-1/`, `ratings/intento-2/` | The two earlier first passes and their second passes |
| `prompt.md`, `rubric.md` | Copies of the frozen prompt and rubric |
| `report.md` | The calibration report made from these files |
