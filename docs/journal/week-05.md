# Week 5 — Phase 1: observability, cost, and model routing

## December 27, 2026

### Done

- The author chose the routing rule before any of the four models ran:
  [ADR-013](../adr/ADR-013-routing-rule.md), in
  [PR #56](https://github.com/mcorona/AI-projects-veritriage/pull/56). For the author, the worst
  error is to miss a real vulnerability and say that everything is fine. A cheap model reviews the
  code first, a program checks its answer against the scanners, and Claude Opus 5.6 takes the cases
  that fail. A second failure needs human review. Claude Code drafted the details and the author
  approved them.
- Fixed the exact Qwen model in
  [PR #57](https://github.com/mcorona/AI-projects-veritriage/pull/57). The Qwen4 35B A3B of the
  `misAIPower` combo is a 4-bit copy that LM Studio serves on the author's machine. Nothing is
  billed, so the cost table will use a reference price and mark it as an estimate.
- Wrote the check that the rule needs, `route_check`, in
  [PR #58](https://github.com/mcorona/AI-projects-veritriage/pull/58). Claude Code built it at the
  author's request.
- The project called no model and incurred no model cost.

### Did not work, and why

- The combo cannot stand for Qwen in the comparison. Its five most recent calls on the gateway show
  Claude Opus 5.6 four times and Qwen never. The profile now asks for Qwen by its own name.
- The first version of `route_check` had two serious defects. It refused every repository without a
  lockfile, which is the case for 35 of the 50 benchmark cases. It also accepted an empty answer when
  only a partial scan had shown a finding. An independent review found both. The first tests used
  traces written by hand, so they repeated the assumptions of the code. The fix adds a test that runs
  the 50 cases through the real agent loop and server, with simulated scanner output.
- ADR-013 said that "every required scan" must run without saying which ones. A real run has no label
  that answers it. The record now requires the three scanners on the whole repository.

- On December 26, `make evals` failed on the author's Mac. osv-scanner needs about 570 MB to read the
  npm database, and the sandbox allows 512 MB, so the scan depends on the free swap of the host.
  Today the same image passed `make evals`, with swap available. The image now sets
  `GOMEMLIMIT=400MiB`, which keeps the scan below the limit without raising it. A new test runs the
  scan without swap: it failed on the previous image and passes on the new one. The measurements are
  in [ADR-006](../adr/ADR-006-trusted-scanner-configuration.md).

### Open question

What should the Week 5 task prompt say? It must ask for the three scans on the whole repository and
for a `rationale` on each finding, and it must be the same for the four models. The author writes it
before the first run.

## December 28, 2026

### Done

- Ran the 50 cases with the four models and applied the routing rule. It chose **Claude Haiku 5.5,
  then Claude Opus 5.6**. The tables and the raw runs are in
  [`evals/archive/week5-models/`](../../evals/archive/week5-models/README.md). The author started
  each run and approved the paid ones first.
- The paid runs cost $1.40 of the $5 cap, by the published prices: $0.03 for Haiku, $0.08 for
  DeepSeek Flash, and $1.29 for Opus.
- Wrote the program for those runs in
  [PR #61](https://github.com/mcorona/AI-projects-veritriage/pull/61). Claude Code built it at the
  author's request. Claude Code also drafted the
  [task prompt](../../evals/prompts/week5-task.md), and the author approved it before the first run.

### Did not work, and why

- Qwen4 35B A3B failed 14 of the 15 clean cases. It could not say "nothing" with an empty array: in 12
  cases it returned objects that say that there are no findings, and in 2 its answer was not a JSON
  array. The other three models answered all 15 correctly with the same prompt. The prompt was not
  changed and no case was repeated, because the results were already visible.
- The first version of the program could store a scanner failure as the result of a model, and it
  gave a new cap to each output folder. An independent review found these and three more problems
  before any model ran.
- The Qwen run stopped several times with HTTP 502. LM Studio was closed the first time. Its older
  engine could not load the model, and a newer one that was already installed could. Later the
  OmniRoute gateway stopped sending requests to LM Studio until the author restarted it. No finished
  case was lost.
- The benchmark is too easy for this comparison. Three models have the maximum score, so the price
  decided between them.

### Open question

Are there enough weak rationales to calibrate the judge? The protocol needs at least four items that
the author rates 0 or 1. The rationales of these runs look clear, and nobody has rated them yet.

## December 29, 2026

This entry also covers the ratings of December 28.

### Done

- Added a tool to rate the rationales without seeing the model or the case, in
  [PR #63](https://github.com/mcorona/AI-projects-veritriage/pull/63). Its instructions are in Spanish
  and English.
- The author rated 24 rationales of the calibration split on December 28 and rated 5 of them again on
  December 29. 4 of the 5 got the same score. 14 of the 24 are rated 0 or 1, which answers the open
  question of December 28 for this split.
- Wrote the program that runs the judge and compares it with the author. Claude Code built it at the
  author's request. The judge has not run.

### Did not work, and why

- Rating every rationale was too much for one person: 316 of them, plus the second passes. Before any
  judge call, the author reduced them to a random sample of 24 and 60.
  [ADR-010](../adr/ADR-010-paid-judge.md) records the lost precision.
- The task was not explained well enough at the start. The author had rated 23 rationales before it
  was fully clear what to rate. Those ratings only help to adjust the judge, and the
  [calibration record](../../evals/judge/calibration.md) says so.
- The first version of the judge program allowed a second validation in another folder, and it did not
  say how many items a failed call had removed. An independent review found both before any paid call.

### Open question

Does the judge agree with the author? The calibration run answers it for the first 24 items.

## December 30, 2026

### Done

- Ran the judge on the calibration split: 19 calls, $0.173, no failed replies, at `claude-sonnet-5-6`
  with the prompt the author approved. The frozen record is in
  [`evals/archive/week5-judge-calibration/`](../../evals/archive/week5-judge-calibration/judge-calibration.md).
- The author rated the 24 rationales three times, each after the task was explained more clearly.
  The first two attempts are archived with the final one.
- Added a `review` command to the rating tool so the author can look again at named items without
  losing the earlier scores.

### Did not work, and why

- The judge gave 2 to every one of the 24 rationales. Agreement with the final ratings is 21 of 24
  (0.875), above 0.80, but the author rated only 3 items 0 or 1, below the minimum of 4, and the
  judge missed all 3. The outcome is inconclusive.
- The first ratings did not follow the rubric. Several items the author first rated 0 were true
  statements that explained the risk, which the rubric scores 2. The calibration record lists each
  revision, its date, and its reason.
- After the report showed the judge's scores, the last review of 8 items was no longer blind. It
  affects calibration only; the held-out validation has not run and stays blind.

### Open question

What will the held-out validation say? It needs the author to rate 60 rationales and 42 more judge
calls.
