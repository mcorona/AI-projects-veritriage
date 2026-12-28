# Week 5: four models on the same 50 cases

These are the raw runs of December 28, 2026. The models are in
[ADR-011](../../../docs/adr/ADR-011-week-5-models.md), and the rule that chose a route is in
[ADR-013](../../../docs/adr/ADR-013-routing-rule.md). The rule and the prompt were fixed before the
first run.

The tables are in [`report.md`](report.md). This command builds them again from the files in this
folder, without calling a model:

```bash
uv run python scripts/week5_compare.py --out evals/archive/week5-models report
```

## What the runs show

- The rule chose **Claude Haiku 5.5 first, then Claude Opus 5.6** for the answers that fail the check.
  No answer of Haiku failed it, so Opus was not needed.
- Haiku, DeepSeek Flash, and Opus each detected 38 of 38 planted vulnerabilities, with no false alarm
  on the 15 clean cases. Opus cost about 40 times more than Haiku for the same result.
- Qwen4 35B A3B, a 4-bit local copy, reported every finding of the 35 cases with vulnerabilities. It
  failed 14 of the 15 clean cases: in 12 it returned objects that say that there are no findings, and
  in 2 its answer was not a JSON array. Those 2 make its own run `INVALID` under ADR-008.
- The check refused those 14 answers and accepted the other 36. In the route that starts with Qwen,
  they go to Opus, which makes that route cost about 9 times more than the one that starts with Haiku.
- Qwen runs on the author's machine and nothing was billed for it. Counting it as free does not
  change the choice: the 14 cases that go to Opus cost $0.26, and the route of Haiku costs $0.03.

## What they do not show

- **The cases are too easy to separate the three best models.** They all have the maximum score, so
  this benchmark says nothing about which one is better on harder code.
- The models report what the scanners found. The runs do not measure whether a model finds a
  vulnerability that no scanner reports.
- Each model ran once. The runs do not measure how much its answers change.
- The quality of each `rationale` is not graded yet. The judge of
  [ADR-010](../../../docs/adr/ADR-010-paid-judge.md) is not calibrated.
- The cost of Qwen is an estimate at a reference price. The cost of DeepSeek uses its peak price
  without the cache discount, so the real bill can be lower.
- The five interrupted attempts of Qwen are failures of the local model server or of the local
  gateway, not of the model.

## Files

| Path | Contents |
|---|---|
| `<model>/settings.json` | The settings of the run, with the hashes of the prompt and of the agent's code |
| `<model>/cases/<case>/case.json` | The answer, the tokens, the cost, the time, and the model that answered |
| `<model>/cases/<case>/*.jsonl` | The trace of each attempt |
| `<model>/cases/<case>/interrupted.json` | The cost of each attempt that an outage cut short |
| `ledger.jsonl` | The spending ledger of the three paid models |
