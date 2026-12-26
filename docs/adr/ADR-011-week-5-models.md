# ADR-011: Compare Claude Haiku 5.5, DeepSeek V4 Pro, and Claude Opus 5.6 in Week 5

- **Status:** Accepted by the author on 2026-12-26, with a $5 spending cap for these runs. No model
  has been called.
- **Date:** 2026-12-26
- **Related:** [ADR-002](ADR-002-preregistered-targets.md),
  [ADR-008](ADR-008-evaluation-gate.md), [ADR-009](ADR-009-rationale-for-judge.md),
  [ADR-010](ADR-010-paid-judge.md)

## Context

The [Week 5 lab](../../curriculum/curriculum.yaml) runs the same 50 cases with three models of
different cost. It must produce a cost-quality table and a routing rule. Every eval in the program
uses at least one United States model and one Chinese open-weight model (`config/models.yaml`). The
same runs collect the rationales that the judge of ADR-010 will score.

## Decision

| Role | Model | Origin | USD per million tokens, input / output |
|---|---|---|---|
| Low cost | Claude Haiku 5.5 (`claude-haiku-5-5`) | United States | $0.10 / $0.50 |
| Middle | DeepSeek V4 Pro (`deepseek-v4-pro`) | China, open weights | $1.32 / $3.96 at peak hours |
| High cost | Claude Opus 5.6 (`claude-opus-5-6`) | United States | $4 / $20 |

The prices come from the [Anthropic](https://platform.claude.com/docs/en/about-claude/pricing) and
[DeepSeek](https://api-docs.deepseek.com/quick_start/pricing) pricing pages, read on 2026-12-23 and
2026-12-26. DeepSeek charges half as much outside peak hours. The Haiku price is for prompts of up
to 100,000 tokens.

**Claude Sonnet 5.6 is left out.** It is the judge, and a model that grades its own answers can
favor them.

**Access.** Reach the two Claude models through the `anthropic` profile. Reach DeepSeek
through its own API, with a new profile, instead of the OmniRoute gateway. Earlier runs through the
gateway recorded no price and no provider, so their cost cannot be reported.

## Cost estimate

These are planning estimates, not measurements. They assume 5,500 input and 500 output tokens per
case. The total of 6,000 is close to the average of 6,026 tokens in the six archived Week 3 runs;
the split between input and output is an assumption.

| Model | 50 cases |
|---|---|
| Claude Haiku 5.5 | $0.04 |
| DeepSeek V4 Pro, peak price | $0.46 |
| Claude Opus 5.6 | $1.60 |
| **Total** | **$2.10** |

All three models can spend output tokens on reasoning, so the real cost can be higher. The author
set a cap of $5 for the three models together. It is separate from the $5 cap of the judge in
ADR-010. The author still confirms the runs before the first call.

## What must exist before the runs

- **Reasoning in tool calls.** Both Claude models think by default, and the API requires those
  blocks back unchanged after a tool call. The adapter refuses such replies today. Opus 5.6 cannot
  turn thinking off ([guide](https://platform.claude.com/docs/en/models/opus-5-6/migration-guide)).
- **A spending guard for each model.** The guard has a price for Claude Sonnet 5.6 only, and it does
  not cover the DeepSeek adapter.
- **A task prompt that asks for a `rationale`.** The current prompt forbids extra keys (ADR-009).
  The prompt is the same for the three models and is frozen before the first run.
- **The routing rule.** The author writes it before seeing any result, as ADR-008 does for the
  selection rule.

## Consequences

- The three input prices span a factor of 40, so the table can show whether a higher price buys
  better results on these cases.
- Two of the three models come from the same company as the judge. Leaving out Sonnet does not
  remove a possible preference for that family. The blind human ratings are the check on it.
- One run per model does not measure how much the results vary between runs.
- The cases are small and synthetic. The result does not say which model is best on real
  repositories.

## Not chosen

- **Claude Sonnet 5.6:** it is the judge.
- **DeepSeek Flash:** its price is close to Haiku 5.5, so the table would have no middle.
- **`misaipower`:** the archived runs record only the name of the combo, not the model that answered
  or its price.
- **`local-qwen`:** it has no price per token, so it does not fit a cost comparison by price. It
  remains the option for code that must not leave the machine.
