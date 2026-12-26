# ADR-011: Compare four models in Week 5

- **Status:** Accepted by the author on 2026-12-26 and revised the same day, with a $5 spending cap
  for these runs. No model has been called.
- **Date:** 2026-12-26
- **Related:** [ADR-002](ADR-002-preregistered-targets.md),
  [ADR-008](ADR-008-evaluation-gate.md), [ADR-009](ADR-009-rationale-for-judge.md),
  [ADR-010](ADR-010-paid-judge.md)

## Context

The [Week 5 lab](../../curriculum/curriculum.yaml) runs the same 50 cases with three models of
different cost. It must produce a cost-quality table and a routing rule. Every eval in the program
uses at least one United States model and one Chinese open-weight model (`config/models.yaml`). The
same runs collect the rationales that the judge of ADR-010 will score.

The first version of this record chose Claude Haiku 5.5, DeepSeek V4 Pro, and Claude Opus 5.6. The
author then replaced V4 Pro with DeepSeek Flash and added Qwen4 35B A3B. No run had started.

## Decision

| Model | Origin | USD per million tokens, input / output | Reached through |
|---|---|---|---|
| Qwen4 35B A3B | China | $0.02 / $0.15 to $0.12 / $0.72, by provider | The author's OmniRoute gateway |
| Claude Haiku 5.5 (`claude-haiku-5-5`) | United States | $0.10 / $0.50 | Anthropic API |
| DeepSeek Flash (`deepseek-flash`) | China | $0.30 / $1.20 at peak hours | DeepSeek API |
| Claude Opus 5.6 (`claude-opus-5-6`) | United States | $4 / $20 | Anthropic API |

The prices come from the pages of [Anthropic](https://platform.claude.com/docs/en/about-claude/pricing),
[DeepSeek](https://api-docs.deepseek.com/quick_start/pricing), and
[OpenRouter](https://openrouter.ai/qwen/qwen4-35b-a3b), read on 2026-12-23 and 2026-12-26. DeepSeek
charges half as much outside peak hours. The Haiku price is for prompts of up to 100,000 tokens. The
OpenRouter prices are a reference: the gateway may use another provider.

**Qwen is requested by its own name.** The `misAIPower` combo can route a call to several models, so
a result from the combo cannot be credited to one of them. The run asks the gateway for Qwen4 35B
A3B directly, or for a combo that holds only that model, and records the model name in each reply.

**Claude Sonnet 5.6 is left out.** It is the judge, and a model that grades its own answers can
favor them.

## Cost estimate

These are planning estimates, not measurements. They assume 5,500 input and 500 output tokens per
case. The total of 6,000 is close to the average of 6,026 tokens in the six archived Week 3 runs;
the split between input and output is an assumption.

| Model | 50 cases |
|---|---|
| Qwen4 35B A3B, highest listed price | $0.05 |
| Claude Haiku 5.5 | $0.04 |
| DeepSeek Flash, peak price | $0.11 |
| Claude Opus 5.6 | $1.60 |
| **Total** | **$1.80** |

Models that reason spend more output tokens, so the real cost can be higher. The author set a cap of
$5 for the four models together. It is separate from the $5 cap of the judge in ADR-010. The author
still confirms the runs before the first call.

## What must exist before the runs

- **Reasoning in tool calls.** The Anthropic API requires the thinking blocks of
  [Opus 5.6](https://platform.claude.com/docs/en/models/opus-5-6/migration-guide) back unchanged
  after a tool call, and [DeepSeek](https://api-docs.deepseek.com/guides/thinking_mode) requires its
  `reasoning_content` back. The adapters do neither today.
- **A spending guard for each model.** The guard has a price for Claude Sonnet 5.6 only, and it does
  not cover the OpenAI-compatible adapter.
- **The name and price of Qwen on the gateway.** Neither has been read from OmniRoute yet. Without a
  confirmed price, the table reports the cost of Qwen as an estimate.
- **A task prompt that asks for a `rationale`.** The current prompt forbids extra keys (ADR-009).
  The prompt is the same for the four models and is frozen before the first run.
- **The routing rule.** The author writes it before seeing any result, as ADR-008 does for the
  selection rule.

## Consequences

- Three of the models are cheap and one is expensive. There is no model in the middle, so the
  routing rule decides mostly when Opus 5.6 is worth its price.
- Two of the four models come from the same company as the judge. Leaving out Sonnet does not
  remove a possible preference for that family. The blind human ratings are the check on it.
- One run per model does not measure how much the results vary between runs.
- The cases are small and synthetic. The result does not say which model is best on real
  repositories.
- The license of the DeepSeek and Qwen weights was not checked for these exact versions.

## Not chosen

- **Claude Sonnet 5.6:** it is the judge.
- **DeepSeek V4 Pro:** the author replaced it with DeepSeek Flash.
- **The `misAIPower` combo as a whole:** the archived runs record only the name of the combo, not
  the model that answered or its price.
- **`local-qwen`:** it has no price per token, so it does not fit a cost comparison by price. It
  remains the option for code that must not leave the machine.
