# ADR-011: Compare four models in Week 5

- **Status:** Accepted by the author on 2026-12-26 and revised the same day, with a $5 spending cap
  for these runs. Amended on 2026-12-27: Qwen runs on the author's machine. The four models
  ran on 2026-12-28, and the paid ones cost $1.40 together
  ([results](../../evals/archive/week5-models/README.md)).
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
| Qwen4 35B A3B (`lm-studio/qwen/qwen4-35b-a3b`) | China | $0.12 / $0.72 as a reference; nothing is billed | LM Studio on the author's machine, through the OmniRoute gateway |
| Claude Haiku 5.5 (`claude-haiku-5-5`) | United States | $0.10 / $0.50 | Anthropic API |
| DeepSeek Flash (`deepseek-flash`) | China | $0.30 / $1.20 at peak hours | DeepSeek API |
| Claude Opus 5.6 (`claude-opus-5-6`) | United States | $4 / $20 | Anthropic API |

The prices come from the pages of [Anthropic](https://platform.claude.com/docs/en/about-claude/pricing),
[DeepSeek](https://api-docs.deepseek.com/quick_start/pricing), and
[OpenRouter](https://openrouter.ai/qwen/qwen4-35b-a3b), read on 2026-12-23 and 2026-12-26. DeepSeek
charges half as much outside peak hours. The Haiku price is for prompts of up to 100,000 tokens. The
OpenRouter prices for Qwen go from $0.02 / $0.15 to $0.12 / $0.72, by provider.

**Qwen runs on the author's machine.** On 2026-12-27 the gateway showed that the Qwen4 35B A3B of the
`misAIPower` combo is a local model. LM Studio serves it with 4-bit quantization, and no provider
bills for it. A cost of $0 would hide the hardware and the electricity, and it would win every tie on
cost in [ADR-013](ADR-013-routing-rule.md). The table therefore uses the highest listed price as a
reference, marks it as an estimate, and states that the real spending was zero.

**Qwen is requested by its own name.** The `misAIPower` combo tries its models in order, and Qwen is
the last of four. A result from the combo cannot be credited to one model. The run asks the gateway
for `lm-studio/qwen/qwen4-35b-a3b` and records the model name in each reply.

**Claude Sonnet 5.6 is left out.** It is the judge, and a model that grades its own answers can
favor them.

## Cost estimate

These are planning estimates, not measurements. They assume 5,500 input and 500 output tokens per
case. The total of 6,000 is close to the average of 6,026 tokens in the six archived Week 3 runs;
the split between input and output is an assumption.

| Model | 50 cases |
|---|---|
| Qwen4 35B A3B, reference price, not billed | $0.05 |
| Claude Haiku 5.5 | $0.04 |
| DeepSeek Flash, peak price | $0.11 |
| Claude Opus 5.6 | $1.60 |
| **Total** | **$1.80** |

Models that reason spend more output tokens, so the real cost can be higher. The author set a cap of
$5 for the four models together. It is separate from the $5 cap of the judge in ADR-010. The author
still confirms the runs before the first call.

## What must exist before the runs

Done by 2026-12-27:

- **Reasoning in tool calls.** The Anthropic API requires the thinking blocks of
  [Opus 5.6](https://platform.claude.com/docs/en/models/opus-5-6/migration-guide) back unchanged
  after a tool call, and [DeepSeek](https://api-docs.deepseek.com/guides/thinking_mode) requires its
  `reasoning_content` back. Both adapters return them; only scripted replies have tested it.
- **A spending guard for each paid model.** It covers Haiku, Opus, DeepSeek Flash, and the judge.
- **The name of Qwen on the gateway**, recorded above.
- **The routing rule**, in [ADR-013](ADR-013-routing-rule.md).

Done on 2026-12-28:

- **A task prompt that asks for a `rationale`**, in
  [`evals/prompts/week5-task.md`](../../evals/prompts/week5-task.md). Claude drafted it and the
  author approved it. It is the same for the four models and it is frozen when the first one runs.
- **The runner**, in `scripts/week5_compare.py`. It stores the settings of each run and refuses to
  compare models that ran under different ones.

The settings are the same for the four models: at most 12 steps and 120,000 tokens for each case,
at most 8,192 output tokens for each call with reasoning included, and the default effort of each
provider. A reply that the model cuts short counts against that model. A failure of the network, the
provider, or the sandbox does not: the case runs again, and its cost includes the failed attempt.

## Consequences

- Three of the models are cheap and one is expensive. There is no model in the middle, so the
  routing rule decides mostly when Opus 5.6 is worth its price.
- Two of the four models come from the same company as the judge. Leaving out Sonnet does not
  remove a possible preference for that family. The blind human ratings are the check on it.
- The result for Qwen describes a 4-bit local copy. A hosted version can answer differently, and the
  latency depends on the author's machine, so it is not comparable with the other three.
- One run per model does not measure how much the results vary between runs.
- The cases are small and synthetic. The result does not say which model is best on real
  repositories.
- The license of the DeepSeek and Qwen weights was not checked for these exact versions.

## Not chosen

- **Claude Sonnet 5.6:** it is the judge.
- **DeepSeek V4 Pro:** the author replaced it with DeepSeek Flash.
- **The `misAIPower` combo as a whole:** the archived runs record only the name of the combo, not
  the model that answered or its price.
- **The `local-qwen` profile:** it reads its model from the environment, so a run could measure
  another one. It remains the option for code that must not leave the machine.
- **Qwen from a hosted provider:** the author chose the model already in the combo.
