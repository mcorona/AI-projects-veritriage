# ADR-003: How the model's tool calls reach the agent loop

- **Status:** Accepted by the author on 2026-12-18, without changes. It was proposed on 2026-12-15
  to be confirmed before the Phase 0 loop merged; the acceptance was recorded later than that, and
  the merged loop already follows the decision below.
- **Date:** 2026-12-15

## Context

The Phase 0 loop calls a model, reads the tool calls the model asks for, runs the tools in the
sandbox, and writes each step to a trace (`src/veritriage/trace.py`). The model's output is untrusted
input: it decides which tool runs and with which arguments.

The three profile kinds in `config/models.yaml` (`openai_compat`, `anthropic` and `bedrock_converse`)
use different request and response shapes. Whichever option is chosen, the provider SDKs stay in
`src/veritriage/llm/`, so the loop depends on one small interface.

## Options

### A. Provider-native tool calling

The loop sends the tool schemas through each profile's own mechanism and reads the structured
tool-call fields the provider returns.

- **Gain:** the arguments arrive already structured, so the loop has less parsing to do and fewer
  defects of its own to test.
- **Cost:** one adapter per profile kind in `src/veritriage/llm/`. The `openai_compat` adapter works
  only when the gateway and the model support tool calls, and the Qwen model served by LM Studio may
  not. Validation of the arguments is partly the provider's job, so the loop must still check them.

### B. Text protocol parsed by the loop

The model writes each tool call as text in a fixed format, for example one JSON object per turn. The
loop parses the text and validates it before anything runs.

- **Gain:** one code path for every profile, including models without native tool calling. The raw
  text in the trace shows exactly what the model produced.
- **Cost:** the parser is ours to write and test, and it sits on a trust boundary. Malformed output
  must return to the model as an actionable error, not as a crash. The prompt spends tokens on the
  format instructions.

### C. Native where available, text as the fallback

The loop uses option A for the profiles that support it and option B for the rest.

- **Gain:** the best mechanism for each profile.
- **Cost:** two code paths to test, and the trace must record which path produced each call.

## Questions the decision must answer

1. Which option does Phase 0 use: A, B or C? Does the choice apply to every profile?
2. Which profile does the first run use? `misaipower` is `synthetic-only`, so a run against it may
   read only the repository's fixtures.
3. What are the step budget and the token budget, and where is each one set? No default is proposed
   here. A budget is configuration the author chooses; it is not a measured result.
4. What does the model see when a tool call fails? The error should name the tool, the argument and
   the rule that failed, so the model can correct the call.
5. Which trace events does each step write? `veritriage.trace` already defines `model_call`,
   `tool_call`, `tool_result`, `decision` and `run_end`.

Whichever option is chosen, the loop checks each tool name against an allow list and validates the
arguments before any tool runs. The model's output is never passed to a shell or to a tool unchecked.

## Decision

Recommended, for the author to verify: **option A, provider-native tool calling, through one adapter
for the `openai_compat` profile kind.**

Reasons:

- The Phase 0 profile, `misaipower`, is `openai_compat`, so one adapter
  serves every Phase 0 run.
- The provider returns each tool call as structured fields, so the loop parses less text and needs
  fewer parser tests. Option B would make the loop's own parser a trust boundary from the first lab.
- The Phase 2 profiles (`anthropic`, `bedrock_converse`) also take tool schemas. Their adapters can
  be added later against the same types without changing the loop.

Answers to the questions above:

1. Option A for `openai_compat` only. The `anthropic` and `bedrock_converse` adapters are not built in
   Phase 0, and option C is not built. A profile that returns no tool calls fails with an error that
   names the profile. If that happens, this ADR is reopened.
2. The first live run uses `misaipower` on `fixtures/phase0-demo`, which is synthetic.
3. The step budget counts model calls. The token budget is the sum of the `total_tokens` the gateway
   reports for each reply. The budgets are passed in explicitly, and no default is written into the
   code. The values for the smoke run are the author's to set.
4. A failed tool call returns to the model as a tool message that starts with `error:` and names the
   rule that failed: an unknown tool, arguments that are not a JSON object, an argument that is not a
   string or is too long, or a path outside the repository.
5. Each step writes `model_call`, `tool_call`, `tool_result` and `decision` events, and the trace
   recorder writes `run_start` and `run_end` around them. These are the kinds `veritriage.trace`
   already defines.

Options not chosen:

- **B, a parsed text protocol:** the loop would parse free text before any tool runs. That makes the
  parser the first security-sensitive component the lab must get right, for models that do not need it.
- **C, native with a text fallback:** two code paths to test before any profile needs the fallback.

## Consequences

- One adapter, with the standard library's HTTP client and no new dependency. The tests use a scripted
  client and a local server, so they make no network call to a paid provider.
- The live run depends on `misaipower` supporting tool calls. The first smoke run, on 2026-12-15,
  passed: the model made structured calls for all three tools, the loop ran them through the
  sandbox, and the run ended `finished` after 3 steps and 4,324 tokens. The trace is
  `traces/7b116b3e73c8417e81a4e508e4e25a92.jsonl` (gitignored). Whether this ADR holds is still the
  author's decision to record.
- Phase 2 adds the other adapters against the same types in `src/veritriage/llm/client.py`.
