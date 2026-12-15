# ADR-003: How the model's tool calls reach the agent loop

- **Status:** Proposed. The author records the decision in this file before the Phase 0 loop is
  implemented. This draft sets out the options and what each one costs; it does not choose.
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

Not recorded yet. The author chooses an option, answers the questions above, and gives the reasons
and the options not chosen.

## Consequences

To be written with the decision. Until then, the loop, the model-client interface and the first tool
wait on this decision.
