# The Phase 0 agent loop

One loop, no framework: it calls a model, runs the tools the model asks for, stops on a budget, and
writes every step to a JSONL trace. The design choice is recorded in
[ADR-003](../../../docs/adr/ADR-003-tool-call-protocol.md): tool calls use the provider's native
structured format, through the `openai_compat` adapter.

## Threat note

- **Assets:** the repository being reviewed (read-only), the gateway API key, the trace files, and the
  model budget (tokens and time).
- **Trust boundaries:**
  1. Repository content (files, names, search results) enters the model's context. It is untrusted.
  2. The model's reply, including its tool names and arguments, enters the loop. It is untrusted.
  3. The repository mount enters the sandbox. It is untrusted code and data.
  4. The gateway's HTTP reply enters the adapter. It is size-limited and parsed strictly.
  5. The API key enters the adapter from the environment. It is never logged or traced.
- **Actors:** anyone who can write a file in a scanned repository can try to steer the model (prompt
  injection). The model itself can be wrong or manipulated. The gateway is trusted only for its
  replies' shape; its reply is checked anyway.
- **Abuse cases:**
  1. A file tells the model to read a path outside the repository, or to run another program. The
     loop refuses any tool name outside the allow list, and every path is confined before use. The
     sandbox has no network and no host mounts beyond the repository.
  2. The model loops or runs up cost. The step and token budgets end the run. Tool output is clipped,
     so context does not grow without limit.
  3. The API key reaches a trace or an error message. Adapter errors name the status code only; the
     trace never receives the key.
- **Data classification:** the `misaipower` profile is `synthetic-only`. A run against it may read only
  the repository's own fixtures (`fixtures/`), and `profiles.resolve` refuses any other target before
  the first call.

## Structure

| File | Role |
|---|---|
| `loop.py` | `run_agent`: the loop, the budgets, the stop conditions, and the trace events |
| `../llm/client.py` | The types the loop depends on: messages, tool specs, replies, and `ModelError` |
| `../llm/openai_compat.py` | The one adapter in Phase 0: HTTP to an OpenAI-compatible endpoint |
| `../tools/__init__.py` | `Tool` and `ToolError`, the shapes every tool uses |
| `../tools/paths.py` | Confines a model-supplied path to the repository |
| `../tools/sandbox.py` | Runs one program through `sandbox/run.sh` with an argument list, never a shell |
| `../tools/repo.py` | The three tools: `read_file`, `search_code`, `run_command` |
| `../tools/schema.py` | Checks each argument object against its tool's schema |
| `../trace.py` | The trace recorder every phase reads |

## Budgets and stop conditions

- A **step** is one model call. The loop makes at most `max_steps` calls.
- The **token budget** is the sum of `total_tokens` the gateway reports. It is checked after each
  reply. A reply that takes the total over the budget ends the run before its tool calls run, and its
  text is not returned.
- A run ends with one of three outcomes, recorded in a `decision` event:
  - `finished`: the model replied without a tool call; its text is the answer.
  - `step_budget`: the model used every step and still asked for a tool. Its tool calls do not run,
    because no model call is left to read their results.
  - `token_budget`: the next reply would have exceeded the token budget.

A model error (HTTP failure, malformed reply) is not a stop condition. It propagates out of
`run_agent`, and the trace records the run with `outcome: error`.

## Tool results and the model

- A tool that fails returns a message that starts with `error:` and names the rule that failed. The run
  continues, so the model can correct the call.
- Tool output is clipped to 4,000 characters before the model and the trace see it. The clipped text
  says how many characters were removed.
- The system prompt tells the model that tool results are untrusted data. This is a mitigation for
  prompt injection, not a guarantee against it. Threat model entry ASI01 stays *planned*.

## Trace events

Each run writes: `run_start`, then for each step `model_call`, one `tool_call` and one `tool_result` per
requested tool, and finally `decision` and `run_end`. Steps are numbered contiguously
(`veritriage.trace.read_trace` checks this).

## Limitations

- The sandbox limits what a tool can reach, not what a repository can make the model say. A poisoned
  file can still steer the model toward a legitimate tool call.
- A timed-out sandbox run stops the `docker run` client. The container is started with `--rm`, but
  nothing stops it early. Container naming and cleanup arrive with Phase 1.
- Tool output is read fully into host memory before it is clipped. A large file can cost memory for a
  few seconds. Bounded reads arrive with Phase 1.
- The live smoke run needs the three `OMNIROUTE_*` and `MISAIPOWER_MODEL` variables in the shell. It
  passed once, on 2026-12-15: `finished`, 3 steps, 4,324 tokens, and the model found the planted
  authorization flaw in `get_document` with its line numbers. The trace is
  `traces/7b116b3e73c8417e81a4e508e4e25a92.jsonl` (gitignored, so the result is recorded here).

## Smoke run

```bash
set -a; . ./.env; set +a      # in your own shell; the variables are never printed
uv run python scripts/phase0_smoke.py
```

The script runs the loop against `fixtures/phase0-demo` through `misaipower`, with the sandbox for every
tool, and writes the trace to `traces/`, which `.gitignore` already excludes. Its budgets are the values written in the script, so change them
there, not here.
