# Phase 0: Lab setup and an agent from scratch

- **Weeks:** 1-1
- **Release:** v0.1.0
- **Exit test:** Rewrite the agent loop without a framework and without references in one session —
  **met** (the author's report, 2026-12-15)

## What was built

VeriTriage can now run a single agent over a repository: a loop that calls the model, parses its
structured tool calls, checks them against an allow list and a schema, runs them through a hardened
Docker sandbox, and writes every step as redacted JSONL. The three tools (`read_file`,
`search_code`, `run_command`) are enough to read a codebase, search it, and run two fixed commands.
A live smoke run on the `misaipower` profile scanned the two-file synthetic demo repository and
found its planted IDOR in 3 steps and 4,324 tokens.

## Targets and results

Generated from the stored runs. Every target comes from ADR-002 and was fixed before the run.

| Target | Target value | Measured | |
|---|---|---|---|
| The agent loop passes its 36 test cases (`make test`) | 36 | 36 of 36 (73 collected: 37 pre-existing + 36 Phase 0) | met |

## What I learned

- Structured tool calls work end to end over an OpenAI-compatible endpoint: the live `misaipower`
  run made valid calls for all three tools and ended `finished`
  (`traces/7b116b3e73c8417e81a4e508e4e25a92.jsonl`).
- A schema checker must treat an absent optional constraint as absent: the first live run crashed
  on `KeyError: 'maxLength'` because `run_command`'s `program` declares only `enum`, and every
  test used a schema with both fields.
- Budgets make failures diagnosable: the crashed run still closed a complete trace (3,714 tokens,
  error outcome), so the bug was visible in stored data alone.

## Limitations

- The smoke run is a single run on one profile over a two-file synthetic repository; it is a
  wiring check, not a measurement.
- The exit test result is the author's self-report; the 36 tests cover the loop's documented
  boundaries, not fuzzing.
- Model cost in USD is not recorded: traces store token counts, not prices.

## Radar changes

- None moved rings. The Phase 0 tools (Claude Code CLI, the sec-mode gates) were already `adopt`
  at publication, and their use in this phase is the first evidence they earned it.
