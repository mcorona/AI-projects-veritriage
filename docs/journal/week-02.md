# Week 2 — Phase 1: the MCP server scans through the sandbox

- **Hours:** not reported
- **Model cost this week:** none recorded. `traces/` still holds only the two week-1 smoke runs on
  `misaipower`; no live model run happened this week.

## Done

- Recorded ADR-004, the MCP server design: the SDK's low-level `Server` over the high-level one,
  so `veritriage.tools.schema.check_arguments` stays the one validator for every tool call; and
  ADR-005, the sandbox image as the scanner host with rule sets vendored inside (#15). ADR-005 is
  Accepted; ADR-003 and ADR-004 are still Proposed.
- Put gitleaks and semgrep into the sandbox image (#15): pinned versions in the Dockerfile, the
  vendored semgrep rule set built by `sandbox/merge_rules.py`, and new self-checks in
  `tests/sandbox/` that `make sandbox-check` runs.
- Probed the real scanner commands inside the sandbox and pinned the verified argument lists and
  output shapes as the design input for the contract.
- Pinned the official MCP SDK at 2.3.0 after a supply-chain check, and taught `check_arguments`
  strict integers: `limit` now rejects `"7"`, `true`, and `7.0` (#16).
- Wrote the red contract for `run_gitleaks` and `run_semgrep` (`tests/mcp/test_server.py`, 44
  cases): the argument lists that reach the sandbox, the normalized findings, the `limit` cap,
  secrets and source lines never returned, every invalid argument refused before the sandbox, and
  failures that say what happened, why, and what to do next.
- The author implemented `build_server` step by step against the contract, one layer at a time:
  tool list, argument check, argv, parse, findings, errors. The 44 contract cases went red to
  green with the author driving each step.
- Killed the one mutation survivor with a boundary case: output at exactly the 2,000,000-character
  cap is accepted, one byte past is refused. The file holds 46 cases; the full suite stands at 156
  passing tests.
- Quality gates on the new code: crapper worst CRAP 7.0 at 100% coverage, dryer found no
  duplicates, mutator 16/16 killed.
- Security gates: semgrep (374 rules) reported no findings, gitleaks stayed clean on the staged
  change, osv-scanner found no known vulnerabilities in the 40 pinned packages, and the security
  review ended with 0 findings at confidence 8 or above.
- Opened PR #16, waited for all five CI checks, squash-merged it, and deleted the branch.

## Did not work, and why

- The security-review subagent fan-out could not run: six subagents in a row failed with gateway
  503s, because the `claude-sonnet-5-5` circuit breaker is open on the author's inference gateway.
  The same review ran inline with the same methodology and the same result instead. The fan-out
  can be retried when the gateway recovers; nothing was blocked by it.
- `gitleaks dir .` reports one finding in the local, gitignored `.env` (`OMNIROUTE_API_KEY`,
  line 34). It is a local-only false positive of the directory scan: the staged pre-commit gate
  passes and nothing is suppressed anywhere.

## Open question

Two tools answered ADR-004's contract, but the three that remain exercise the parts no one has
proved yet — osv-scanner's output shape, and the bounded in-memory finding cache behind
`read_finding`. When those land, does the author accept ADR-004 as written?
