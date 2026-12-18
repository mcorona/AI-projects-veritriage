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
- Probed osv-scanner 2.7.1 in the sandbox against a synthetic repository (2026-12-17) and pinned
  the argv, the exit codes, and the JSON shape. Exit 1 means findings, not failure; exit 128
  means no lockfile. A repository's own `osv-scanner.toml` and `.gitignore` can hide findings.
- Wrote the red contract for the last three tools (`0f7f42c`): `run_osv_scan`,
  `get_scan_capabilities`, and `read_finding` with its per-session finding cache. The author
  accepted three design choices: the latest scan replaces the cache, the detail holds only safe
  extra fields, and the capabilities are static.
- The author implemented the first two `run_osv_scan` steps with guidance: the argv and tool
  registration, then the accepted exit codes and the "no lockfile" hint. At the author's request,
  Claude built the rest and explained each change: the flattening of lockfiles, packages and
  advisory groups into findings; `get_scan_capabilities` from one catalog that also feeds
  `list_tools`; and `read_finding` with a cache that stores rebuilt safe fields only.
- Quality gates on `src/veritriage/mcp/server.py`, iterated to green: crapper (worst CRAP from
  28.2 to below 10 by splitting the OSV detail and dispatch functions), dryer (one 0.83 duplicate
  removed), and mutator (0 survivors after targeted tests).
- Security gates: semgrep, gitleaks on the staged change, and osv-scanner exited 0. The security
  review ran in two slices with 0 findings at confidence 8 or above. It caught one robustness
  regression, scan rows built outside the `try`, which is fixed and pinned by a test.
- Opened PR #18 and squash-merged it as `36df194` after all five CI checks passed. The full suite
  stands at 219 passing tests. The week 2 deliverable is done: an MCP server with five tools and
  unit tests.
- Accepted ADR-003 and ADR-004 on 2026-12-18 (#21, `7d7cf08`). ADR-004 gained Decision 3: the
  low-level SDK server, one cache per server instance, the latest scan replacing its scanner's
  cache, a failed scan leaving the cache unchanged, named detail fields only, static capabilities,
  and the Semgrep message caveat.
- Probed gitleaks 8.30.1, semgrep 1.189.0, and osv-scanner 2.7.1 in the sandbox for repository-
  controlled scanner configuration. Each probe ran the server's exact argv against temporary
  synthetic fixtures. Recorded ADR-006 (#22, `63578cd`): flags and a trusted gitleaks config
  neutralize every input except `.gitleaksignore` in the scanned directory, which is disclosed in
  `notes`; semgrep's size limit is disabled and the sandbox bounds the scan; three residual risks
  are named; unit and end-to-end contracts verify each control.
- Wrote the red contracts (`eacb522`, `d2e922e`): unit contract 16 failed and 217 passed; sandbox
  contract 11 failed and 3 passed. Built the implementation (`4847b24`) with the trusted
  `/opt/veritriage/gitleaks.toml`, the new scanner flags, `notes`, and the `lstat`-only
  `.gitleaksignore` disclosure. Added boundary tests for dangling links, targets below the ignore
  file, and inaccessible checks that fail closed.
- Quality gates on the final implementation: dryer no duplicates, crapper worst CRAP 10.0,
  mutator 68 killed and 0 survived with 2 pre-existing uncovered sites. Security gates: semgrep,
  gitleaks staged, and osv-scanner exit 0; two security-review slices found 0 high/medium issues.
- Opened PR #23 (`3dfb285`). Its first CI run failed the `sandbox` job on Linux because pytest's
  `tmp_path` is owner-only `0700` for the runner user while the image runs as UID 10001. Fixed with
  `open_to_sandbox()` in `3e1377b` (fixture directories 0755, files 0644). All five CI checks then
  passed: curriculum, lint, test, sec-gates, and sandbox.
- Marked the ADR-006 control Verified in the threat model with the sandbox CI evidence (#24,
  `b3d7cb3`). Merged Dependabot PR #2 (`0e53033`).

## Did not work, and why

- The security-review subagent fan-out could not run: six subagents in a row failed with gateway
  503s, because the `claude-sonnet-5-5` circuit breaker is open on the author's inference gateway.
  The same review ran inline with the same methodology and the same result instead. The fan-out
  can be retried when the gateway recovers; nothing was blocked by it.
- `gitleaks dir .` reports one finding in the local, gitignored `.env` (`OMNIROUTE_API_KEY`,
  line 34). It is a local-only false positive of the directory scan: the staged pre-commit gate
  passes and nothing is suppressed anywhere.

- On 2026-12-17, the auto-mode safety classifier that approves Claude's commands was unavailable
  for long stretches. Many test and gate runs were blocked, so the author ran them by hand. One
  red-first run, for the malformed-record test, could not be executed; its failure mode was
  confirmed by reading the code instead.
- Fill-in-the-blank coaching cost several rounds:
  - A `...` placeholder in an example was pasted literally and emptied the gitleaks branch.
  - Some edits were never saved.
  - `!=` was compared against a tuple where `not in` was meant, so every scan would have failed.
  The existing contract caught each slip. Lessons: check `git diff` when a test does not change,
  and give complete examples. The author now asks for whole changes with explanations.
- Claude's own refactors needed avoidable reruns: lines over the length limit, two formatting
  fixes, a dead variable, and three crapper rounds. Lesson: verify by inspection before running
  anything.
- The output cap is a real limit for osv-scanner. It prints 24 to 38 KB of JSON per vulnerable
  package, so a lockfile with roughly 50 to 80 vulnerable packages is refused as too large.
- The three scanner probe subagents failed three times with the gateway's `claude-sonnet-5-5`
  circuit-breaker 503. Switching to forks on the session model let all three probes finish. The
  fallback is now recorded as a global rule.
- The first PR #23 CI sandbox run failed on Linux for fixture permissions, not scanner behavior:
  the container's UID 10001 could not enter pytest's owner-only `tmp_path`. macOS Docker Desktop
  masked it locally. `open_to_sandbox()` fixed the fixture mode and the next run passed.
- Dependabot PR #3 (`uv_build` range) remains open; the rebase request did not update it.

## Open question

Week 3's lab is "The agent remembers earlier findings in the same repository", with tokens and
hits with and without memory as the deliverable. What memory boundary and context budget should the
lab use, while keeping `misaipower` on synthetic data only?
