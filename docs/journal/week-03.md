# Week 3 — Phase 1: the agent remembers earlier findings in the same repository

- **Hours:** not reported
- **Model cost this week:** no USD price is recorded for `misaipower`; the six archived runs total
  36,158 tokens (17,239 without memory and 18,919 with memory), from `decision.payload.tokens` in
  `evals/archive/<run-id>/`.

## Done

- Recorded ADR-007 (#26, `d2568c3`) before implementation: typed, bounded, per-repository memory
  stored outside the scanned tree, with a 24-hour TTL, caps of 200 entries, 262,144 bytes, and
  1,800 characters per entry, recall of at most 20 entries and 2,000 characters, a read-only
  `recall_findings` tool as the only model access, fail-closed reads of an invalid store, and the
  frozen measurement protocol with its preregistered hypothesis.
- Built `src/veritriage/agent/memory.py`: the host records validated scanner findings from ADR-004
  envelopes, the model never writes memory, and each run sees a snapshot taken at start. Contract
  in `tests/agent/test_memory.py` (63 cases). Quality gates: crapper worst CRAP 8.0 at 100% line
  coverage, dryer found no duplicates, mutator 105/105 killed.
- Built `src/veritriage/agent/mcp_tools.py`, the MCP-to-loop adapter: one MCP client session per
  pair, the five scan tools exposed as loop tools, and only successful scan envelopes delivered to
  the recorder. Contract in `tests/agent/test_mcp_tools.py` (12 cases); crapper worst CRAP 4.0,
  dryer no duplicates, mutator 6/6 killed.
- Added finding-key evidence to the loop: `Tool.evidence` maps a successful scan or recall output
  to canonical keys, and `tool_result.payload.evidence` records them from the unclipped output.
  `tests/agent/test_loop.py` gained two cases; crapper worst CRAP 5.0, mutator 19/19 killed.
- Wrote the deterministic hit grader `evals/graders/memory_hits.py`: strict JSON array parsing,
  structural match on canonical identity fields after normalizing path, integer line, and sorted
  advisories, first-match classification into verified, memory_only, or unsupported, extra or
  differing items counted as false positives, and the token recount from the trace. Contract in
  `tests/evals/test_memory_hits.py` (26 cases); crapper worst CRAP 8.0, mutator 39/39 killed.
- Froze the labels in `evals/cases/week3-memory/expected.json` (five findings and one clean
  control) and versioned the fixture generator `scripts/week3_fixture.py` (14 cases in
  `tests/test_week3_fixture.py`; crapper worst CRAP 6.0, mutator 23/23 killed). Its digest is
  checked against the labels before every run.
- Wrote the measurement driver `scripts/week3_memory.py`: three pairs, each running
  `without_memory` then `with_memory` from a fresh memory state, with a budget of 12 steps and
  60,000 tokens, the real scanners through `sandbox/run.sh`, and raw artifacts under
  `evals/archive/<run-id>/`. Contract in `tests/test_week3_memory.py` (19 cases); crapper worst
  CRAP 7.0, mutator 36/36 killed.
- Gates on the final tree: `make lint`, `make test` (373 passed, 15 deselected), and
  `make curriculum-check` exited 0; semgrep (374 rules, 107 files) reported 0 findings; gitleaks
  was clean on the git history and on every pending path; osv-scanner found no issues in the 40
  packages; the security review reported no high-confidence findings.
- Ran the live measurement on 2026-12-20 after the author's confirmation (`misaipower`,
  `synthetic_target=True`, six runs, none excluded, every answer valid, 0 false positives). The
  preregistered hypothesis was not met. Totals: `without_memory` used 17,239 tokens and reported
  15 hits (verified 15, memory_only 0, unsupported 0); `with_memory` used 18,919 tokens and
  reported 15 hits (verified 15, memory_only 0, unsupported 0). Recomputing tokens and grades from
  the six traces matched every manifest, and `gitleaks dir evals/archive --redact --verbose`
  exited 0 with no leaks.
- Opened PR #27 (`20329f9`): all five CI checks passed (`curriculum`, `lint`, `test`,
  `sec-gates`, `sandbox`) and it was squash-merged; the implementation, the archived runs, and the
  journal are on `main`.
- Marked the bounded memory control Verified in `docs/threat-model.md` (#28, `b85fe2e`), after
  the `test` CI job passed on PR #27; the Phase 3 ASI06 attack suite remains the separate
  verification named in ADR-007.

| Pair | Condition | Run ID | Steps | Tokens | Hits (verified/memory_only/unsupported) |
|---|---|---|---|---|---|
| 1 | without_memory | `4476029c3c0448eba6f5602ae552938a` | 3 | 6,081 | 5 (5/0/0) |
| 1 | with_memory | `2b15052d91d44365a6002b7a1c09114e` | 3 | 6,187 | 5 (5/0/0) |
| 2 | without_memory | `1d06a67a24b44b159f38c6fa3b1f64b9` | 4 | 7,686 | 5 (5/0/0) |
| 2 | with_memory | `adf1aca4ab66471fb9cac23fdee97444` | 3 | 6,332 | 5 (5/0/0) |
| 3 | without_memory | `35be94fee296435cb1206f42c8a48d36` | 2 | 3,472 | 5 (5/0/0) |
| 3 | with_memory | `7ee7df7673464f5ab27f10b41f2053e4` | 3 | 6,400 | 5 (5/0/0) |

## Did not work, and why

- The preregistered hypothesis was not met, and the negative result is published as recorded. In
  all three `with_memory` runs the model called `recall_findings` first and received all five
  recorded findings (all five keys appear as evidence of that call), then still ran
  `run_semgrep`, `run_gitleaks`, and `run_osv_scan` and answered from the scans. All 15
  with-memory hits are verified and none is memory_only: the prompt asks for every finding "that
  the scanners report", and the model re-verified instead of trusting memory. Reading memory added
  a model round and a tool call without replacing any scan. Only pair 2 met the comparison per
  pair (6,332 against 7,686 tokens); pairs 1 and 3 used more with memory. In the without-memory
  runs, the spread came from `read_finding` calls: two in pair 1, three in pair 2, and none in
  pair 3. The driver judged the hypothesis on totals across complete pairs; ADR-007 does not name
  that statistic, and both readings give not met.
- The six manifests record `commit: d2568c3` with `dirty: true`, because the measurement ran
  before this implementation was committed.
- Two general-purpose subagents, for the adapter and the grader, failed with gateway HTTP 503
  responses from an open circuit breaker; retrying the grader failed again, and forks on the
  session model completed both, as in week 2.
- Loading `evals/graders/memory_hits.py` by path failed with an `AttributeError` on the `Grade`
  dataclass until the module was registered in `sys.modules` before execution; fixed in the
  driver's and the tests' loader.
- Auto mode declined to load the local environment file for the live run because reading it is
  denied; the author loaded the variables in their own shell and ran the driver.
- A stale, gitignored `coverage/lcov.info` from December 15 overrode fresh coverage data in
  crapper and made two executed lines in `src/veritriage/agent/loop.py` look uncovered; removing
  the artifact and rerunning showed both covered.

## Open question

Week 4's lab is "Evals with deterministic graders and a calibrated LLM judge", with evals in CI
and a threshold that blocks the merge as deliverable. With one negative memory result in the
archive, what failure threshold should block a merge in CI, and when does a deterministic rule
stop being enough and an LLM judge has to be calibrated against human labels?
