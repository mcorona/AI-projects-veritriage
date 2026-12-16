# Week 1 — Phase 0: lab setup and an agent from scratch

- **Hours:** not reported
- **Model cost this week:** 8,038 tokens across the two live smoke runs on `misaipower`
  (3,714 in `traces/29e187630da94e4fa4226ed7db2acd79.jsonl`, the run that crashed, and 4,324 in
  `traces/7b116b3e73c8417e81a4e508e4e25a92.jsonl`, the run that passed). USD is not recorded,
  because traces store token counts, not prices.

## Done

- Published program v1.0.0: living curriculum, assurance case, threat model, trace recorder, CI (#1).
- Set up the Phase 0 environment: verified Docker sandbox, model profiles, CLAUDE.md, phase
  folders (#4).
- Added the `misaipower` and `bedrock-claude` profiles, the daily Claude Code commands, and the AWS
  radar entries (#6). `misaipower` is the development default; it may only see synthetic fixtures.
- Moved Phase 0 to in progress (#7).
- Drafted ADR-003: provider-native tool calls recommended (option A); status left Proposed for the
  author (#8).
- Built Phase 0 (#10): the agent loop, the three sandboxed tools (`read_file`, `search_code`,
  `run_command`), the standard-library OpenAI-compatible adapter, and the smoke script with its
  synthetic demo repository. The suite grew from 37 to 73 tests; the 36 Phase 0 tests all pass.
  The live smoke run on `misaipower` passed: `finished`, 3 steps, 4,324 tokens, and the model
  found the planted IDOR in the fixture.
- Confirmed and froze the ADR-002 Phase 0 target at "36 test cases".
- Marked the Phase 0 controls verified in the threat model (#11).
- Passed the Phase 0 exit test (the author's report): the loop was rewritten in one session,
  without a framework and without references, against the existing tests.
- Shipped Phase 0 (PR #13): the phase note, the curriculum flip to Phase 1, and the v0.1.0
  release, with a new test that pins the two version strings together.
- Tagged and released v0.1.0, and announced the program on LinkedIn.

## Did not work, and why

- The first live smoke run crashed with `KeyError: 'maxLength'` in the schema check:
  `run_command`'s `program` property declares only `enum`, and the repo tests missed it because
  their schema declared both fields. Fixed test-first with the crashed run's exact call, and the
  change is fully mutation-killed.
- PR #9 was closed automatically when PR #8's base branch was deleted after the merge; GitHub
  cannot reopen a pull request whose base branch is gone. Recovered with a new pull request from
  the same head branch.
- PR #10 conflicted with main: PR #8's squash had added the same ADR files that the branch carried
  as supersets. Resolved by merging origin/main and keeping the branch's versions.
- The first `gh pr merge` attempts printed nothing and merged nothing; the pull requests had in
  fact merged and local main was stale. Lesson: verify state with `gh pr view` and
  `git fetch --prune` instead of trusting merge output.
- The new VeritriageRule ruleset on main blocked PR #13's merge twice: first a required-review
  rule that no one could satisfy, because the author cannot approve their own pull request, then
  a bare "restrict updates" rule. The author fixed the ruleset in the GitHub settings, and the
  merge went through. Lesson: read the effective branch rules before diagnosing a refused merge.
- Left unfixed on purpose: `load_profiles` at CRAP 14.0 and four pre-existing mutation survivors in
  `trace.py`, kept as a small author exercise.

## Open question

ADR-003 is still Proposed. The phase shipped with provider-native tool calls and the live smoke
run passed, so the decision is ripe: does the author accept option A and record it?
