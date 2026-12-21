# Week 4 — Phase 1: evaluation gates and judge calibration

## December 21, 2026

### Done

- Proposed [ADR-008](../adr/ADR-008-evaluation-gate.md). It separates a repeatable scanner
  regression check from the model evaluation and the protected-branch exit test. It does not
  change the targets in [ADR-002](../adr/ADR-002-preregistered-targets.md).
- Added an [offline pilot](../../tests/evals/test_week4_pilot.py) using `app.py` and `clean.py`
  from the [frozen Week 3 fixture](../../evals/cases/week3-memory/expected.json). These files
  share a repository. They do not count as independent cases in the Week 4 set.
- Used a scripted client, the real agent loop, and the MCP adapter. The pilot runs Semgrep through
  `sandbox/run.sh` and checks the requested path, scan status, report completeness, trace evidence,
  and answer against the frozen labels. It makes no live model calls and measures no model cost.
- Restored `run_semgrep` after the local fault injection. Both file checks passed. The negative
  tests keep the tool unavailable and show that a guessed finding and an empty array cannot stand
  in for a scan. Reproduce both paths with
  `uv run python -B -m pytest -q -m 'sandbox or not sandbox' tests/evals/test_week4_pilot.py`.
- Squash-merged [PR #30](https://github.com/mcorona/AI-projects-veritriage/pull/30) as `44e85c7`
  after `curriculum`, `lint`, `test`, `sandbox`, and `sec-gates` passed in
  [CI](https://github.com/mcorona/AI-projects-veritriage/actions/runs/50879584665).
  ADR-008 remains a proposal.

### Did not work, and why

- Removing `run_semgrep` from the tools offered by the test made both file checks fail with
  `required scan failed`. A label match alone can be unsupported. On a clean file, even a valid
  empty array cannot distinguish a successful scan from an unavailable scanner. The pilot checks
  the trace before accepting either answer.
- Running the repository-wide Semgrep check alongside sandbox tests exposed a race. Semgrep
  correctly flagged the temporary positive in `fixtures/week3-9if5zzlx/app.py` while a test had
  the fixture open. The same check found no issues after the tests removed the temporary fixture.
  Run the checks in that order without excluding the fixture directory.
- The local missing-tool test does not prove that a protected branch blocks a merge. The full
  [50-case lab](../../curriculum/curriculum.yaml), human review of the labels, judge calibration,
  and the author's CI regression demonstration are still ahead.

### Open question

How should the author count a single planted vulnerability that multiple scanners detect, and
which scanner identities should count as equivalent before the case set is frozen?
