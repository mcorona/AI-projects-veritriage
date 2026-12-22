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

## December 22, 2026

### Done

- Accepted [ADR-008](../adr/ADR-008-evaluation-gate.md) in
  [PR #32](https://github.com/mcorona/AI-projects-veritriage/pull/32) (`8ecd031`).
- Froze the 50-case Week 4 benchmark (38 planted vulnerabilities and 15 clean controls) with its
  manifest and labels, and squash-merged [PR #33](https://github.com/mcorona/AI-projects-veritriage/pull/33)
  as `993e1b3` after `curriculum`, `lint`, `test`, `sandbox`, and `sec-gates` passed in CI.
- Implemented the deterministic grader in `evals/graders/benchmark.py`: `grade_case`,
  `grade_profile`, and `select_profile` for ADR-008 decisions D1 to D3, with 155 contract tests in
  `tests/evals/test_benchmark.py`. Extracted the shared strict answer parser to
  `src/veritriage/grading.py` (`a70e941`) and rejected lone surrogates in finding keys (`f81c1bf`).
- Hardened the grader against malformed and ambiguous inputs (`9be7b00`): non-text answers and
  `NaN`/`Infinity` literals are invalid answers; label identities are checked for exact canonical
  fields and no repetitions; only offered scan tools supply evidence; a label map that is not a
  mapping returns `INVALID_LABEL`.
- Gates on the final tree: `make lint`, `make test` (762 passed, 68 deselected), and
  `make curriculum-check` exited 0; crapper worst CRAP 8.0 on `evals/graders/benchmark.py` and 4.0
  on `src/veritriage/grading.py`, both at high coverage; dryer found no duplicate candidates;
  mutator killed 140 of 140 mutants with 0 survived and 0 uncovered.
- Opened [PR #34](https://github.com/mcorona/AI-projects-veritriage/pull/34). After #33 was
  squash-merged, retargeted #34 to `main`, merged `origin/main` into `phase1-w4-grader`
  (`92b49de`), and pushed. On `92b49de` all five CI checks passed: `curriculum`, `lint`, `test`,
  `sec-gates`, and `sandbox`. No live model calls were made; no model cost was incurred.

### Did not work, and why

- The auto-mode safety classifier (`claude-sonnet-5`) was repeatedly unavailable and blocked
  write and execution commands, including `make` gates, `gh pr edit`, `Write`, and `Monitor`. The
  author ran the blocked local gates and description edits manually; results were confirmed from
  the `.metrics/` artifacts, `pytest --collect-only`, and the mutator summary.
- After squash-merging PR #33, PR #34 still listed every #33 file as changed because the squash
  commit is not an ancestor of the branch. Merging `origin/main` into `phase1-w4-grader`
  (`92b49de`) reduced the diff to the grader files.
- The first CRAP row posted to the PR description showed a combined `crapper` command over two
  files that had not been run; it was replaced with two rows for the exact commands executed.
- Residual limitation from the semantic review remains open: the agent loop clips recorded tool
  output at 4,000 characters while `evidence` is computed from the full output, so a scan envelope
  longer than the clip is graded `INCOMPLETE_SCAN`. It fails closed and never produces a false
  `PASS`, and the pilot envelopes for the frozen cases stay under the clip.

### Open question

How should the runner and trace keep complete scan evidence for envelopes longer than the
4,000-character tool-output clip: record a digest, store the full envelope, or raise the clip?
