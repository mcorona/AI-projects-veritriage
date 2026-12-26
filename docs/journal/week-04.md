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
- Implemented the deterministic evaluation gate `scripts/week4_eval.py` for
  [ADR-008](../adr/ADR-008-evaluation-gate.md): each of the 50 frozen cases runs through the real
  agent loop, MCP scan tools, and sandbox with a scripted client that reports only scan-envelope
  identities, never reads a label, and exits 0 only on `PASS` (`FAIL` and `INVALID` exit 1).
  Added 25 tests in `tests/evals/test_week4_eval.py`, including negative tests for malformed and
  failed tool results, a missing required tool, malformed manifests and labels, and symlinked
  labels or case directories.
- Wired the gate into `make evals` and a sixth CI job, `evals`, with pinned action SHAs, read-only
  permissions, and no secrets. Gates on the final tree: `make lint`, `make test` (787 passed, 68
  deselected), and `make curriculum-check` exited 0; crapper worst CRAP 7.0 on
  `scripts/week4_eval.py` with every function at 100% coverage; dryer found no duplicate
  candidates; mutator killed 36 of 36 mutants with 0 survived and 0 uncovered; semgrep (374 rules)
  found 0 findings; osv-scanner found no issues; the security review reported no high or medium
  findings; gitleaks was clean on staged and git-history scans.
- Ran the real gate with the local sandbox image: `profile=scripted outcome=PASS recall=1
  false_alarm=0 credited=38 planted=38 clean_reported=0 clean_total=15 extra=0 repeated=0`.
- Squash-merged [PR #36](https://github.com/mcorona/AI-projects-veritriage/pull/36) as `746be14`
  after all six checks passed on `07789bd`: `curriculum`, `lint`, `test`, `sec-gates`, `evals`,
  and `sandbox`. The post-merge CI run on `746be14`
  ([51189128241](https://github.com/mcorona/AI-projects-veritriage/actions/runs/51189128241))
  also passed all six jobs. No live model calls were made for the gate; no model cost was
  incurred.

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
- The first quality pass on `scripts/week4_eval.py` found `load_benchmark` at CRAP 10.0,
  `load_modules` at 85.7% coverage (the `sys.path.insert(0, root)` line was never exercised), and
  one surviving mutant (`0 -> 1` in that insert). Splitting the loader into `_read_json`,
  `_case_label`, and `_load_labels` and adding a test that removes the checkout root from
  `sys.path` brought the worst CRAP to 7.0 and the mutator to 36 of 36 killed.
- `gitleaks dir . --redact` reported 16 matches in local, gitignored state only: `.env` (1) and
  `.veritriage/memory/pair-*` (15). No repository file matched; the staged gate and git-history
  scan were clean.
- Merge protection is not yet demonstrated. The `VeritriageRule` ruleset on `main` (id 29649112)
  currently enforces only branch `creation`, with no `required_status_checks` or `pull_request`
  rule, so `evals` passes as a check but does not yet block a merge. ADR-008's phase exit
  evidence (a deliberate failing-tool pull request, the failing check and SHA, the effective rule,
  and the passing check and SHA after restoration) remains for the author.

### Open question

How should the runner and trace keep complete scan evidence for envelopes longer than the
4,000-character tool-output clip: record a digest, store the full envelope, or raise the clip?

## December 23, 2026

### Done

- Extended the `VeritriageRule` ruleset on `main` (id 29649112), which until today enforced only
  `creation`. It now also blocks deletion and force pushes, requires a pull request with 0
  approvals, and requires six status checks from GitHub Actions: `lint`, `test`, `curriculum`,
  `sandbox`, `evals`, and `sec-gates`. It has no bypass actors.
- Collected the phase exit evidence that [ADR-008](../adr/ADR-008-evaluation-gate.md) asks for in
  [PR #38](https://github.com/mcorona/AI-projects-veritriage/pull/38), closed without merging. The
  regression stopped the MCP server from offering `run_semgrep`, which 19 of the 50 cases require.

  | Commit | `evals` | Merge state | CI run |
  |---|---|---|---|
  | `7699d2c`, tool disabled | Failed: `outcome=INVALID reasons=19`, all `required tool not offered` | `BLOCKED` | [51419633274](https://github.com/mcorona/AI-projects-veritriage/actions/runs/51419633274) |
  | `b10cf49`, tool restored | Passed: `outcome=PASS recall=1 false_alarm=0` | `CLEAN` | [51420769327](https://github.com/mcorona/AI-projects-veritriage/actions/runs/51420769327) |

- The effective rule that prevents the merge is `required_status_checks`, which lists `evals`. The
  merge state was read from the GitHub API; no merge was attempted.
- Accepted [ADR-009](../adr/ADR-009-rationale-for-judge.md): each finding may carry a short
  `rationale`, deterministic grading ignores it, and the judge cannot override deterministic
  outcomes. Wrote `evals/judge/rubric.md` with the 0/1/2 scale, anchors from `w4-001` and
  `w4-030`, and the calibration fields to freeze before validation.
- Accepted [ADR-010](../adr/ADR-010-paid-judge.md): the paid judge is the `anthropic` profile
  with `claude-sonnet-5-6`, split 24 calibration and 26 held-out cases by family, with a 50-call
  first pass estimated at $0.75 at published prices and a $5 cap. No paid call has run; the
  author supplies the blind human reference ratings.
- Implemented the Anthropic Messages API adapter in `src/veritriage/llm/anthropic.py` and the
  shared bounded HTTP transport in `src/veritriage/llm/transport.py`; refactored
  `openai_compat.py` to reuse it and added `tests/llm/test_anthropic.py`.
- Gates on the final PR #40 tree: `make lint`, `make test` (815 passed, 68 deselected), and
  `make curriculum-check` exited 0; the new LLM files are at 100% coverage with worst CRAP 9.0;
  dryer found no duplicate candidates; mutator killed 42 of 42 mutants with 0 survived and 0
  uncovered; semgrep found 0 findings; osv-scanner found no issues; the staged gitleaks scan was
  clean; the security review found no high or medium findings.
- Opened [PR #40](https://github.com/mcorona/AI-projects-veritriage/pull/40) with the judge
  rubric, ADR-009, ADR-010, and the Anthropic adapter. No live model calls were made; no model
  cost was incurred.
- Merged [PR #40](https://github.com/mcorona/AI-projects-veritriage/pull/40) as `dcdd236` and
  [PR #39](https://github.com/mcorona/AI-projects-veritriage/pull/39) as `f681e1f`; local `main`
  was fast-forwarded to `f681e1f`. Local gates on `main` passed: `make lint`, `make test` (815
  passed, 68 deselected), and `make curriculum-check`.
- The post-merge CI run on `f681e1f` (run 51432193672) had `lint`, `test`, `curriculum`,
  `sec-gates`, and `evals` pass. `sandbox` failed twice: attempt 1 failed in `sandbox-build` with
  `429 Too Many Requests` from `public.ecr.aws`; attempt 2 passed `sandbox-build` and
  `sandbox-check`, then failed one of 68 `test-sandbox` tests (`w4-040`) because `run_osv_scan`
  hit the 20-second `SandboxRunner` timeout.

### Did not work, and why

- `evals` was not the only failing check on `7699d2c`. `test` also failed, because 13 unit tests
  detect the missing tool. The evidence shows that `evals` fails and is required, not that it is
  the only check that catches this regression.
- `sandbox` failed on `7699d2c` for an unrelated reason: `public.ecr.aws` answered
  `429 Too Many Requests` when the job pulled the base image. It passed on `b10cf49`. Now that
  `sandbox` and `evals` are required, a registry limit can block a healthy pull request until the
  job is run again.
- At the author's request, Claude Code applied the ruleset change and wrote the one-line
  regression. The author has not yet reproduced the exit test alone.
- The ruleset sets 0 approvals because the author is the only code owner and cannot approve their
  own pull requests. It enforces green checks, not a second reviewer.
- The cost estimate for the paid judge assumes 5,000 input and 500 output tokens per call. It is
  a planning estimate, not a measurement; actual usage will be recorded from the API responses.
- `gitleaks dir` still reports the 16 known local matches in `.env` and `.veritriage/memory`;
  the staged scan was clean.
- The sandbox rerun did not go green: `test-sandbox` failed on clean-code case `w4-040` because
  `run_osv_scan` returned `the sandboxed command timed out; try a narrower path` instead of
  `no lockfile`. The other 67 sandbox tests passed. The 20-second `SandboxRunner` timeout is
  unrelated to the repository change.

### Open question

How should CI get the sandbox base image and handle the 20-second sandbox timeout so that a
required `sandbox` check does not fail on transient infrastructure: cache or mirror the image,
raise the timeout, or accept rerunning the job?

What agreement metric and acceptance criterion should be frozen before validating the judge, and
how should the author record the blind human reference ratings for the 24 calibration and 26
held-out cases?

## December 24, 2026

### Done

- Fixed the Anthropic adapter in
  [PR #42](https://github.com/mcorona/AI-projects-veritriage/pull/42). It omits the sampling
  parameters that API version 2026-10-21 rejects, skips thinking blocks, refuses unfinished
  replies, and reports input and output tokens separately. It was checked against the official
  documentation, not against the live API.
- Corrected the judge protocol in
  [PR #43](https://github.com/mcorona/AI-projects-veritriage/pull/43). Calibration uses 10 cases
  and validation uses 22, with no shared pattern family. The author chose the acceptance criterion:
  exact agreement of at least 0.80, and a judge score below 2 on at least 75% of the items the
  author rates 0 or 1. The template for the frozen record is in
  [`evals/judge/calibration.md`](../../evals/judge/calibration.md).
- Raised the sandbox timeout from 20 to 60 seconds in
  [PR #44](https://github.com/mcorona/AI-projects-veritriage/pull/44) and amended
  [ADR-006](../adr/ADR-006-trusted-scanner-configuration.md). A timeout now also removes the
  container, and the runner logs how long each scanner takes.
- Added osv-scanner to the CI security gates in
  [PR #45](https://github.com/mcorona/AI-projects-veritriage/pull/45), with a hook that runs
  Semgrep on each file Claude Code edits. A gitleaks pre-commit hook was installed on the author's
  machine.
- Merged these four pull requests after their six required checks passed. No model was called by the
  project; no model cost was incurred.
- The author ran the phase exit test in
  [PR #47](https://github.com/mcorona/AI-projects-veritriage/pull/47), closed without merging. The
  author stopped the MCP server from offering `run_semgrep`, predicted all six check results
  correctly, restored the tool, and closed the pull request.

  | Commit | `evals` | Merge state | CI run |
  |---|---|---|---|
  | `f87b766`, tool disabled | Failed: `outcome=INVALID reasons=19`, all `required tool not offered` | `BLOCKED` | [51654069624](https://github.com/mcorona/AI-projects-veritriage/actions/runs/51654069624) |
  | `3d3ae89`, tool restored | Passed: `outcome=PASS recall=1 false_alarm=0` | `CLEAN` | [51667849023](https://github.com/mcorona/AI-projects-veritriage/actions/runs/51667849023) |

- `test` and `sandbox` also detected the regression, with 13 and 2 failed tests. For `sandbox` this
  is new evidence: on December 23 that job failed before its tests ran.

### Did not work, and why

- The adapter merged on December 23 could not have worked with Claude Sonnet 5.6. Its tests passed
  because the fake API followed the same wrong assumptions as the code. No paid call had run.
- The judge split accepted on December 23 broke ADR-008 D5. The `mixed` cases in calibration reuse
  patterns from held-out families, and the rubric used a held-out case as an anchor. Nothing had
  been rated, so the correction invalidates no result.
- The December 23 entry treats the sandbox timeout as a single event. It had already happened on
  `main` on December 22, in run
  [51174009655](https://github.com/mcorona/AI-projects-veritriage/actions/runs/51174009655), for
  `w4-029` and `w4-030`. The cause is still not known.
- `evals` failed once on PR #45 with `failed required scan` for `w4-030`, `w4-031`, and `w4-035`,
  in run [51646812416](https://github.com/mcorona/AI-projects-veritriage/actions/runs/51646812416).
  The three cases scan npm lockfiles, and that run still had the 20-second limit. The timeout is
  the likely cause, but the log does not name it.
- Killing `sandbox/run.sh` left its container running. This was reproduced by hand before the fix.
- The exit test was guided. The author made the edit and ran every step, but Claude Code supplied
  the line to change and the commands. The author has not yet done it without help.
- On `3d3ae89`, `sandbox` first failed because `public.ecr.aws` answered `Data limit exceeded`. The
  job passed when it was run again, with no code change.
- The auto-mode safety classifier was unavailable for part of the session and delayed the sandbox
  and CI changes.

### Open question

Should the sandbox base image move to GitHub Packages under the same digest? `public.ecr.aws`
answered `Data limit exceeded` in two CI runs on December 23 and in one on December 24. A copy would
avoid that limit, but publishing it needs the author's approval and a new ADR.

## December 26, 2026

### Done

- Added a spending guard for paid calls in
  [PR #49](https://github.com/mcorona/AI-projects-veritriage/pull/49). It records the most a call
  can cost before sending it, and refuses the call if that amount could pass the cap. Claude Code
  built it at the author's request.
- The author chose four models for the Week 5 comparison: Qwen4 35B A3B, Claude Haiku 5.5, DeepSeek
  Flash, and Claude Opus 5.6. [ADR-011](../adr/ADR-011-week-5-models.md) first recorded three models
  in [PR #50](https://github.com/mcorona/AI-projects-veritriage/pull/50) and then these four in
  [PR #51](https://github.com/mcorona/AI-projects-veritriage/pull/51). No result existed when the
  list changed.
- Prepared the adapters and the guard for those models in
  [PR #52](https://github.com/mcorona/AI-projects-veritriage/pull/52). The agent loop now sends each
  provider's reasoning back unchanged and keeps it out of the trace. The project's Anthropic key has
  its own variable, `VERITRIAGE_ANTHROPIC_API_KEY`, because Claude Code reads `ANTHROPIC_API_KEY`.
- Added the first [judge prompt](../../evals/judge/prompt.md) in
  [PR #53](https://github.com/mcorona/AI-projects-veritriage/pull/53). Claude Code wrote the draft;
  the author reviewed it and kept its strict rule, which gives a 0 for one false or invented claim.
- Moved the sandbox base image to a public copy in GitHub Packages, under the same digest, in
  [PR #54](https://github.com/mcorona/AI-projects-veritriage/pull/54) and
  [ADR-012](../adr/ADR-012-sandbox-base-copy.md). This answers the open question of December 24.
- Merged these six pull requests after their six required checks passed. The project called no model
  and incurred no model cost.

### Did not work, and why

- The first version of the spending guard could pass its cap through threads, a forked process, a
  replaced ledger, or repeated calls after a bill above the estimate. An independent review found
  these cases before the merge, and each fix has a test that failed first.
- An independent review of PR #52 found two problems on the DeepSeek path: a malformed key could
  appear in an exception, and the price did not depend on the address that received the call. Both
  were fixed before the merge. The fixes did not get a second independent review.
- The adapters are still tested only with scripted replies. No real API has accepted their requests.
- `evals` failed three times in a row on PR #52, in run
  [52007840831](https://github.com/mcorona/AI-projects-veritriage/actions/runs/52007840831), because
  `public.ecr.aws` answered `Data limit exceeded`. The fourth attempt passed with no code change.
  The `evals` job on `main` then failed for the same reason at `3d7395a`, in run
  [52013317400](https://github.com/mcorona/AI-projects-veritriage/actions/runs/52013317400), before
  PR #54 was merged.
- `make evals` fails on the author's Mac with `failed required scan` for `w4-030`, `w4-031`,
  `w4-032`, `w4-035`, `w4-049`, and `w4-050`. The previous image and the image built from the copy
  fail in the same six cases. A separate scan of a small npm lockfile was killed for lack of memory
  at the sandbox's 512 MB limit, and it finished at 2 GB. The same evaluation passes in CI.
- The guard refuses Qwen, because its exact name and price on the OmniRoute gateway are not known.

### Open question

Is the sandbox's 512 MB memory limit too low for the npm vulnerability database? It is on the
author's Mac. CI passes, but its margin has not been measured, and some earlier `failed required
scan` results in CI were also npm cases. Raising the limit changes an isolation control, so it needs
a measurement and an ADR first.
