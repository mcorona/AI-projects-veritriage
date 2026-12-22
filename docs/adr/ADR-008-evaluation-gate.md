# ADR-008: Separate regression checks from model evaluation

- **Status:** Accepted
- **Proposed:** 2026-12-21
- **Accepted:** 2026-12-22

## Context

The [Week 4 lab](../../curriculum/curriculum.yaml) calls for evaluations that can block a merge.
A correct guess can count as a hit under [ADR-007](ADR-007-agent-memory.md) without a current scan.
An empty answer can also hide a missing scanner. Neither demonstrates that the tool chain works.

## Offline pilot

Use the [frozen Week 3 case](../../evals/cases/week3-memory/expected.json) without changing its
labels. Verify the fixture digest. Run `run_semgrep` separately on `app.py` and `clean.py` through
the agent loop, MCP server, and sandbox. Script the client instead of calling a live model. Keep
labels outside the scanned tree. These are file-level checks on one fixture, not independent cases
in the measured set.

Require both checks to pass. For each run:

- Require a finished decision and a successful `tool_result` linked by call ID to `run_semgrep`
  for the intended path. Check the response scanner and path. Require `total` and `returned` to
  match the full findings count. A missing tool, failed scan, or incomplete report fails the check.
- Require a valid JSON array and exact agreement between current scan evidence, the answer, and
  the expected Semgrep identities for that file. Reject duplicates, extras, and unverified hits.
  For `clean.py`, require an empty report and `[]`. Silence is not a clean scan.

This adds sandbox runtime but avoids paying for a model on each pull request. A scripted client
cannot measure a model's ability to choose tools or interpret results.

## Measured evaluation

These decisions govern the [50-case lab](../../curriculum/curriculum.yaml), not the historical
Week 3 scores. Acceptance records the protocol, not its implementation or a passing result.

### D1. Count planted vulnerabilities, not scanner alerts

The unit of recall is `(case_id, vulnerability_id)`. Each planted vulnerability has a nonempty
`accepted_findings` list of canonical scanner identities as defined in
[ADR-007](ADR-007-agent-memory.md). Reject duplicate IDs or an identity assigned to multiple
vulnerabilities within a case. A clean control has no planted vulnerabilities.

Credit a vulnerability once if the answer reports an accepted identity and a successful scan of
that case in the same run supplies evidence for that **same identity**. A guess or a recalled
finding alone earns no credit. Other verified identities for that vulnerability corroborate it;
they are not extra hits or false alarms. Report exact repetitions separately without extra credit.
Never infer equivalence from a shared file and line alone.

For example, the [Week 3 labels](../../evals/cases/week3-memory/expected.json) include Semgrep
and Gitleaks alerts for the same synthetic token in `config.py`. A benchmark case that groups
those identities under one planted secret can earn one hit, regardless of how many rules match.

### D2. Distinguish a missed finding from an invalid evaluation

Freeze the required tools and scan targets for each case. Verify that the client was offered each
required tool and that its trace links the request to a successful, complete result for the right
scanner and path. Check call IDs and report counts as in the pilot. An empty evidence list from a
successful empty scan is not a missing scan.

| Profile run | Meaning | Gate |
|---|---|---|
| `PASS` | The run is valid and meets both D3 targets. | Pass |
| `FAIL` | The run is valid but misses at least one target. | Block |
| `INVALID` | The run cannot support a score. | Block and report the reason |

A missing, duplicate, or unexpected case, an ambiguous label map, a zero denominator, an invalid
answer, an unfinished run, or a missing, failed, or incomplete required scan invalidates the
profile run. Never drop the affected case or score it as clean. A complete scan that misses a
planted vulnerability is different: the unverified vulnerability counts as a false negative.
Report invalid runs separately, without a passing score or a reduced denominator.

### D3. Select the best profile under the false alarm limit

Use the [ADR-002 targets](ADR-002-preregistered-targets.md) on the same complete run of each
profile. Compare unrounded rates:

- **Recall ≥ 0.80:** divide credited `(case_id, vulnerability_id)` pairs by all planted pairs.
- **False alarm rate ≤ 0.10:** divide clean control cases with any reported finding by all clean
  control cases. Even an unsupported alert counts. Multiple alerts on a clean case count once.
  Report extra findings on positive cases separately.

Publish each profile's outcome. A profile with an invalid run is not eligible for selection.
Among valid runs at or below the false alarm limit, choose the highest recall, then the lowest
false alarm rate, then the lexicographically smallest stable profile ID. Neither cost nor latency
breaks a tie. If no profile qualifies or the winner misses the recall target, the objective is
not met. Never combine metrics from different profiles.

### D4. Keep the answer key outside the agent's reach

Before any evaluated model sees a case, have people review and freeze the fixtures, digests,
labels, equivalences, clean controls, required scans, candidate profiles, and selection rule.
Under the [evaluation rules](../../evals/README.md), corrections require a new recorded version.

Verify the fixture digest before each run. Use an isolated temporary root per case, mount only
that synthetic tree read-only through `sandbox/run.sh`, and start a fresh MCP session per
execution `(profile, case)`. Disable memory or use fresh empty state for each execution, as the
frozen protocol specifies. Keep labels, equivalence maps, grading manifests, prior answers, and
human scores out of the mount, agent tools, and model context. Require negative tests for access
to the answer key and for cross-case state leakage. Archive the versioned inputs, answers,
redacted traces, and grading records separately so published results can be reproduced.

### D5. Calibrate a judge only for subjective judgments

Use deterministic rules for identity, evidence, counts, and gate outcomes. A judge may assess
whether a rationale explains the evidence, but cannot override a deterministic result. Give the
judge the rubric, the answer, and relevant evidence, never the human score.

Collect human reference ratings. Split calibration and held-out validation data by case family so
related variants cannot cross the split. Before validation, freeze the rubric, judge model,
prompt, parameters, agreement metric, and acceptance criterion. Report held-out agreement and
disagreements. Until the judge meets the criterion, use human review for subjective judgments.

## Phase exit evidence

A passing test that expects a refusal is not proof of merge protection. For the phase exit test,
the author must demonstrate that disabling a required tool makes the actual evaluation check fail
on a pull request and that the protected branch blocks the merge. Record the failing check and
commit SHA, the effective rule on `main` that prevents the merge, and the passing check and commit
SHA after restoration. Do not merge the regression.
