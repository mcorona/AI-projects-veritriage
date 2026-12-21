# ADR-008: Separate regression checks from model evaluation

- **Status:** Proposed
- **Date:** 2026-12-21

## Context

The [Week 4 lab](../../curriculum/curriculum.yaml) calls for evaluations that can block a merge.
A correct guess can count as a hit under [ADR-007](ADR-007-agent-memory.md) without a current scan.
An empty answer can also hide a missing scanner. Neither demonstrates that the tool chain works.

## Proposed decision

### Offline pilot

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

### Measured evaluation

Before any model sees the 50-case set, have people review and freeze its cases, expected identities,
clean controls, and profile selection rule under the [evaluation rules](../../evals/README.md).
Version corrections rather than editing measured cases. Keep the [ADR-002](ADR-002-preregistered-targets.md)
targets unchanged. For the same profile on the same complete run, propose these denominators:

- **Recall ≥ 0.80:** divide distinct planted findings reported with current scan evidence by all
  planted findings. Count each expected identity once per case. Freeze any mapping from alternative
  scanner identities to the same planted vulnerability before measuring.
- **False alarm rate ≤ 0.10:** divide clean control cases with any reported finding by all clean
  control cases. Report extra findings on positive cases separately.

Reject a missing denominator, missing or duplicate case, invalid answer, unfinished run, or missing
required scan evidence. Report the failure rather than dropping cases or treating them as clean.
Archive the inputs, answers, traces, and grading records needed to reproduce each published result.

Use deterministic rules for identities and counts. Reserve an LLM judge for subjective questions
such as whether a rationale explains the evidence. Define a rubric, calibrate against human labels,
and report agreement on held-out labels before relying on it. A judge cannot override a failed scan.

### Phase exit evidence

A passing test that expects a refusal is not proof of merge protection. For the phase exit test,
the author must demonstrate that disabling a required tool makes the actual evaluation check fail
on a pull request and that the protected branch blocks the merge. Record the failing check, the
blocking rule, and the passing check after restoration. Do not merge the regression.
