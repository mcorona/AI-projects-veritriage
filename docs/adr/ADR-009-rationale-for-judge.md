# ADR-009: Ask for a short rationale in the answer, judged only for subjective qualities

- **Status:** Accepted. The author chose option A (a rationale in the answer) on 2026-12-23.
  The rubric, judge calibration, and collection of explanations from model runs are pending.
- **Proposed:** 2026-12-23
- **Accepted:** 2026-12-23

## Context

The Week 4 lab and the README promise a calibrated LLM judge for subjective judgments, and
[ADR-008](ADR-008-evaluation-gate.md) D5 limits that judge to whether a rationale explains the
evidence. Today the agent has no rationale to assess. The benchmark prompt
(`scripts/week4_eval.py`) asks for one strict JSON array and "no other keys": each finding carries
only scanner fields. [ADR-007](ADR-007-agent-memory.md) fixes those fields as the finding identity,
and the deterministic grader (`evals/graders/benchmark.py`) compares identities with
`src/veritriage/grading.py`.

No real model has run the 50 frozen cases yet, so the answer shape can still change without
making a recorded measurement incomparable. The fixtures and labels of `week4-benchmark-v1` are
frozen and do not change.

## Decision

Each finding reported in the answer JSON array may carry a short field named `rationale`, a
plain-string explanation of why the finding is real for that evidence. The agent is asked to write
one to three sentences and may leave it out when there is nothing to explain. The key stays
`rationale` in every finding; scanner identities and the grading rules do not change.

- **Identity is unchanged.** The canonical identity of a finding is still its ADR-007 fields. A
  `rationale` is evidence for the judge, never part of the key that credits a vulnerability,
  reports a false alarm, or matches an accepted identity.
- **The deterministic grader ignores it.** `parse_answer` and `item_key` are not modified.
  Malformed values in the field do not change deterministic outcomes. A broken JSON array remains
  `INVALID_ANSWER`, whether or not a rationale caused the breakage.
- **The judge may not overrule a deterministic result.** A rationale cannot add or remove a
  credited finding or change recall or false alarms. The judge assesses only whether the
  rationale explains the cited evidence for a finding already reported.
- **The judge gets no answer key.** Its inputs are the rubric, the answer, and relevant evidence,
  never the human reference rating or labels.

## Consequences

- Recall and false alarm rates stay reproducible from the answer's identities alone.
- A real model can still earn credit for a rationale that contradicts its evidence unless the judge
  flags it; until a calibrated judge exists, these are reviewed by a person.
- A model may omit `rationale` or write a thin one; that affects the subjective review, not recall.
- Explanations are collected in the Week 5 model runs, so the same runs feed the judge calibration
  and the cost-quality table without paying twice.
- A rationale can contain prompt-injection text; it is untrusted data for the judge but can never
  override deterministic grading.

## Not chosen

- A separate model call that explains each finding (option B): it doubles the calls and the cost,
  and its failures are harder to separate from answer-format failures.
- Deferring the judge to Phase 2 (option C): the Week 4 deliverable names a calibrated judge.

## Follow-up

The rubric, judge model, prompt, agreement metric, acceptance criterion, and split by case family
are frozen before validation, as ADR-008 D5 requires.
