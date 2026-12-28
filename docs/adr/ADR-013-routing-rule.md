# ADR-013: Start with a cheap model and check it against the scanners

- **Status:** Accepted by the author on 2026-12-27, before any of the four models has run. The author
  chose the priority and the route; Claude drafted the details, and the author approved them.
- **Date:** 2026-12-27
- **Related:** [ADR-002](ADR-002-preregistered-targets.md),
  [ADR-008](ADR-008-evaluation-gate.md), [ADR-011](ADR-011-week-5-models.md)

## Context

The [Week 5 lab](../../curriculum/curriculum.yaml) must produce a routing rule: which model
VeriTriage uses, and when. The rule is written before any of the four models of ADR-011 has run, so
the results cannot shape it.

The author named the error that matters most: VeriTriage misses a real vulnerability and says that
everything is fine. That leaves the code open to attack while its owner believes it is safe. A false
alarm costs time, but it hides nothing.

The Phase 1 recall target does not prevent that error. The benchmark has 38 planted vulnerabilities,
and a model that misses 7 of them still reaches 0.80.

One kind of miss can be found without a label or another model. The scanners' reports are in the
trace, so a program can compare them with the model's answer.

## Decision

### The route

1. The **starter**, one of the three cheap models, reviews the repository.
2. A program checks the starter's run. If the check passes, the answer is accepted.
3. If the check fails, Claude Opus 5.6 reviews the repository from the beginning, and the program
   checks that run too. If it passes, the answer of Opus is accepted.
4. If the second check also fails, the result is **needs human review**. It is never reported as
   clean.

### The check

The check uses only the run itself, never a label. It passes when all of these are true:

- The run finished, and its answer is a valid JSON array.
- Each of the three scanners completed a scan of the whole repository. A real run has no label that
  says which scanner matters, so none can be skipped. When osv-scanner reports that there is no
  lockfile, it has nothing to read and its scan counts as complete.
- The findings in the answer are exactly the findings that the scanners showed during the run, also in
  a partial scan. An omitted finding fails the check, and so does an invented one.

### What VeriTriage may say

An accepted answer with no findings is reported as "the scanners reported no findings". VeriTriage
does not say that the code is safe.

### How the starter is chosen

Each of the four models runs the 50 cases once. The route is then computed for each cheap model from
those stored runs, with no extra call: each case takes the starter's answer, or the answer of Opus
when the check fails. Compare the three routes in this order, and stop at the first difference:

1. The fewest missed vulnerabilities. A planted vulnerability is missed when the accepted answer
   earns no credit for it under ADR-008 D1. One in a case that needs human review is not missed,
   and it is not detected either.
2. The fewest cases that need human review.
3. The lowest total cost: every call of the starter, plus the calls of Opus for the cases it
   received.
4. The first profile name in alphabetical order.

Then compare the winner with Opus alone, under the same check and the same order. If Opus alone wins,
VeriTriage uses Opus for everything.

A model without a confirmed price uses the highest price listed in ADR-011, and the table marks its
cost as an estimate.

## Consequences

- The most expensive model is paid only for the cases that the cheap one did not complete correctly.
- The published table shows each model alone, each route, and the number of cases sent to Opus and to
  human review.
- ADR-008 D3 does not change. It still selects one model for the Phase 1 targets. A route combines
  two models, so its result is never used to meet those targets.
- The check is `route_check` in `src/veritriage/routing.py`. The code that calls the two models in
  order is not written yet.
- The task prompt of Week 5 must ask for the three scans. A model that is not told to run them would
  fail the check on every case.

## Result

On 2026-12-28 the rule chose **Claude Haiku 5.5, then Claude Opus 5.6**, from one run of each model
on the 50 cases. The tables, the raw runs, and what they do not show are in
[`evals/archive/week5-models/`](../../evals/archive/week5-models/README.md). The rule did not change
after the runs.

## Limits

- **The check does not find what the scanners miss.** If no scanner reports a vulnerability, both
  models can pass the check without it.
- **The check does not judge the scanners.** A false alarm from a scanner passes too.
- **A long report always ends in human review.** The trace keeps 4,000 characters of each result, so a
  longer report is not complete. A scan with many findings reaches that limit, and Opus is paid
  before the case is sent to a person.
- **The scanned repository can force human review.** A `.gitleaksignore` file at its root makes the
  gitleaks scan incomplete. That is the safe side, but it costs a call to Opus.
- The check compares only the fields that identify a finding. Any other text in an answer, such as a
  `rationale`, is unverified.
- Listing the findings is a task that a program could do alone. The check says nothing about the
  quality of a `rationale`; the judge of ADR-010 covers that part.
- Each model runs once. A small difference between two routes can be chance, so the rule chooses a
  starter but does not prove that it is better.

## Not chosen

- **One model for everything, the one that detects the most.** It is simpler. But it can cost the
  price of Opus on every case for a difference of one case, and nothing notices when that model omits
  a finding.
- **The cheapest model that meets the targets.** It accepts up to 7 missed vulnerabilities, which is
  the error that the author wants to avoid most.
- **Every case through two models.** It pays twice even when the first answer is complete.
