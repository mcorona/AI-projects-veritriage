# ADR-001: A living curriculum with a durable core and a reviewed volatile layer

- **Status:** Accepted
- **Date:** 2026-12-15

## Context

The program runs for 20 weeks, and its graduates should still find it useful years later. Agentic AI
tooling does not hold still that long: protocols move to new foundations, frameworks are replaced,
and model families change every few weeks. A syllabus that names tools in every line is out of date
before it is finished. A syllabus that names none cannot be practiced.

## Decision

1. **Two layers.** Each phase states a *durable core* (principles such as least privilege, temporal
   logic, idempotency and evals as a merge gate) and an *exit test* that names no tool. Every tool
   lives in a separate *volatile layer*: the technology radar.
2. **One source of truth.** `curriculum/curriculum.yaml` holds both layers. `scripts/curriculum.py`
   generates `curriculum/README.md`, `curriculum/RADAR.md` and the progress table of the top-level
   README. A test fails if a generated file drifts from the YAML, so the documents cannot disagree.
3. **Every tool expires.** Each radar entry has `last_reviewed`, `review_by` and an https `source`.
   CI emits a warning for overdue entries without blocking unrelated work.
4. **A scheduled review.** `.github/workflows/curriculum-review.yml` runs in the first week of March,
   June, September and December and opens an issue listing the overdue entries.
5. **Replace, don't rewrite.** A superseded tool is replaced in the radar; the lab and its exit test
   stay. Moving a tool between rings needs a one-line reason in the YAML (`why`) and a changelog entry.
6. **Versioned program.** Each review bumps `program.version` (minor for tool changes, major for a
   change to a phase's durable core or exit test).

## Consequences

- The program can be updated in an hour per quarter, and the history of what changed and why is public.
- The radar's rings are judgments by one person, the author; the `source` link is there so a reader
  can check each one.
- A tool can be overdue for up to a quarter between reviews; the warning in CI makes that visible.

## Alternatives not chosen

- **A static syllabus with a yearly rewrite.** Cheaper to start, but it drifts silently for a year.
- **Tracking the tools in issues only.** Easy to open, easy to forget, and not tied to the documents.
