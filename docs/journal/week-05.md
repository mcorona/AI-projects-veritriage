# Week 5 — Phase 1: observability, cost, and model routing

## December 27, 2026

### Done

- The author chose the routing rule before any of the four models ran:
  [ADR-013](../adr/ADR-013-routing-rule.md), in
  [PR #56](https://github.com/mcorona/AI-projects-veritriage/pull/56). For the author, the worst
  error is to miss a real vulnerability and say that everything is fine. A cheap model reviews the
  code first, a program checks its answer against the scanners, and Claude Opus 5.6 takes the cases
  that fail. A second failure needs human review. Claude Code drafted the details and the author
  approved them.
- Fixed the exact Qwen model in
  [PR #57](https://github.com/mcorona/AI-projects-veritriage/pull/57). The Qwen4 35B A3B of the
  `misAIPower` combo is a 4-bit copy that LM Studio serves on the author's machine. Nothing is
  billed, so the cost table will use a reference price and mark it as an estimate.
- Wrote the check that the rule needs, `route_check`, in
  [PR #58](https://github.com/mcorona/AI-projects-veritriage/pull/58). Claude Code built it at the
  author's request.
- The project called no model and incurred no model cost.

### Did not work, and why

- The combo cannot stand for Qwen in the comparison. Its five most recent calls on the gateway show
  Claude Opus 5.6 four times and Qwen never. The profile now asks for Qwen by its own name.
- The first version of `route_check` had two serious defects. It refused every repository without a
  lockfile, which is the case for 35 of the 50 benchmark cases. It also accepted an empty answer when
  only a partial scan had shown a finding. An independent review found both. The first tests used
  traces written by hand, so they repeated the assumptions of the code. The fix adds a test that runs
  the 50 cases through the real agent loop and server, with simulated scanner output.
- ADR-013 said that "every required scan" must run without saying which ones. A real run has no label
  that answers it. The record now requires the three scanners on the whole repository.

- On December 26, `make evals` failed on the author's Mac. osv-scanner needs about 570 MB to read the
  npm database, and the sandbox allows 512 MB, so the scan depends on the free swap of the host.
  Today the same image passed `make evals`, with swap available. The image now sets
  `GOMEMLIMIT=400MiB`, which keeps the scan below the limit without raising it. A new test runs the
  scan without swap: it failed on the previous image and passes on the new one. The measurements are
  in [ADR-006](../adr/ADR-006-trusted-scanner-configuration.md).

### Open question

What should the Week 5 task prompt say? It must ask for the three scans on the whole repository and
for a `rationale` on each finding, and it must be the same for the four models. The author writes it
before the first run.
