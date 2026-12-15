---
description: Check whether the current phase's deliverables and exit test are met, with evidence.
---

Check the current phase of the VeriTriage program against its own definition of done.

1. Read the current phase in `curriculum/curriculum.yaml`: its labs, deliverables, and exit test, and
   its targets in `docs/adr/ADR-002-preregistered-targets.md`.
2. For each deliverable, find the evidence in the repository (a file, a test, a stored run, a CI job)
   or report it as missing.
3. Run `make lint`, `make test`, `make curriculum-check` and, if `sandbox/` exists, `make sandbox-check`.
4. Report a table: deliverable, evidence, met or not met. Then the targets: target, measured value
   (only from stored data), met or not met. Never round a result toward its target.
5. The exit test is passed by the author alone. Describe how to run it; do not run it for them.
