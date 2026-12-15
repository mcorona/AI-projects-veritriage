# Security policy

VeriTriage is a security project, so a flaw in it can give its users false confidence. Reports are
welcome and are treated as a priority.

## Scope

- The trace recorder (`src/veritriage/trace.py`): anything that lets a secret reach a trace file, or
  lets a run write outside its trace directory.
- The workflows in `.github/workflows/`: anything that lets unreviewed code run with more trust than
  intended, or weakens a gate without making it visible.
- From Phase 3 on, the agents, their tools and their policies.

Intentionally vulnerable samples used by the evals and the red-team suite will live under clearly
named folders; findings in them are expected and are not vulnerabilities in VeriTriage.

## Reporting a vulnerability

Please **do not open a public issue**. Report privately through GitHub's
[private vulnerability reporting](https://github.com/mcorona/AI-projects-veritriage/security/advisories/new)
for this repository.

Include what you found, how to reproduce it, and the impact you expect. You will receive an
acknowledgment within 7 days. Once a fix is available, the advisory will be published with credit to
you, unless you prefer to remain anonymous.

## Supported versions

Only the latest release receives security fixes.
