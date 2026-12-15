# Instructions for coding agents

This repository is a public portfolio. Everything a reader sees must be professional English and
verifiable.

- **Never invent a figure.** Every number in a document comes from a stored run or from the repository,
  and is generated where possible. Targets live in `docs/adr/ADR-002-preregistered-targets.md` and are
  never moved after a run.
- **The curriculum has one source.** Edit `curriculum/curriculum.yaml`, then run `make curriculum`.
  Never edit `curriculum/README.md`, `curriculum/RADAR.md` or the README progress block by hand.
- **Gates before done.** `make lint`, `make test` and `make curriculum-check` pass, and the sec-mode
  gates (Semgrep, gitleaks) are clean.
- **Changes go through a pull request** with green checks; no administrator bypass.
- **Everything is in English**: code, documents, directory names and commit messages.
- **Secrets never enter the repository or a trace.** Credentials come from the environment only.
