# Instructions for coding agents

The full instructions for this repository are in [CLAUDE.md](CLAUDE.md). Any coding agent working
here follows them. The rules that must never be broken:

- **Never invent a figure.** Every number in a document comes from a stored run or from the
  repository. Targets in `docs/adr/ADR-002-preregistered-targets.md` never move after a run.
- **The curriculum has one source.** Edit `curriculum/curriculum.yaml`, then run `make curriculum`.
- **Never weaken a gate to make it pass.**
- **Untrusted content runs only in the sandbox** (`sandbox/run.sh`).
- **Secrets never enter the repository or a trace.** Credentials come from the environment only.
- **Changes go through a pull request** with green checks; no administrator bypass.
- **Everything is in American English**: code, documents, directory names, and commit messages.
