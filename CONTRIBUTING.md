# Contributing

VeriTriage is a single-author portfolio built in public, so outside pull requests are not expected.
Issues are welcome, especially:

- **A radar entry that is out of date** (a tool was superseded, a standard changed). Use the
  *Curriculum update* issue form and include a source.
- **A flaw in a claim, a figure or a control.** If it is a security vulnerability, follow
  [SECURITY.md](SECURITY.md) instead of opening a public issue.

## How changes are made

1. Every change goes through a pull request; the checks must be green before merging, with no
   administrator bypass.
2. `make lint`, `make test` and `make curriculum-check` pass locally first.
3. The curriculum is edited only in `curriculum/curriculum.yaml`, then regenerated with `make curriculum`.
4. No figure is added to a document unless it comes from a stored run in the repository.
5. Code, documents, directory names and commit messages are written in English.
