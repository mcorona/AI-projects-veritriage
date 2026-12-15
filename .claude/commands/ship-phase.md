---
description: Close a finished phase with its phase note, curriculum update, changelog, and release.
---

Ship the current phase of the VeriTriage program. Run `/phase-check` first; stop if anything required
is missing.

1. Write `docs/journal/phase-N.md` from `docs/templates/phase-note.md`, with every figure taken from a
   stored run or the repository, and every target reported as met or not met.
2. In `curriculum/curriculum.yaml`, set the phase's `status` to `done` and its `evidence` to the phase
   note; set the next phase to `in-progress`. Run `make curriculum`.
3. Update the threat model and the assurance case for every control whose status changed, citing its
   evidence.
4. Add the release to `CHANGELOG.md` and bump the package version to `0.N.0` in `pyproject.toml` and
   `src/veritriage/__init__.py`.
5. Open a pull request. After it merges with green checks, propose the tag `v0.N.0` and a GitHub
   release whose notes are the phase note's summary. Ask before pushing the tag or creating the release.
6. Offer a LinkedIn post draft about the phase, in the author's voice, for the author to approve.
