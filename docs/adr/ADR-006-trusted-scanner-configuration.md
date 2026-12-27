# ADR-006: The scanners ignore the scanned repository's own configuration

- **Status:** Accepted by the author on 2026-12-18. Decisions 2, 3 and 4 were recommended by Claude
  and accepted by the author on that date. Implemented on 2026-12-18; the end-to-end tests run in
  the `sandbox` CI job.
- **Date:** 2026-12-18

## Context

The threat model's first trust assumption is that the scanned repository is hostile. The three
scanners behind the MCP server (ADR-004) read configuration from the directory they scan, so the
repository decides part of what they report. A repository that wants a finding hidden needs no
exploit: a configuration file or a comment is enough.

A probe on 2026-12-18 ran each scanner through `sandbox/run.sh`, with the server's exact argument
list, against temporary synthetic fixtures that each planted one repository-controlled input. The
versions are the ones pinned in `sandbox/Dockerfile`: gitleaks 8.30.1, semgrep 1.189.0 and
osv-scanner 2.7.1. The fixtures were not kept; the end-to-end tests of Decision 5 replace them as
the lasting evidence.

| Scanner | Input the repository controls | Effect with today's arguments |
|---|---|---|
| gitleaks | `.gitleaks.toml` in the scanned directory | Replaces the built-in rules; the planted secret was not reported |
| gitleaks | `.gitleaksignore` at the repository root | Hides the listed fingerprints, even when a subdirectory is scanned |
| gitleaks | `.gitleaksignore` in the scanned directory | Hides the listed fingerprints |
| gitleaks | A `gitleaks:allow` comment | Hides the finding on that line |
| semgrep | A `nosemgrep` comment | Hides the finding on that line |
| semgrep | `.semgrepignore` at the root or in any subdirectory | Hides the listed files and directories |
| semgrep | A file larger than semgrep's default size limit | Skipped, with no error |
| osv-scanner | `osv-scanner.toml` next to a lockfile (`IgnoredVulns`, `PackageOverrides`) | Hides vulnerabilities or whole packages; with the only package ignored, the scan reported no findings |
| osv-scanner | `.gitignore`, at the root or nested, in a git repository or not | The lockfile is not scanned |

Three inputs had no effect: a `.semgrep.yml` (semgrep does not load it when `--config` is given),
an `osv-scanner.toml` at the root when the lockfile is in a subdirectory, and `.git/info/exclude`. A
`.gitignore` does not affect semgrep today only because the image has no git.

## Decision 1: neutralize every input that a flag can neutralize

The argument lists in `src/veritriage/mcp/server.py` gain these arguments:

| Scanner | Added arguments | What they neutralize |
|---|---|---|
| gitleaks | `--config /opt/veritriage/gitleaks.toml` | The repository's `.gitleaks.toml` |
| gitleaks | `--gitleaks-ignore-path /opt/veritriage` | The root `.gitleaksignore` |
| gitleaks | `--ignore-gitleaks-allow` | `gitleaks:allow` comments |
| semgrep | `--disable-nosem` | `nosemgrep` comments |
| semgrep | `--x-ignore-semgrepignore-files` and `--exclude=.git` | Every `.semgrepignore`, while `.git` stays out of the scan |
| semgrep | `--max-target-bytes=0` | The size skip (Decision 3) |
| osv-scanner | `--config /dev/null` | Every `osv-scanner.toml` |
| osv-scanner | `--no-ignore` | Every `.gitignore` |

The image gains one file, `/opt/veritriage/gitleaks.toml`, written by `sandbox/Dockerfile`:

```toml
title = "veritriage trusted"

[extend]
useDefault = true
```

It keeps gitleaks' built-in rules and takes nothing from the repository. `/opt/veritriage` holds no
`.gitleaksignore`, which is what makes it a safe ignore path.

## Decision 2: disclose the one input that no flag neutralizes

gitleaks 8.30.1 honors a `.gitleaksignore` in the directory it scans, and no flag turns that off: in
the probe, the finding stayed hidden with `--gitleaks-ignore-path` and with `--config`. Before a
gitleaks scan, the server checks on the host whether that file exists in the confined target
directory. It only tests that the file exists; it never reads or runs it. When the file exists, the
scan still runs, and the answer carries a note that says what happened, why it matters and what it
means for the result: the directory has a `.gitleaksignore`, gitleaks honors it, so the findings it
lists are hidden and the result may be incomplete.

Refusing the scan was not chosen: it would leave the model with no gitleaks result at all for any
repository that keeps this file, which is worse than a result marked incomplete.

## Decision 3: semgrep has no size limit; the sandbox bounds the scan

`--max-target-bytes=0` removes semgrep's size limit, so a repository cannot hide code in an
oversized file. The scan stays bounded by the sandbox: the runner's default timeout of 20 seconds
(`DEFAULT_TIMEOUT_S` in `src/veritriage/tools/sandbox.py`) and the 512 MB memory limit in
`sandbox/run.sh`. A file too large to scan in time ends in the existing timeout error, which tells
the model to scan a narrower path. A loud failure replaces a silent skip.

**Amendment, 2026-12-24.** The default timeout is now 60 seconds, and the runner removes the
container when the time runs out. Scans that need far less time locally reached the 20-second limit
in two CI runs: [51174009655](https://github.com/mcorona/AI-projects-veritriage/actions/runs/51174009655)
(`w4-029` and `w4-030`) and
[51432193672](https://github.com/mcorona/AI-projects-veritriage/actions/runs/51432193672)
(`w4-040`), always in `run_osv_scan`. The cause is not known. The 60 seconds are a judgment, not a
measurement. The runner now logs how long each scanner takes, and `make test-sandbox` shows those
times when a test fails, so a later change can set the limit from data.

Killing `sandbox/run.sh` stops only the Docker client, so a scan that timed out could keep running
and compete with the next one. Each run now names its container, and a timeout removes it by that
name. If the removal fails, the error says so. The isolation flags and the memory limit do not
change. A scan that really hangs still fails, 40 seconds later than before, plus up to 10 seconds to
remove its container.

**Amendment, 2026-12-27.** The image sets `GOMEMLIMIT=400MiB`, a soft limit that makes Go programs
free memory earlier. The 512 MB limit of `sandbox/run.sh` does not change. The author approved it
after these measurements, taken on an Apple silicon Mac with one npm package, one CPU, and no swap:

| Container memory | `GOMEMLIMIT` | Runs | Completed | Highest peak |
|---|---|---:|---:|---:|
| 512 MB | not set | 5 | 0 | 512 MB, then killed |
| 640 MB, 768 MB, and 1 GB | not set | 15 | 15 | 573 MB |
| 512 MB | 450 MiB | 3 | 3 | 436 MB |
| 512 MB | 400 MiB | 3 | 3 | 387 MB |
| 512 MB | 300 MiB | 3 | 3 | 299 MB, in twice the time |

`sandbox/run.sh` does not limit swap, so a scan above 512 MB passed when the host had free swap and
was killed when it did not. Swap may also explain the slow scans in CI described above, but no
measurement from those runs shows it. Raising the limit was not chosen, because the scan fits
without it. The npm database grows over time, so `tests/sandbox/test_scan_memory.py` repeats the scan
with no swap in the `sandbox` CI job.

## Decision 4: the risks this ADR leaves open

- **gitleaks' default allowlist.** `useDefault` inherits it, so some paths, such as
  `node_modules/`, stay unscanned. Closing this gap means maintaining a full ruleset by hand instead
  of the built-in one; that is not done now.
- **Symlinked lockfiles.** osv-scanner 2.7.1 does not follow a symlinked lockfile or directory, and
  has no flag that makes it do so. A repository can keep a lockfile out of the scan that way.
- **An experimental semgrep flag.** semgrep prints a warning for `--x-ignore-semgrepignore-files`
  and may remove the flag in a later release. semgrep rejects options it does not know, so a release
  without the flag would fail every scan with an error rather than skip files quietly. The pinned
  version changes only through a reviewed pull request.
- **Not probed.** Whether osv-scanner reads installed-package metadata in a gitignored `.venv` once
  `--no-ignore` is on, and whether semgrep reads anything from a `.semgrep/` directory.

## Decision 5: how each control is verified

- **The unit contract**, in `tests/mcp/test_server.py`: each scan's argument list carries its flags,
  and the gitleaks answer carries the note of Decision 2 when the target holds a `.gitleaksignore`.
  These tests run in the `test` job with every other test.
- **End-to-end tests**, in a new test module: each test plants one input from the table above in a
  temporary fixture, runs the real server through `sandbox/run.sh`, and asserts that the finding is
  still reported. They need the sandbox image, so they carry a `sandbox` marker. The `test` job
  deselects that marker because it has no image; the `sandbox` CI job, which builds the image, runs
  them. They are not skipped: they run in the one job that can run them. This ADR is the record
  that the hard rule on skip markers asks for.
- **No secret-shaped string is committed.** The fake secrets in those fixtures are assembled when
  the test runs, so the gitleaks gate needs no allowlist.

In the threat model, the control is planned when this ADR merges, implemented when its code
merges, and verified only when the end-to-end tests pass in the `sandbox` job.

## Options not chosen

- **Scan a copy without the ignore files.** Copying the target into the sandbox's `/tmp` and
  deleting `.gitleaksignore` would close the gap of Decision 2. The `/tmp` tmpfs is limited to
  64 MB in `sandbox/run.sh`, though, and the copy needs a shell step inside the sandbox, which adds
  code on the trust boundary.
- **Refuse repositories with scanner configuration.** It is the simplest rule, but it gives no
  result where a flag already gives a complete one.
- **A hand-written gitleaks ruleset without the default allowlist.** It closes the first risk of
  Decision 4, at the cost of maintaining the ruleset by hand.

## Consequences

- **More findings.** Comments and files that the repository's authors meant to silence are
  reported again, including the ones they judged to be false positives. Triage judges them; a file
  in the scanned repository no longer does.
- **Larger outputs.** Without the built-in `.semgrepignore` defaults, semgrep also scans `tests/`,
  `node_modules/`, `vendor/` and `build/`. With `--no-ignore`, osv-scanner also reaches gitignored
  build directories and virtual environments. Both reach the output cap (`MAX_OUTPUT_CHARS`,
  2,000,000 characters) sooner, and the existing error then asks for a narrower path.
- **A rebuilt image.** The new `gitleaks.toml` changes `sandbox/`, so the implementing pull request
  runs `make sandbox-check`.
- **A larger `sandbox` job.** The job grows by the end-to-end tests of Decision 5.
