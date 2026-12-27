# Sandbox

Every agent tool that touches untrusted repository content runs here, never on the host
(threat model, [ASI05 Unexpected Code Execution](../docs/threat-model.md#owasp-top-10-for-agentic-applications-2026-applied)).

| Property | How it is enforced | How it is verified |
|---|---|---|
| No network | `--network none` | DNS and a raw TCP connection both fail |
| Read-only root filesystem | `--read-only`, repository mounted `readonly` | Writes to `/workspace`, `/etc` and `/opt` fail |
| Limited scratch space | `/tmp` is a 64 MB `noexec` tmpfs | A file can be written and removed in `/tmp` |
| Non-root user | `USER 10001` in the image | UID and GID are not 0 |
| No Linux capabilities | `--cap-drop ALL` | Effective and bounding capability sets are empty |
| No privilege escalation | `--security-opt no-new-privileges` | `NoNewPrivs` is set |
| Bounded resources | `--pids-limit 128`, `--memory 512m`, `--cpus 1` | Configured in `run.sh`; load tests arrive in Phase 3 |
| Scanners installed | Vendored into the image (below) | `semgrep`, `gitleaks` and `osv-scanner` each answer `--version` |
| Scanner data present | Vendored into the image (below) | The merged rules file holds rules, and an OSV database exists |

```bash
make sandbox-build   # build the image
make sandbox-check   # run the self-check: all 8 properties must PASS
make sandbox-shell   # an interactive shell in the sandbox, with this repository mounted read-only

sandbox/run.sh <dir> [command ...]   # run any command in the sandbox with <dir> mounted read-only
```

CI builds the image and runs `make sandbox-check` on every pull request, so a change that weakens
the sandbox turns the build red.

## What the image contains

Since Phase 1, the image vendors the three scanners the MCP server calls, with everything they need
to run offline. The image has no network at runtime, so a scan can never download anything.

| Scanner | Version | Offline data |
|---|---|---|
| semgrep | 1.189.0, from PyPI | The `python`, `generic` and `yaml` rule sets from the semgrep-rules repository at a pinned commit, merged into `/opt/veritriage/semgrep-rules.json` (729 rules from 688 files) |
| gitleaks | 8.30.1, official release binary | Rules are embedded in the binary; `/opt/veritriage/gitleaks.toml` selects them with `[extend] useDefault = true` (ADR-006) |
| osv-scanner | 2.7.1, official release binary | The PyPI and npm OSV databases, at `/opt/veritriage/cache/osv-scalibr` |

The binaries are checksum-verified against the releases' checksum files at build time, and the
Semgrep rules come from a pinned commit. `SEMGREP_ENABLE_VERSION_CHECK=0` and
`SEMGREP_SEND_METRICS=off` are set in the image: without them, every semgrep invocation stalls for
about 97 seconds retrying the version check against an unreachable host. The scanners never need
the network.

The rules are merged at build time by `merge_rules.py` because Semgrep parses each rule file on
its own: loading the 688 files took about 106 seconds on the sandbox's single CPU, while the scan
itself took 0.3 seconds. One merged file loads in about 2 seconds, with the same findings. Each
rule id keeps its directory as a prefix, as Semgrep does, and a duplicate id fails the build.

## Updating the base image

The base image is pinned by digest ([ADR-005](../docs/adr/ADR-005-sandbox-base-image.md)) and pulled
from a copy in GitHub Packages ([ADR-012](../docs/adr/ADR-012-sandbox-base-copy.md)). Security
patches in Debian or Python arrive only when the digest is bumped, and nothing announces a new one.
Review it at least at every phase release:

```bash
docker buildx imagetools inspect public.ecr.aws/docker/library/python:3.12-slim-bookworm | grep '^Digest'
docker buildx imagetools inspect docker.io/library/python:3.12-slim-bookworm | grep '^Digest'
```

The two digests must match; if they differ, the mirror is not serving the official image, so stop
and investigate. Then copy the image, which needs a `docker login ghcr.io` with permission to write
packages, and check that the copy has the same digest:

```bash
DIGEST=sha256:<the new digest>
COPY=ghcr.io/mcorona/veritriage-sandbox-base
docker buildx imagetools create --tag "$COPY:3.12-slim-bookworm" \
  "docker.io/library/python@$DIGEST"
docker buildx imagetools inspect "$COPY:3.12-slim-bookworm" | grep '^Digest'
```

Put the new digest in the `FROM` line and run `make sandbox-build` and `make sandbox-check`.

## Limitations

- The offline OSV databases cover PyPI and npm only. A repository in another ecosystem is not
  scanned for known vulnerabilities until a database for it is vendored.
- The vendored Semgrep rules cover Python, generic and YAML rules. Other language rules can be
  vendored the same way when the evals need them.
- The sandbox gives a scan 512 MB of memory and one CPU. Large repositories may need more; if an
  eval needs it, the limit moves with an ADR, not silently. `GOMEMLIMIT=400MiB` keeps osv-scanner
  below that limit while it reads the npm database (ADR-006). The database grows, so the margin
  shrinks; `tests/sandbox/test_scan_memory.py` fails when it is gone.
