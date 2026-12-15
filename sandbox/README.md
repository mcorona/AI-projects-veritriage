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

```bash
make sandbox-build   # build the image
make sandbox-check   # run the self-check: every property must PASS
make sandbox-shell   # an interactive shell in the sandbox, with this repository mounted read-only
```

CI builds the image and runs `make sandbox-check` on every pull request, so a change that weakens
the sandbox turns the build red.
