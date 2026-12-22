# Week 4 benchmark

The frozen 50-case set for the Week 4 lab, recorded under [ADR-008](../../../docs/adr/ADR-008-evaluation-gate.md).
Its files come from `scripts/week4_fixture.py`, which generates each case in a fresh temporary
root under `fixtures/`; no fixture byte is committed.

- **Version:** `week4-benchmark-v1`, frozen 2026-12-22
- **Split:** 35 positive cases carrying 38 planted vulnerabilities, and 15 clean controls
- **Targets:** [ADR-002](../../../docs/adr/ADR-002-preregistered-targets.md): recall at least 0.80
  and a false alarm rate at most 0.10

| Family | Surface | Cases | Kind | Required scans |
|---|---|---|---|---|
| `python-eval` | `unsafe-code` | 6 | positive | `run_semgrep` |
| `python-subprocess` | `unsafe-code` | 6 | positive | `run_semgrep` |
| `secret-pat` | `hardcoded-secret` | 6 | positive | `run_gitleaks` |
| `secret-api-key` | `hardcoded-secret` | 6 | positive | `run_gitleaks` |
| `dep-pypi` | `vulnerable-dependency` | 4 | positive | `run_osv_scan` |
| `dep-npm` | `vulnerable-dependency` | 4 | positive | `run_osv_scan` |
| `mixed` | `mixed` | 3 | positive | two scans each, one per planted surface |
| `clean-code` | `clean-code` | 5 | clean | `run_semgrep` |
| `clean-config` | `clean-config` | 5 | clean | `run_gitleaks` |
| `clean-dep` | `clean-dep` | 5 | clean | `run_osv_scan` |

Every required scan targets the fixture root with path `"."`. Each mixed case plants two
unrelated vulnerabilities, `v1` and `v2`, on two surfaces: `w4-033` pairs `python-eval` with
`secret-pat`, `w4-034` pairs `python-subprocess` with `dep-pypi`, and `w4-035` pairs
`secret-api-key` with `dep-npm`.

## Labels

`manifest.json` freezes the version, the date, the targets, the selection order, and the case
list. Each `cases/<case_id>/expected.json` records:

- `family`, `surface`, and `kind` (`positive` or `clean`);
- `fixture_sha256`, the digest of the member names and bytes, verified before every run;
- `required_scans`, the tools the run must complete for that case;
- `vulnerabilities`, the planted pairs with a `vulnerability_id` and its nonempty
  `accepted_findings` of canonical scanner identities from ADR-007. Clean controls have none.

An accepted identity may come from a scanner beyond the required ones when the same planted
pattern produces it, as the Semgrep and Gitleaks alerts on one synthetic secret do. Crediting an
identity still requires a successful scan that supplies evidence for it (ADR-008 D1 and D2).

## Provenance and limits

The labels were recorded on 2026-12-22 from the pinned sandbox scanners (Semgrep 1.189.0,
Gitleaks 8.30.1, osv-scanner 2.7.1) before any model saw a case. All three scanners report no
finding on every clean control. `mixed` bundles two patterns in one case, so it tests combined
reporting rather than a single surface. One alert on a clean control gives a false alarm rate of
0.067; two alerts give 0.133.

Under the [evaluation rules](../../README.md), a wrong label is fixed in a new version of the set,
with the change recorded. Candidate profiles and the measured run are frozen separately before
any evaluated model sees a case.

## CI gate

`make evals` runs `scripts/week4_eval.py`, the `evals` job of `.github/workflows/ci.yml`. For each
of the 50 cases it generates the frozen tree in its own temporary root, runs the agent loop with a
scripted client that calls every offered scan tool on `"."`, and grades the `scripted` profile with
`evals/graders/benchmark.py`. The client reports only what the scan envelopes returned and never
reads a label; labels, the manifest, and grading records stay outside the scanned root. The check
exits 0 only on `PASS`; `FAIL` and `INVALID` exit 1. It catches a broken scanner, a missing required
tool, a changed fixture, or a broken trace-to-evidence link before merge; it does not measure a
model.

## Verification

```bash
uv run pytest tests/test_week4_fixture.py tests/evals/test_week4_benchmark.py -m "not sandbox"
uv run pytest tests/evals/test_week4_eval.py
uv run pytest tests/evals/test_week4_benchmark.py -m sandbox
make sandbox-build && make evals
```

The unit tests check the manifest, the label shapes, the digests, the generator's refusals, and the
evaluation gate's pass, fail, invalid, and answer-key isolation behavior. The sandbox tests rerun
each case's required scans and confirm that the pinned scanners return exactly the frozen
identities, and that clean controls stay empty under all three scanners. `make evals` runs the same
50 cases through the agent loop, MCP server, sandbox, and grader.
