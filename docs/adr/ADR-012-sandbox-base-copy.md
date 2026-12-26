# ADR-012: Pull the sandbox base image from a copy in GitHub Packages

- **Status:** Accepted. The author approved the public copy on 2026-12-26.
- **Date:** 2026-12-26
- **Amends:** [ADR-005](ADR-005-sandbox-base-image.md), only on where the image is pulled from. The
  digest pin stays.

## Context

ADR-005 moved the base image from Docker Hub to Amazon's public mirror because Docker Hub refused
the shared GitHub runners. The mirror now refuses them too. The
[Week 4 journal](../journal/week-04.md) records earlier failures. On 2026-12-26 the `evals` job of
pull request #52 failed three times in a row (run 52007840831) with `429` and `Data limit exceeded`,
before any evaluation started. Each failure blocks a merge without saying anything about the code.

## Decision

Pull the base image from a public copy in the author's GitHub Packages, under the same digest:

```dockerfile
FROM ghcr.io/mcorona/veritriage-sandbox-base:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
```

The package holds the unmodified Docker Official Image for every platform in its manifest list. The
digest remains the trust anchor: Docker refuses content that does not match it, so the copy adds an
operator for availability and not for integrity.

The package is public, so CI pulls it without a secret or a new workflow permission. Only the author
publishes to it, from a local session, with the procedure in
[`sandbox/README.md`](../../sandbox/README.md#updating-the-base-image).

## Consequences

- A build no longer depends on the limits of Docker Hub or Amazon's mirror for its base image. It
  still depends on GitHub, which CI needs anyway, and on the other downloads in the Dockerfile.
- A digest bump has one more step: copy the new image before changing the `FROM` line.
- Dependabot reads new tags and digests from the registry in the `FROM` line. It sees only what the
  author has copied, so it no longer announces a new base image. The review at every phase release,
  required by ADR-005, is now the only reminder.
- If the package is deleted or made private, the build fails. The same digest can be pulled from the
  mirror again by changing one line.

## Not chosen

- **Keep retrying.** Each attempt can meet the same limit, and a merge waits on it.
- **Sign in to Amazon's registry from CI.** It needs an AWS credential in CI to read a public image.
- **Publish from a workflow.** It needs a job with permission to write packages, for a task done
  only when the digest changes.
