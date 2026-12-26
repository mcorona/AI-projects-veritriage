# ADR-005: The sandbox base image comes from the AWS mirror, pinned by digest

- **Status:** Accepted. The author delegated the choice to Claude on 2026-12-16, after the evidence
  below. [ADR-012](ADR-012-sandbox-base-copy.md) changes the registry and keeps the digest pin.
- **Date:** 2026-12-16

## Context

The sandbox image was built `FROM python:3.12-slim-bookworm`, a tag on Docker Hub. Two problems
showed up on 2026-12-16:

- **Availability.** CI's sandbox job failed five times in a row in 4 to 7 seconds, before any build
  step ran, because Docker Hub refused the shared GitHub runner's token request ("429 Too Many
  Requests: too many failed login attempts for username or IP address", then "401 Unauthorized").
  The same job had passed on the same pull request an hour earlier.
- **Integrity.** A tag is mutable: the same Dockerfile can build on a different base tomorrow, and
  nothing in the repository records which base a verified build used.

## Decision

The base image is pulled from `public.ecr.aws/docker/library/python`, Amazon's public mirror of the
Docker Official Images, and pinned by its manifest-list digest:

```dockerfile
FROM public.ecr.aws/docker/library/python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
```

The digest is the trust anchor, not the registry: Docker refuses any image whose content does not
match it. On 2026-12-16, `docker buildx imagetools inspect` returned this same digest for the tag on
Docker Hub and on the mirror, and it is the digest of the image every local verification of this
pull request ran on. The tag stays in the reference for readers; the digest decides what is pulled.

## Consequences

- CI no longer depends on Docker Hub, and every build of a given commit uses the same base.
- **A digest never updates itself.** Security patches in the Debian or Python base reach the sandbox
  only when the digest is bumped. The bump procedure is in `sandbox/README.md`: inspect the tag on
  both registries, require the two digests to match, update the `FROM` line, and run
  `make sandbox-build` and `make sandbox-check`. Until an automated update is in place, the digest is
  reviewed at least at every phase release.
- The image now trusts one more operator for availability, not for integrity: if the mirror served
  other bytes, the digest check would fail the build.

## Not chosen

- **Wait for Docker Hub and re-run.** It fixes neither problem: the tag stays mutable, and the next
  outage blocks CI again.
- **Docker Hub, pinned by digest.** It fixes integrity but not availability.
- **An authenticated Docker Hub pull in CI.** It needs a secret in CI for a public image, and it
  still depends on Docker Hub being up.
