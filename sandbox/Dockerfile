# The VeriTriage sandbox: where agent tools touch untrusted repository content (OWASP ASI05).
#
# The image is deliberately small. Isolation comes from how it is run (see sandbox/run.sh):
# no network, a read-only root filesystem, every Linux capability dropped, no privilege escalation,
# a non-root user, and limits on processes and memory. `make sandbox-check` verifies each of these
# from inside the container, and CI runs that check on every pull request.
#
# Phase 1 vendors the three scanners of the MCP server here, with everything they need offline:
#   - semgrep 1.189.0 from PyPI, with the python, generic and yaml rules from semgrep-rules at the
#     pinned commit below, merged into /opt/veritriage/semgrep-rules.json;
#   - gitleaks 8.30.1, whose rules are embedded in the binary;
#   - osv-scanner 2.7.1, with the PyPI and npm OSV databases downloaded into /opt/veritriage/cache.
# Both binaries are downloaded at build time and verified against the releases' checksums files.
# The sandbox keeps its --network none property at runtime: no scan ever needs the network.
#
# The base image is the Docker Official Image, pinned by digest (ADR-005) and pulled from an
# unmodified copy in GitHub Packages (ADR-012). The digest, not the registry, decides what is
# pulled; to bump it, follow "Updating the base image" in sandbox/README.md.
FROM ghcr.io/mcorona/veritriage-sandbox-base:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

ARG SEMGREP_VERSION=1.189.0
ARG GITLEAKS_VERSION=8.30.1
ARG OSV_SCANNER_VERSION=2.7.1
# The semgrep-rules commit whose python, generic and yaml rules are vendored.
ARG RULES_COMMIT=bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3

# SEMGREP_ENABLE_VERSION_CHECK=0 and SEMGREP_SEND_METRICS=off keep semgrep silent and
# fast in a container without a network: the version check alone would otherwise stall
# every invocation for ~97 seconds in retry backoff against an unreachable host.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    XDG_CACHE_HOME=/opt/veritriage/cache \
    SEMGREP_ENABLE_VERSION_CHECK=0 \
    SEMGREP_SEND_METRICS=off

RUN apt-get update \
    && apt-get install -y --no-install-recommends ripgrep curl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 agent \
    && useradd --uid 10001 --gid agent --no-create-home --shell /usr/sbin/nologin agent

# semgrep from PyPI, pinned.
RUN pip install --no-cache-dir "semgrep==${SEMGREP_VERSION}"

# gitleaks from the official release, checksum-verified against the release's checksums file.
RUN case "$(uname -m)" in x86_64) ARCH=x64;; aarch64) ARCH=arm64;; *) exit 1;; esac \
    && curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${ARCH}.tar.gz" -o "/tmp/gitleaks_${GITLEAKS_VERSION}_linux_${ARCH}.tar.gz" \
    && curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_checksums.txt" -o /tmp/gitleaks.checksums \
    && cd /tmp \
    && grep "gitleaks_${GITLEAKS_VERSION}_linux_${ARCH}.tar.gz" gitleaks.checksums | sha256sum -c - \
    && tar -xzf "gitleaks_${GITLEAKS_VERSION}_linux_${ARCH}.tar.gz" -C /usr/local/bin gitleaks \
    && rm "/tmp/gitleaks_${GITLEAKS_VERSION}_linux_${ARCH}.tar.gz" /tmp/gitleaks.checksums

# osv-scanner from the official release, checksum-verified, then the offline OSV databases.
# The probe scan exits 1 when it finds vulnerabilities, which is expected; only osv-scanner's own
# exit code is tested, so a failed checksum still stops the step before anything is installed.
RUN case "$(uname -m)" in x86_64) ARCH=amd64;; aarch64) ARCH=arm64;; *) exit 1;; esac \
    && curl -fsSL "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_${ARCH}" -o "/tmp/osv-scanner_linux_${ARCH}" \
    && curl -fsSL "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_SHA256SUMS" -o /tmp/osv.checksums \
    && cd /tmp \
    && grep "osv-scanner_linux_${ARCH}" osv.checksums | sha256sum -c - \
    && install -m 0555 "/tmp/osv-scanner_linux_${ARCH}" /usr/local/bin/osv-scanner \
    && rm "/tmp/osv-scanner_linux_${ARCH}" /tmp/osv.checksums \
    && mkdir -p /opt/veritriage/osv-probe /opt/veritriage/cache \
    && printf 'requests==2.32.3\n' > /opt/veritriage/osv-probe/requirements.txt \
    && printf '{"name": "probe", "version": "0.0.0", "lockfileVersion": 3, "packages": {"": {"name": "probe", "version": "0.0.0"}, "node_modules/lodash": {"version": "4.17.21", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz", "integrity": "sha512-v2kDEe57sGF7V9rbTf51tFGrU+2lcBz3zPkGlluDBlThs1eNMP8MxtUQAc9FZ+zMGC7TbAKTT9HjQF+vRKe7Q=="}}, "dependencies": {"lodash": {"version": "4.17.21", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz", "integrity": "sha512-v2kDEe57sGF7V9rbTf51tFGrU+2lcBz3zPkGlluDBlThs1eNMP8MxtUQAc9FZ+zMGC7TbAKTT9HjQF+vRKe7Q=="}}}\n' > /opt/veritriage/osv-probe/package-lock.json \
    && (osv-scanner scan source --offline-vulnerabilities --download-offline-databases -r /opt/veritriage/osv-probe \
        || { code=$?; [ "$code" -eq 1 ] || exit "$code"; }) \
    && rm -rf /opt/veritriage/osv-probe \
    && chmod -R a+rX /opt/veritriage/cache

# The vendored Semgrep rules, from the official semgrep-rules repository at the pinned commit,
# merged into one JSON file: Semgrep loads one file in about 2 seconds, 688 files in about 106.
COPY --chown=root:root --chmod=0444 merge_rules.py /tmp/merge_rules.py
RUN curl -fsSL "https://codeload.github.com/semgrep/semgrep-rules/tar.gz/${RULES_COMMIT}" -o /tmp/rules.tgz \
    && mkdir -p /tmp/semgrep-rules \
    && tar -xzf /tmp/rules.tgz -C /tmp/semgrep-rules --strip-components=1 \
        "semgrep-rules-${RULES_COMMIT}/python" \
        "semgrep-rules-${RULES_COMMIT}/generic" \
        "semgrep-rules-${RULES_COMMIT}/yaml" \
    && python /tmp/merge_rules.py /tmp/semgrep-rules /opt/veritriage/semgrep-rules.json \
    && chmod 0444 /opt/veritriage/semgrep-rules.json \
    && rm -rf /tmp/rules.tgz /tmp/semgrep-rules /tmp/merge_rules.py

COPY --chown=root:root --chmod=0555 check.py /opt/veritriage/check.py
# Keep the trusted gitleaks configuration outside the repository mount (ADR-006).
COPY --chown=root:root --chmod=0444 gitleaks.toml /opt/veritriage/gitleaks.toml

# osv-scanner and gitleaks are Go programs. This soft limit makes Go free memory before it reaches
# the 512 MB of sandbox/run.sh. Without it, osv-scanner needs about 570 MB for the npm database.
ENV GOMEMLIMIT=400MiB

WORKDIR /workspace
USER 10001:10001

CMD ["python", "/opt/veritriage/check.py"]
