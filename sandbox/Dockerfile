# The VeriTriage sandbox: where agent tools touch untrusted repository content (OWASP ASI05).
#
# The image is deliberately small. Isolation comes from how it is run (see sandbox/run.sh):
# no network, a read-only root filesystem, every Linux capability dropped, no privilege escalation,
# a non-root user, and limits on processes and memory. `make sandbox-check` verifies each of these
# from inside the container, and CI runs that check on every pull request.
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends ripgrep \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 agent \
    && useradd --uid 10001 --gid agent --no-create-home --shell /usr/sbin/nologin agent

COPY --chown=root:root --chmod=0555 check.py /opt/veritriage/check.py

WORKDIR /workspace
USER 10001:10001

CMD ["python", "/opt/veritriage/check.py"]
