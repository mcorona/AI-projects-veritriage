#!/bin/sh
# Runs a command inside the VeriTriage sandbox with every isolation flag applied.
#
# Usage: sandbox/run.sh <directory-to-mount-read-only> [command ...]
# With no command, it runs the sandbox self-check (sandbox/check.py).
#
# The mounted directory is the untrusted repository: it is visible at /workspace and read-only.
# VERITRIAGE_SANDBOX_NAME names the container, so a caller that gives up on it can remove it.
set -eu

IMAGE="${VERITRIAGE_SANDBOX_IMAGE:-veritriage-sandbox:local}"

if [ "$#" -lt 1 ]; then
    echo "usage: $0 <directory> [command ...]" >&2
    exit 2
fi

target=$(cd "$1" && pwd)
shift

exec docker run --rm \
    ${VERITRIAGE_SANDBOX_NAME:+--name "$VERITRIAGE_SANDBOX_NAME"} \
    --network none \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    --pids-limit 128 \
    --memory 512m \
    --cpus 1 \
    --mount "type=bind,source=${target},target=/workspace,readonly" \
    "$IMAGE" "$@"
