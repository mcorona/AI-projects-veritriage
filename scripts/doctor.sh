#!/bin/sh
# Checks that this machine has what the program needs, and says what is missing.
# Required tools stop the setup; optional ones are needed only from the phase shown.
set -u

missing=0

check() {
    level=$1 name=$2 phase=$3
    if command -v "$name" >/dev/null 2>&1; then
        printf '  ok        %-12s %s\n' "$name" "$("$name" --version 2>/dev/null | head -n 1)"
    elif [ "$level" = required ]; then
        printf '  MISSING   %-12s required from %s\n' "$name" "$phase"
        missing=$((missing + 1))
    else
        printf '  optional  %-12s needed from %s\n' "$name" "$phase"
    fi
}

endpoint() {
    name=$1 url=$2
    if command -v curl >/dev/null 2>&1 && curl -s -o /dev/null -m 2 "$url"; then
        printf '  ok        %-12s %s\n' "$name" "$url"
    else
        printf '  offline   %-12s %s (start it to use its profile)\n' "$name" "$url"
    fi
}

echo "Tools"
check required git "Phase 0"
check required uv "Phase 0"
check required docker "Phase 0"
check optional gh "Phase 0 (pull requests)"
check optional semgrep "Phase 1"
check optional gitleaks "Phase 1"
check optional osv-scanner "Phase 1"

echo "Model endpoints (config/models.yaml)"
endpoint lmstudio "${LMSTUDIO_BASE_URL:-http://localhost:1234/v1}/models"
endpoint omniroute "${OMNIROUTE_BASE_URL:-http://localhost:20128/v1}/models"

echo "Configuration"
if [ -f .env ]; then
    echo "  ok        .env exists (its values are not shown)"
else
    echo "  optional  .env        copy .env.example to .env to use a model profile"
fi

if [ "$missing" -gt 0 ]; then
    echo "$missing required tool(s) missing."
    exit 1
fi
echo "Ready for Phase 0."
