#!/bin/sh
# Claude Code runs this after every Edit or Write (.claude/settings.json). It scans the edited file
# with Semgrep. Exit 2 sends the message back, so the problem is fixed before the work goes on.
file=$(jq -r '.tool_input.file_path // empty')
[ -f "$file" ] || exit 0

out=$(semgrep scan --config p/default --error --quiet "$file" 2>&1)
code=$?
[ "$code" -eq 0 ] && exit 0

if [ "$code" -eq 1 ]; then
    printf 'SEMGREP FINDINGS in %s. Fix the root cause; suppress only with the approval of the author.\n%s\n' "$file" "$out" >&2
else
    printf 'SEMGREP TOOL ERROR (exit %s) on %s. This is not a finding: report SAST as NOT RUN.\n%s\n' "$code" "$file" "$out" >&2
fi
exit 2
