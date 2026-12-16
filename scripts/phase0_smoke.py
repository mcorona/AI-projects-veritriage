"""Phase 0 smoke run: the agent loop against misAIPower, on the synthetic demo repository.

Load the three OMNIROUTE_* variables and MISAIPOWER_MODEL into the shell first, then run:

    uv run python scripts/phase0_smoke.py

The budget below is this run's budget; change it here. The trace is written to traces/.
"""

from __future__ import annotations

from pathlib import Path

from veritriage.agent.loop import Budget, run_agent
from veritriage.llm.openai_compat import OpenAICompatClient
from veritriage.llm.profiles import load_profiles, resolve
from veritriage.tools.repo import make_tools
from veritriage.tools.sandbox import SandboxRunner
from veritriage.trace import TraceWriter

ROOT = Path(__file__).resolve().parents[1]
DEMO_REPOSITORY = ROOT / "fixtures" / "phase0-demo"
SANDBOX_SCRIPT = ROOT / "sandbox" / "run.sh"
TRACES = ROOT / "traces"
BUDGET = Budget(max_steps=6, max_tokens=20_000)
TASK = (
    "Review app/documents.py for security problems. Use the tools to read the code. "
    "For each problem, name the file and the line, and say which tool result shows it."
)


def main() -> None:
    profile = resolve(load_profiles()["misaipower"], synthetic_target=True)
    client = OpenAICompatClient(profile)
    tools = make_tools(DEMO_REPOSITORY, SandboxRunner(SANDBOX_SCRIPT))
    with TraceWriter(TRACES) as trace:
        result = run_agent(client, tools, TASK, BUDGET, trace)
    print(f"outcome={result.outcome} steps={result.steps} tokens={result.tokens}")
    print(f"trace={trace.path}")
    print(result.answer)


if __name__ == "__main__":
    main()
