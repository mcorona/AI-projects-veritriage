"""Week 5: run the frozen 50 cases with four models and apply the routing rule (ADR-011, ADR-013).

    uv run --env-file .env python scripts/week5_compare.py plan
    uv run --env-file .env python scripts/week5_compare.py run qwen
    uv run --env-file .env python scripts/week5_compare.py run claude-haiku --confirm-paid
    uv run python scripts/week5_compare.py report

`plan` and `report` call no model. `run` stores each case when it ends, so running it again
continues where it stopped and never pays twice for a finished case. Only a reply that the model cut
short counts against the model. Any other failure stops the run: the network, the provider, the
sandbox, the spending cap, or another model that answered. The three paid models share one ledger
and one cap.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import importlib
import json
import os
import re
import statistics
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any

from veritriage.agent.loop import Budget, run_agent
from veritriage.agent.mcp_tools import open_scan_tools
from veritriage.llm.budget import PRICES, BudgetError, Ledger, Price, open_paid_client
from veritriage.llm.client import (
    ChatClient,
    Message,
    ModelError,
    Reply,
    ToolSpec,
    UnfinishedReply,
    Usage,
)
from veritriage.llm.openai_compat import OpenAICompatClient
from veritriage.llm.profiles import ProfileError, load_profiles, resolve
from veritriage.tools import ToolError
from veritriage.tools.sandbox import Outcome, Runner, SandboxRunner
from veritriage.trace import TraceWriter, read_trace

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:  # `evals` and `scripts` are folders of this checkout, not packages
    sys.path.insert(0, str(ROOT))
benchmark = importlib.import_module("evals.graders.benchmark")
routes = importlib.import_module("evals.graders.routes")
week4_eval = importlib.import_module("scripts.week4_eval")
week4_fixture = importlib.import_module("scripts.week4_fixture")

STARTERS = ("qwen", "claude-haiku", "deepseek-flash")
REVIEWER = "claude-opus"
PROFILES = (*STARTERS, REVIEWER)
PROMPT = ROOT / "evals" / "prompts" / "week5-task.md"
OUT = ROOT / "traces" / "week5"
IMAGE = os.environ.get("VERITRIAGE_SANDBOX_IMAGE", "veritriage-sandbox:local")
CAP = Decimal(5)  # US dollars for the three paid models together (ADR-011)
QWEN_REFERENCE = Price(input=Decimal("0.12"), output=Decimal("0.72"))  # not billed (ADR-011)
LEDGER = ROOT / "traces" / "week5-ledger.jsonl"  # one for every --out, so there is one cap
BUDGET = Budget(max_steps=12, max_tokens=120_000)  # a model may think before each of its scans
OUTPUT_LIMIT = 8_192  # for each call; thinking counts toward it
# What the models see besides the prompt: the system prompt, the tool descriptions, and the results.
AGENT_CODE = tuple(
    ROOT / "src" / "veritriage" / path
    for path in ("agent/loop.py", "agent/mcp_tools.py", "mcp/server.py")
)
PROBE = "w4-030"  # an npm case, the scan that needs the most memory


class RunError(RuntimeError):
    """The run or the report cannot go on without a person."""


# --- Clients ------------------------------------------------------------------------------


class ReferenceClient:
    """An unbilled client that counts what its calls would cost at a reference price."""

    def __init__(self, client: ChatClient, price: Price) -> None:
        self._client = client
        self._price = price
        self.spent = Decimal(0)

    def complete(self, messages: Sequence[Message], tools: Sequence[ToolSpec]) -> Reply:
        try:
            reply = self._client.complete(messages, tools)
        except UnfinishedReply as cut:
            self._charge(cut.usage)
            raise
        self._charge(reply.usage)
        return reply

    def _charge(self, usage: Usage | None) -> None:
        if usage is not None:  # `_Meter` stops the run when the usage is unknown
            self.spent += self._price.cost(usage)


@contextmanager
def open_client(name: str, out: Path) -> Iterator[Any]:
    """Yield a client with `complete` and `spent`; a paid one goes through the spending guard."""
    resolved = resolve(load_profiles()[name], synthetic_target=True)
    if not resolved.profile.paid:
        client = OpenAICompatClient(resolved, max_tokens=OUTPUT_LIMIT)
        yield ReferenceClient(client, QWEN_REFERENCE)
        return
    if not LEDGER.exists() and _has_paid_cases(out):
        raise RunError(f"paid cases exist, but their spending ledger is gone: {LEDGER}")
    with open_paid_client(resolved, LEDGER, CAP, max_tokens=OUTPUT_LIMIT) as client:
        yield client


def _has_paid_cases(out: Path) -> bool:
    paid = [name for name in PROFILES if load_profiles()[name].paid]
    return any(any((out / name).glob("cases/*/*.jsonl")) for name in paid)


def _charged(out: Path) -> Decimal:
    """What the ledger holds: every paid call, with the full reservation of each failed one.

    Archived runs keep a copy of their ledger beside them.
    """
    archived = out / "ledger.jsonl"
    path = archived if archived.exists() else LEDGER
    if not path.exists():
        return Decimal(0)
    with path.open(encoding="utf-8") as file:
        return Ledger(file, path).spent


def is_model(expected: str, reported: str | None) -> bool:
    """Whether the reported name is the expected model, with any path before it or date after it."""
    name = re.escape(expected.rsplit("/", 1)[-1])
    pattern = rf"(.*/)?{name}(-\d{{8}})?"
    return reported is not None and re.fullmatch(pattern, reported, re.IGNORECASE) is not None


class _Meter:
    """Counts the tokens of one case, and stops it when its result would not describe the model."""

    def __init__(self, client: ChatClient, expected: str, sandbox: WatchedRunner) -> None:
        self._client = client
        self._expected = expected
        self._sandbox = sandbox
        self.input_tokens = 0
        self.output_tokens = 0
        self.models: set[str] = set()

    def complete(self, messages: Sequence[Message], tools: Sequence[ToolSpec]) -> Reply:
        self._sandbox.require_working()  # before the next call is paid
        try:
            reply = self._client.complete(messages, tools)
        except UnfinishedReply as cut:
            self._count(cut.model, cut.usage)
            raise
        self._count(reply.model, reply.usage)
        return reply

    def _count(self, model: str | None, usage: Usage | None) -> None:
        if model is None or not is_model(self._expected, model):
            raise RunError(f"another model answered: {model!r}")
        if usage is None:
            raise RunError(f"{model} did not report its input and output tokens")
        self.models.add(model)
        self.input_tokens += usage.input_tokens
        self.output_tokens += usage.output_tokens


class WatchedRunner:
    """Remembers a failure of the sandbox itself, which no model causes and no model can repair."""

    def __init__(self, runner: Runner) -> None:
        self._runner = runner
        self._failure: str | None = None

    def run(self, repo: Path, argv: Sequence[str]) -> Outcome:
        try:
            outcome = self._runner.run(repo, argv)
        except (ToolError, OSError) as failure:
            self._failure = f"{argv[0]}: {failure}"
            raise
        # 125 to 127 come from Docker, and codes above 128 mean that the scanner was killed. 128 is
        # osv-scanner without a lockfile, a normal result.
        if outcome.returncode >= 125 and outcome.returncode != 128:
            self._failure = f"{argv[0]} ended with code {outcome.returncode}"
        return outcome

    def require_working(self) -> None:
        if self._failure is not None:
            raise RunError(f"the sandbox failed, so the case does not count: {self._failure}")


# --- One profile --------------------------------------------------------------------------


@dataclass(frozen=True)
class CaseResult:
    """One stored case. `interrupted` counts the attempts that an outage or the cap cut short.

    `cost` includes those attempts, because ADR-013 counts every call.
    """

    run: Any
    cost: Decimal
    seconds: float
    input_tokens: int
    output_tokens: int
    error: str | None
    interrupted: int


def write_json(path: Path, value: Any) -> None:
    """Replace the file in one step, so a killed run never leaves half a result."""
    partial = path.with_suffix(".partial")
    partial.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    partial.replace(path)


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _settings(prompt: str, image: str) -> dict[str, Any]:
    return {
        "benchmark": read_json(week4_eval.BENCHMARK / "manifest.json")["version"],
        "prompt_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
        "max_steps": BUDGET.max_steps,
        "max_tokens": BUDGET.max_tokens,
        "output_limit": OUTPUT_LIMIT,
        "effort": "the default of each provider",
        "sandbox_image": image,
        "agent_sha256": hashlib.sha256(b"".join(p.read_bytes() for p in AGENT_CODE)).hexdigest(),
    }


def fix_settings(folder: Path, settings: Mapping[str, Any]) -> None:
    """Store the settings of a run, or refuse to continue it under different ones."""
    path = folder / "settings.json"
    if not path.exists():
        folder.mkdir(parents=True, exist_ok=True)
        write_json(path, settings)
    elif read_json(path) != settings:
        raise RunError(f"{folder.name} already has results under other settings; use another --out")


def _run_case(case_id: str, folder: Path, client: Any, expected: str, prompt: str, runner: Runner):
    """Run one case and store it. A reply that the model cut short is a result with an error."""
    sandbox = WatchedRunner(runner)
    meter = _Meter(client, expected, sandbox)
    spent, started = client.spent, time.monotonic()
    answer, error, stopped = "", None, None
    trace = TraceWriter(folder)
    with week4_fixture.fixture_root(case_id) as root, open_scan_tools(root, sandbox) as tools:
        offered = [tool.spec.name for tool in tools]
        try:
            with trace:
                answer = run_agent(meter, tools, prompt, BUDGET, trace).answer
            sandbox.require_working()
        except UnfinishedReply as cut:
            error = str(cut)
        except (ModelError, BudgetError, RunError) as failure:
            stopped = failure  # raised below: the tool session would wrap it in a group
    if stopped is not None:
        lost = [*_lost_costs(folder), str(client.spent - spent)]
        write_json(folder / "interrupted.json", lost)
        raise stopped
    record = {
        "answer": answer,
        "error": error,
        "trace": trace.path.name,
        "offered_tools": offered,
        "models": sorted(meter.models),
        "input_tokens": meter.input_tokens,
        "output_tokens": meter.output_tokens,
        "cost": str(client.spent - spent),
        "seconds": round(time.monotonic() - started, 1),
    }
    write_json(folder / "case.json", record)


def _lost_costs(folder: Path) -> list[str]:
    path = folder / "interrupted.json"
    return read_json(path) if path.exists() else []


@contextmanager
def only_one_run(folder: Path) -> Iterator[None]:
    with (folder / "lock").open("w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RunError(f"{folder.name} is already running") from None
        yield


def run_profile(
    name: str,
    out: Path,
    cases: Sequence[str],
    *,
    prompt: str,
    image: str,
    runner: Runner,
    open_client: Callable[[], AbstractContextManager[Any]],
) -> None:
    """Run every case that this profile has not finished yet."""
    folder = out / name
    fix_settings(folder, _settings(prompt, image))
    expected = load_profiles()[name].model
    with only_one_run(folder), open_client() as client:
        pending = [case for case in cases if not (folder / "cases" / case / "case.json").exists()]
        for number, case_id in enumerate(pending, start=1):
            _run_case(case_id, folder / "cases" / case_id, client, expected, prompt, runner)
            print(f"{name} {case_id} ({number} of {len(pending)}), ${client.spent} so far")


def load_results(out: Path, name: str, cases: Sequence[str]) -> dict[str, CaseResult]:
    """Read the finished cases of one profile."""
    results: dict[str, CaseResult] = {}
    for case_id in cases:
        folder = out / name / "cases" / case_id
        if not (folder / "case.json").exists():
            continue
        record = read_json(folder / "case.json")
        results[case_id] = CaseResult(
            run=benchmark.CaseRun(
                case_id=case_id,
                answer=record["answer"],
                events=tuple(read_trace(folder / record["trace"])),
                offered_tools=tuple(record["offered_tools"]),
            ),
            cost=sum(map(Decimal, _lost_costs(folder)), Decimal(record["cost"])),
            seconds=record["seconds"],
            input_tokens=record["input_tokens"],
            output_tokens=record["output_tokens"],
            error=record["error"],
            interrupted=len(list(folder.glob("*.jsonl"))) - 1,
        )
    return results


def check_scanners(runner: Runner, trace_dir: Path) -> None:
    """Scan one npm case without a model, so a broken sandbox is not counted against one."""
    run = week4_eval.exercise_case(
        PROBE,
        fixture_script=week4_fixture,
        grader=benchmark,
        open_tools=lambda root: open_scan_tools(root, runner),
        trace_dir=trace_dir,
    )
    check = routes.route_check(run.answer, run.events, run.offered_tools)
    if not check.accepted:
        raise RunError(f"the scanners do not work: {'; '.join(check.reasons)}")


# --- The report ---------------------------------------------------------------------------


def _complete_results(out: Path, cases: Sequence[str]) -> dict[str, dict[str, CaseResult]]:
    """All the results, or an error that names what is missing or not comparable."""
    results = {name: load_results(out, name, cases) for name in PROFILES}
    missing = [
        f"{name}: {len(done)} of {len(cases)} cases"
        for name, done in results.items()
        if len(done) < len(cases)
    ]
    if missing:
        raise RunError("the comparison is not complete; " + ", ".join(missing))
    settings = [read_json(out / name / "settings.json") for name in PROFILES]
    if any(entry != settings[0] for entry in settings):
        raise RunError("the four models did not run under the same settings")
    return results


def _model_row(name: str, results: Mapping[str, CaseResult], grade: Any) -> str:
    valid = grade.outcome != benchmark.INVALID
    rows = results.values()
    cells = [
        name,
        grade.outcome,
        f"{grade.credited}/{grade.planted}" if valid else "not valid",
        f"{grade.clean_reported}/{grade.clean_total}" if valid else "not valid",
        f"{sum(row.input_tokens for row in rows):,}",
        f"{sum(row.output_tokens for row in rows):,}",
        f"${sum(row.cost for row in rows):.4f}",
        f"{statistics.median(row.seconds for row in rows):.1f}",
        str(sum(row.error is not None for row in rows)),
        str(sum(row.interrupted for row in rows)),
    ]
    return f"| {' | '.join(cells)} |"


def _route_name(route: Any) -> str:
    return REVIEWER if route.starter == REVIEWER else f"{route.starter}, then {REVIEWER}"


def report(out: Path) -> str:
    """The cost-quality table, the routes, and the model that the rule of ADR-013 chooses."""
    manifest, labels = week4_eval.load_benchmark()
    results = _complete_results(out, manifest["cases"])
    lines = [
        "| Model | Outcome | Detected | False alarms | Input tokens | Output tokens | Cost "
        "| Median seconds | Cut-off replies | Interrupted attempts |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    grades = {
        name: benchmark.grade_profile(name, manifest, labels, [r.run for r in done.values()])
        for name, done in results.items()
    }
    lines += [_model_row(name, results[name], grade) for name, grade in grades.items()]
    for name, grade in grades.items():
        if grade.reasons:
            lines += ["", f"{name} is {grade.outcome}: {'; '.join(grade.reasons)}."]
    reviewer = results[REVIEWER]
    compared = [routes.follow(name, results[name], reviewer, labels) for name in STARTERS]
    compared.append(routes.follow(REVIEWER, reviewer, None, labels))
    lines += [
        "",
        "| Route | Missed | Human review | Sent to the reviewer | False alarms | Cost |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    lines += [
        f"| {_route_name(route)} | {route.missed} | {len(route.human_review)} "
        f"| {len(route.escalated)} | {route.false_alarms} | ${route.cost:.4f} |"
        for route in compared
    ]
    lines += [
        "",
        f"**Chosen: {_route_name(routes.best(compared))}**",
        "",
        f"The spending ledger holds ${_charged(out):.4f} for the paid models. The cost of qwen is "
        "an estimate at a reference price; nothing was billed. Each model ran once, so a small "
        "difference can be chance.",
    ]
    return "\n".join(lines)


# --- The command line ---------------------------------------------------------------------


def _plan(out: Path, cases: Sequence[str]) -> str:
    """What each profile still needs. It reads no key aloud and calls no model."""
    lines = []
    for name in PROFILES:
        done = len(load_results(out, name, cases))
        try:
            model = resolve(load_profiles()[name], synthetic_target=True).model
        except ProfileError as problem:
            lines.append(f"{name}: {str(problem).split(': ', 1)[-1]}")
            continue
        price = PRICES.get(model, QWEN_REFERENCE)
        lines.append(
            f"{name}: ready, {done} of {len(cases)} cases done; {model} at ${price.input} and "
            f"${price.output} per million tokens"
        )
    lines.append(f"cap for the paid models together: ${CAP}")
    return "\n".join(lines)


def _image_id(image: str) -> str:
    command = ["docker", "image", "inspect", "--format", "{{.Id}}", image]
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    if done.returncode != 0:
        raise RunError(f"no sandbox image {image!r}; build it with `make sandbox-build`")
    return done.stdout.strip()


def _run(arguments: argparse.Namespace, cases: Sequence[str]) -> None:
    name = arguments.profile
    if load_profiles()[name].paid and not arguments.confirm_paid:
        raise RunError(f"{name} costs money; add --confirm-paid once the author has agreed")
    prompt = arguments.prompt.read_text(encoding="utf-8") if arguments.prompt.exists() else ""
    if not prompt.strip():
        raise RunError(f"the task prompt is missing: {arguments.prompt}")
    image, runner = _image_id(IMAGE), SandboxRunner(week4_eval.SANDBOX_SCRIPT)
    with tempfile.TemporaryDirectory(prefix="week5-probe-") as folder:
        check_scanners(runner, Path(folder))
    run_profile(
        name,
        arguments.out,
        cases,
        prompt=prompt,
        image=image,
        runner=runner,
        open_client=lambda: open_client(name, arguments.out),
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compare the four Week 5 models.")
    parser.add_argument("--out", type=Path, default=OUT)
    parser.add_argument("--prompt", type=Path, default=PROMPT)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("plan")
    commands.add_parser("report")
    run = commands.add_parser("run")
    run.add_argument("profile", choices=PROFILES)
    run.add_argument("--confirm-paid", action="store_true")
    arguments = parser.parse_args(argv)
    cases = week4_eval.load_benchmark()[0]["cases"]
    try:
        if arguments.command == "run":
            _run(arguments, cases)
        else:
            print(
                _plan(arguments.out, cases)
                if arguments.command == "plan"
                else report(arguments.out)
            )
    except (RunError, BudgetError, ProfileError, ModelError) as problem:
        print(f"stopped: {problem}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
