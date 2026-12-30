"""Run the paid judge on the Week 5 rationales and compare it with the author (ADR-010).

    uv run python scripts/week5_judge.py plan
    uv run --env-file .env python scripts/week5_judge.py run calibration --confirm-paid
    uv run python scripts/week5_judge.py report calibration

One call scores all the findings of one answer. `run` stores each call when it ends, so running it
again never pays twice for the same one, and it never prints a score. Both commands wait until the
author has finished the two passes of `scripts/week5_ratings.py`. The held-out split runs once,
after a finished calibration with the same prompt, rubric, and parameters.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import importlib
import json
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass
from decimal import Decimal
from fractions import Fraction
from pathlib import Path
from typing import Any

from veritriage.llm.anthropic import API_VERSION
from veritriage.llm.budget import BudgetError, open_paid_client
from veritriage.llm.client import Message, ModelError, UnfinishedReply
from veritriage.llm.profiles import ProfileError, load_profiles, resolve

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:  # `evals` and `scripts` are folders of this checkout, not packages
    sys.path.insert(0, str(ROOT))
agreement = importlib.import_module("evals.graders.agreement")
week5_compare = importlib.import_module("scripts.week5_compare")
week5_ratings = importlib.import_module("scripts.week5_ratings")
RunError = week5_compare.RunError

PROMPT = ROOT / "evals" / "judge" / "prompt.md"
RUBRIC = ROOT / "evals" / "judge" / "rubric.md"
OUT = ROOT / "traces" / "week5-judge"
LEDGER = ROOT / "traces" / "judge-ledger.jsonl"
HELD_OUT = ROOT / "traces" / "week5-judge-held-out.json"  # the only held-out run, for every --out
CAP = Decimal(5)  # US dollars, separate from the cap of the four models (ADR-010)
PROFILE = "anthropic"
OUTPUT_LIMIT = 4_096
EFFORT = "medium"


@dataclass(frozen=True)
class Task:
    """One call: every item of one answer. `name` is the origin and must never reach the judge."""

    name: str
    answer: str
    evidence: str


# --- What the judge receives --------------------------------------------------------------


def rubric_text() -> str:
    """The rubric without its protocol, which names the case families and the held-out split."""
    text, protocol, _ = RUBRIC.read_text(encoding="utf-8").partition("## Calibration protocol")
    if not protocol:
        raise RunError("the rubric has no protocol section to leave out")
    return text.strip()


def judge_tasks(split: str) -> list[Task]:
    """One task for each answer that holds at least one item of the author's sample."""
    items = week5_ratings.blind_items(week5_ratings.RUNS, split, week5_ratings.SEED)
    sampled = sorted({tuple(item.key.split("/")[:2]) for item in items})
    tasks: list[Task] = []
    for profile in week5_compare.PROFILES:
        cases = [case_id for name, case_id in sampled if name == profile]
        results = week5_compare.load_results(week5_ratings.RUNS, profile, cases)
        for case_id, result in results.items():
            evidence = [
                {name: value for name, value in finding.items() if name != "id"}
                for finding in week5_ratings.evidence_of(result.run).values()
            ]
            # JSON again, so a line break in a rationale cannot start another block.
            answer = json.dumps(json.loads(result.run.answer))
            tasks.append(Task(f"{profile}-{case_id}", answer, json.dumps(evidence)))
    return tasks


def messages_for(task: Task) -> list[Message]:
    blocks = f"RUBRIC\n{rubric_text()}\n\nANSWER\n{task.answer}\n\nEVIDENCE\n{task.evidence}"
    return [
        Message(role="system", content=PROMPT.read_text(encoding="utf-8")),
        Message(role="user", content=blocks),
    ]


# --- One run ------------------------------------------------------------------------------


@contextmanager
def open_judge(out: Path) -> Iterator[Any]:
    """The paid judge. Without its ledger, the cap would start again from zero."""
    if not LEDGER.exists() and any(out.glob("*/*-w4-*.json")):
        raise RunError(f"the judge has scores, but its spending ledger is gone: {LEDGER}")
    resolved = resolve(load_profiles()[PROFILE], synthetic_target=True)
    options = {"max_tokens": OUTPUT_LIMIT, "effort": EFFORT}
    with open_paid_client(resolved, LEDGER, CAP, **options) as client:
        yield client


def _settings() -> dict[str, Any]:
    def digest(text: str) -> str:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    tasks = [dataclasses.astuple(t) for split in week5_ratings.SPLITS for t in judge_tasks(split)]
    return {
        "model": load_profiles()[PROFILE].model,
        "api_version": API_VERSION,
        "prompt_sha256": digest(PROMPT.read_text(encoding="utf-8")),
        "rubric_sha256": digest(RUBRIC.read_text(encoding="utf-8")),
        "rubric_sent_sha256": digest(rubric_text()),
        "answers_sha256": digest(json.dumps(tasks)),
        "sample": week5_ratings.SAMPLE,
        "seed": week5_ratings.SEED,
        "effort": EFFORT,
        "output_limit": OUTPUT_LIMIT,
    }


def _check_held_out(out: Path, settings: Mapping[str, Any]) -> None:
    """Allow one held-out run, after a finished calibration with the same settings."""
    _ratings("calibration")
    _judge_scores("calibration", out)
    if week5_compare.read_json(out / "calibration" / "settings.json") != settings:
        raise RunError("the settings are not the ones of the calibration")
    run = {"out": str(out.resolve()), "settings": settings}
    if not HELD_OUT.exists():
        week5_compare.write_json(HELD_OUT, run)
    elif week5_compare.read_json(HELD_OUT) != run:
        raise RunError("the held-out split already had its only run; another one needs new data")


def _check_settings(split: str, out: Path) -> None:
    settings = _settings()
    if split != "calibration":
        _check_held_out(out, settings)
    week5_compare.fix_settings(out / split, settings)


def _read_scores(text: str, items: int) -> list[int] | None:
    """The scores of a reply that is exactly one array with a valid integer for each item."""
    try:
        scores = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(scores, list) or len(scores) != items:
        return None
    if any(type(score) is not int or score not in agreement.SCALE for score in scores):
        return None
    return scores  # exactly one integer in 0..2 for each item, and nothing else


def _ask(task: Task, client: Any) -> dict[str, Any]:
    """Make one call. A reply without valid scores is a failed call of the judge, not a score."""
    spent, scores, error, text = client.spent, None, None, ""
    try:
        reply = client.complete(messages_for(task), [])
        text, usage, model = reply.text, reply.usage, reply.model
    except UnfinishedReply as cut:
        usage, model, error = cut.usage, cut.model, str(cut)
    if not week5_compare.is_model(load_profiles()[PROFILE].model, model):
        raise RunError(f"another model answered: {model!r}")
    if error is None:
        scores = _read_scores(text, len(json.loads(task.answer)))
        error = None if scores is not None else "the reply is not one valid score for each item"
    return {
        "scores": scores,
        "error": error,
        "reply": text,
        "model": model,
        "usage": None if usage is None else dataclasses.asdict(usage),
        "cost": str(client.spent - spent),
    }


def run_split(
    split: str, out: Path, *, open_client: Callable[[], AbstractContextManager[Any]]
) -> None:
    """Score every answer of the split that has no stored call yet.

    The author finishes both passes first, so no rating can be influenced by the judge.
    """
    folder = out / split
    _ratings(split)
    _check_settings(split, out)
    tasks = judge_tasks(split)
    with week5_compare.only_one_run(folder), open_client() as client:
        for number, task in enumerate(tasks, start=1):
            path = folder / f"{task.name}.json"
            if not path.exists():
                week5_compare.write_json(path, _ask(task, client))
            print(f"{number} of {len(tasks)}, ${client.spent:.2f} so far")


# --- The comparison -----------------------------------------------------------------------


def _ratings(split: str) -> tuple[list[Any], dict[str, int], dict[str, int]]:
    """The items and the two passes of the author, or an error while either is incomplete."""
    items = week5_ratings.blind_items(week5_ratings.RUNS, split, week5_ratings.SEED)
    repeated = week5_ratings.repeat_items(items, week5_ratings.SEED)
    first = week5_ratings.scores(week5_ratings.OUT / f"{split}.jsonl")
    second = week5_ratings.scores(week5_ratings.OUT / f"{split}-repeat.jsonl")
    for name, done, wanted in (("first", first, items), ("second", second, repeated)):
        rated = sum(item.id in done for item in wanted)
        if rated < len(wanted):
            raise RunError(
                f"the judge waits for the author: the {name} {split} pass of the author has "
                f"{rated} of {len(wanted)} ratings"
            )
    return items, first, second


def _judge_scores(split: str, out: Path) -> tuple[dict[str, int], int, int]:
    """The score of each item by its key, the failed calls, and all the calls."""
    tasks = judge_tasks(split)
    paths = [out / split / f"{task.name}.json" for task in tasks]
    done = [path for path in paths if path.exists()]
    if len(done) < len(paths):
        raise RunError(f"the {split} run of the judge has {len(done)} of {len(paths)} answers")
    scores: dict[str, int] = {}
    failed = 0
    for path in paths:
        record = week5_compare.read_json(path)
        failed += record["scores"] is None
        profile, case_id = path.stem.rsplit("-w4-", 1)
        for position, score in enumerate(record["scores"] or ()):
            scores[f"{profile}/w4-{case_id}/{position}"] = score
    return scores, failed, len(paths)


def _rate(value: Fraction | None) -> str:
    return "undefined" if value is None else f"{float(value):.3f}"


def _agreement_lines(result: Any) -> list[str]:
    header = ["| Judge \\ Author | 0 | 1 | 2 | Total |", "|---|---:|---:|---:|---:|"]
    rows = [
        f"| {score} | {' | '.join(map(str, row))} | {sum(row)} |"
        for score, row in enumerate(result.table)
    ]
    agreed = sum(result.table[score][score] for score in agreement.SCALE)
    caught = result.low_items - result.table[2][0] - result.table[2][1]
    return [
        *header,
        *rows,
        "",
        f"Exact agreement: {agreed} of {result.items} ({_rate(result.exact)}); needs 0.80",
        f"Low scores caught: {caught} of {result.low_items} ({_rate(result.low_captured)}); "
        "needs 0.75",
        f"Quadratic weighted kappa: {_rate(result.kappa)}",
        f"Outcome: {result.outcome}",
    ]


def _case_lines(rows: Sequence[tuple[str, int, int]]) -> list[str]:
    by_case: dict[str, list[bool]] = {}
    for key, judge, author in rows:
        by_case.setdefault(key.split("/")[1], []).append(judge == author)
    return [f"- {case}: {sum(same)} of {len(same)}" for case, same in sorted(by_case.items())]


def report(split: str, out: Path) -> str:
    """The table, the criterion, and every disagreement; it needs all the ratings first."""
    items, first, second = _ratings(split)
    judged, failed, calls = _judge_scores(split, out)
    rows = [(i.key, judged[i.key], first[i.id]) for i in items if i.key in judged]
    pairs = [(judge, author) for _, judge, author in rows]
    result = agreement.compare(pairs, sample=len(items))
    lost = sorted(f"- {item.key}" for item in items if item.key not in judged)
    stable = sum(first[item] == score for item, score in second.items())
    disagreements = [
        f"- {key}: judge {judge}, author {author}"
        for key, judge, author in sorted(rows)
        if judge != author
    ]
    return "\n".join(
        [
            *_agreement_lines(result),
            f"Items compared: {len(rows)} of {len(items)}; needs 90%",
            f"Same rating in the second pass: {stable} of {len(second)}",
            f"Judge calls without a score: {failed} of {calls}",
            "",
            "Items without a judge score:",
            *(lost or ["- none"]),
            "",
            "Exact agreement by case:",
            *_case_lines(rows),
            "",
            "Disagreements:",
            *(disagreements or ["- none"]),
        ]
    )


# --- The command line ---------------------------------------------------------------------


def _plan(out: Path) -> str:
    lines = [f"judge: {load_profiles()[PROFILE].model}, cap ${CAP}"]
    for split in week5_ratings.SPLITS:
        tasks = judge_tasks(split)
        done = sum((out / split / f"{task.name}.json").exists() for task in tasks)
        lines.append(f"{split}: {done} of {len(tasks)} calls done")
    return "\n".join(lines)


def _dispatch(arguments: argparse.Namespace) -> None:
    if arguments.command == "plan":
        print(_plan(arguments.out))
    elif arguments.command == "report":
        print(report(arguments.split, arguments.out))
    elif not arguments.confirm_paid:
        raise RunError("the judge costs money; add --confirm-paid once the author has agreed")
    else:
        out = arguments.out
        run_split(arguments.split, out, open_client=lambda: open_judge(out))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Calibrate the judge of the rationales.")
    parser.add_argument("--out", type=Path, default=OUT)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("plan")
    commands.add_parser("report").add_argument("split", choices=week5_ratings.SPLITS)
    run = commands.add_parser("run")
    run.add_argument("split", choices=week5_ratings.SPLITS)
    run.add_argument("--confirm-paid", action="store_true")
    try:
        _dispatch(parser.parse_args(argv))
    except (RunError, BudgetError, ProfileError, ModelError) as problem:
        print(f"stopped: {problem}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
