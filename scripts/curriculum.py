"""Validate, render and review the living curriculum (ADR-001).

curriculum/curriculum.yaml is the single source of truth. This script:

    render   writes curriculum/README.md, curriculum/RADAR.md and the progress block of README.md
    check    validates the YAML and fails if any generated file drifts from it (CI runs this)
    stale    lists the tools whose review date has passed (the quarterly review runs this)

Usage:
    uv run python scripts/curriculum.py render
    uv run python scripts/curriculum.py check
    uv run python scripts/curriculum.py stale [--today YYYY-MM-DD] [--format text|markdown|github]
"""

from __future__ import annotations

import argparse
import datetime as dt
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "curriculum" / "curriculum.yaml"
PROGRAM_MD = ROOT / "curriculum" / "README.md"
RADAR_MD = ROOT / "curriculum" / "RADAR.md"
README_MD = ROOT / "README.md"

PROGRESS_START = "<!-- progress:start -->"
PROGRESS_END = "<!-- progress:end -->"

RINGS = ("adopt", "trial", "assess", "hold")
RING_MEANING = {
    "adopt": "Used in the program by default",
    "trial": "Used in one lab; replaceable if a better option appears",
    "assess": "Studied, not yet built on",
    "hold": "Kept out for now, with the reason recorded",
}
STATUSES = ("planned", "in-progress", "done")
STATUS_LABEL = {"planned": "Planned", "in-progress": "In progress", "done": "Done"}
GENERATED = "<!-- Generated from curriculum/curriculum.yaml by `make curriculum`. Do not edit. -->"


class CurriculumError(ValueError):
    """The YAML breaks a rule of the schema."""


def load(path: Path = SOURCE) -> dict:
    with path.open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    validate(data)
    return data


def _date(value: object, where: str) -> dt.date:
    if isinstance(value, dt.date):
        return value
    raise CurriculumError(f"{where}: expected a date (YYYY-MM-DD), got {value!r}")


def validate(data: dict) -> None:
    """Fail loudly on anything the renderers or the review would silently get wrong."""
    for key in ("program", "phases", "tools"):
        if key not in data:
            raise CurriculumError(f"missing top-level key: {key}")

    program = data["program"]
    _date(program.get("released"), "program.released")
    months = program.get("review_months", [])
    if not months or any(m not in range(1, 13) for m in months):
        raise CurriculumError("program.review_months: give the months (1-12) of the review")
    total_weeks = program["pace"]["weeks"]

    covered: list[int] = []
    for phase in data["phases"]:
        where = f"phase {phase.get('id')}"
        if phase.get("status") not in STATUSES:
            raise CurriculumError(f"{where}: status must be one of {STATUSES}")
        first, last = phase["weeks"]
        if first > last:
            raise CurriculumError(f"{where}: weeks run backwards")
        covered.extend(range(first, last + 1))
        for lab in phase.get("labs", []):
            if not first <= lab["week"] <= last:
                raise CurriculumError(f"{where}: lab in week {lab['week']} is outside the phase")
        if not phase.get("exit_test"):
            raise CurriculumError(f"{where}: every phase needs an exit test")
        if phase["status"] == "done" and not phase.get("evidence"):
            raise CurriculumError(f"{where}: a done phase must link its evidence")
    if covered != list(range(1, total_weeks + 1)):
        raise CurriculumError(f"phases must cover weeks 1..{total_weeks} once, in order")

    phase_ids = {p["id"] for p in data["phases"]}
    names: set[str] = set()
    for tool in data["tools"]:
        where = f"tool {tool.get('name')!r}"
        if tool["name"] in names:
            raise CurriculumError(f"{where}: duplicated")
        names.add(tool["name"])
        if tool.get("ring") not in RINGS:
            raise CurriculumError(f"{where}: ring must be one of {RINGS}")
        if not set(tool.get("phases", [])) <= phase_ids:
            raise CurriculumError(f"{where}: refers to a phase that does not exist")
        if not str(tool.get("source", "")).startswith("https://"):
            raise CurriculumError(f"{where}: needs an https source")
        reviewed = _date(tool.get("last_reviewed"), f"{where}.last_reviewed")
        due = _date(tool.get("review_by"), f"{where}.review_by")
        if due < reviewed:
            raise CurriculumError(f"{where}: review_by is before last_reviewed")


def _weeks(phase: dict) -> str:
    first, last = phase["weeks"]
    return f"Week {first}" if first == last else f"Weeks {first}-{last}"


def render_program(data: dict) -> str:
    p = data["program"]
    pace = p["pace"]
    hours = pace["hours_per_week"] * pace["weeks"]
    out = [
        GENERATED,
        "",
        f"# {p['name']}",
        "",
        f"Version {p['version']}, released {p['released'].isoformat()}. "
        f"{pace['weeks']} weeks at {pace['hours_per_week']} hours a week ({hours} hours), "
        "built around one project, VeriTriage, that grows in every phase.",
        "",
        "| Pace | Hours a week | Weeks |",
        "|---|---|---|",
        f"| Recommended | {pace['hours_per_week']} | {pace['weeks']} |",
    ]
    out += [
        f"| {alt['name']} | {alt['hours_per_week']} | {alt['weeks']} |"
        for alt in p.get("alternative_paces", [])
    ]
    for phase in data["phases"]:
        out += [
            "",
            f"## Phase {phase['id']}: {phase['title']} ({_weeks(phase)})",
            "",
            f"**Status:** {STATUS_LABEL[phase['status']]}"
            + (f" ([evidence]({phase['evidence']}))" if phase.get("evidence") else ""),
            "",
            "**Durable core:** " + "; ".join(phase["durable"]) + ".",
            "",
            "| Week | Topic | Lab | Deliverable |",
            "|---|---|---|---|",
        ]
        out += [
            f"| {lab['week']} | {lab['topic']} | {lab['lab']} | {lab['deliverable']} |"
            for lab in phase["labs"]
        ]
        out += ["", f"**Exit test:** {phase['exit_test']}."]
    out += [
        "",
        "## Tools",
        "",
        "Every framework, protocol and model the labs use is listed with its review date in the",
        "[technology radar](RADAR.md). When one is replaced, the lab and its exit test stay.",
        "",
    ]
    return "\n".join(out)


def render_radar(data: dict) -> str:
    p = data["program"]
    months = ", ".join(dt.date(2000, m, 1).strftime("%B") for m in p["review_months"])
    out = [
        GENERATED,
        "",
        "# Technology radar",
        "",
        "The volatile layer of the program: every tool is reviewed by its date, and the quarterly",
        f"review (first week of {months}) opens an issue listing the overdue ones.",
        "",
        "| Ring | Meaning |",
        "|---|---|",
    ]
    out += [f"| {ring.capitalize()} | {RING_MEANING[ring]} |" for ring in RINGS]
    for ring in RINGS:
        tools = [t for t in data["tools"] if t["ring"] == ring]
        if not tools:
            continue
        out += [
            "",
            f"## {ring.capitalize()}",
            "",
            "| Tool | Category | Phases | Why | Reviewed | Review by |",
            "|---|---|---|---|---|---|",
        ]
        for t in sorted(tools, key=lambda t: (t["category"], t["name"])):
            phases = ", ".join(str(x) for x in t["phases"])
            out.append(
                f"| [{t['name']}]({t['source']}) | {t['category']} | {phases} | {t['why']} "
                f"| {t['last_reviewed'].isoformat()} | {t['review_by'].isoformat()} |"
            )
    out.append("")
    return "\n".join(out)


def render_progress(data: dict) -> str:
    out = [
        PROGRESS_START,
        "",
        "| Phase | Weeks | Focus | Status |",
        "|---|---|---|---|",
    ]
    for phase in data["phases"]:
        first, last = phase["weeks"]
        weeks = str(first) if first == last else f"{first}-{last}"
        status = STATUS_LABEL[phase["status"]]
        if phase.get("evidence"):
            status = f"[{status}]({phase['evidence']})"
        out.append(f"| {phase['id']} | {weeks} | {phase['title']} | {status} |")
    p = data["program"]
    out += [
        "",
        f"Program version {p['version']} ({p['released'].isoformat()}); generated from "
        "[`curriculum/curriculum.yaml`](curriculum/curriculum.yaml).",
        "",
        PROGRESS_END,
    ]
    return "\n".join(out)


def splice_progress(readme: str, block: str) -> str:
    start, end = readme.find(PROGRESS_START), readme.find(PROGRESS_END)
    if start == -1 or end == -1 or end < start:
        raise CurriculumError("README.md has no progress markers")
    return readme[:start] + block + readme[end + len(PROGRESS_END) :]


def expected_files(data: dict) -> dict[Path, str]:
    readme = README_MD.read_text(encoding="utf-8")
    return {
        PROGRAM_MD: render_program(data),
        RADAR_MD: render_radar(data),
        README_MD: splice_progress(readme, render_progress(data)),
    }


def stale_tools(data: dict, today: dt.date) -> list[dict]:
    return [t for t in data["tools"] if t["review_by"] < today]


def cmd_render(_: argparse.Namespace) -> int:
    for path, text in expected_files(load()).items():
        path.write_text(text, encoding="utf-8")
        print(f"wrote {path.relative_to(ROOT)}")
    return 0


def cmd_check(_: argparse.Namespace) -> int:
    drift = [
        path.relative_to(ROOT)
        for path, text in expected_files(load()).items()
        if not path.exists() or path.read_text(encoding="utf-8") != text
    ]
    if drift:
        print("out of date, run `make curriculum`: " + ", ".join(map(str, drift)), file=sys.stderr)
        return 1
    print("curriculum: valid, generated files in sync")
    return 0


def cmd_stale(args: argparse.Namespace) -> int:
    today = dt.date.fromisoformat(args.today) if args.today else dt.date.today()
    overdue = stale_tools(load(), today)
    if args.format == "markdown":
        if overdue:
            print(f"{len(overdue)} tool(s) past their review date as of {today.isoformat()}:\n")
            print("| Tool | Ring | Review by | Source |\n|---|---|---|---|")
            for t in overdue:
                print(
                    f"| {t['name']} | {t['ring']} | {t['review_by'].isoformat()} | {t['source']} |"
                )
        else:
            print(f"No tool is past its review date as of {today.isoformat()}.")
        print(
            "\nFor each entry: confirm it is still current, move its ring with a short note, or"
            " replace it (the lab and its exit test stay). Then update `last_reviewed` and"
            " `review_by`, bump `program.version`, run `make curriculum` and note it in"
            " CHANGELOG.md."
        )
    else:
        for t in overdue:
            line = f"{t['name']}: review was due {t['review_by'].isoformat()}"
            print(f"::warning title=Curriculum review::{line}" if args.format == "github" else line)
        if not overdue and args.format == "text":
            print("no tool is past its review date")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("render").set_defaults(func=cmd_render)
    sub.add_parser("check").set_defaults(func=cmd_check)
    stale = sub.add_parser("stale")
    stale.add_argument("--today", help="date to compare against (default: today)")
    stale.add_argument("--format", choices=("text", "markdown", "github"), default="text")
    stale.set_defaults(func=cmd_stale)
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except CurriculumError as err:
        print(f"curriculum.yaml: {err}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
