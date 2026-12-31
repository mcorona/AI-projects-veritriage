"""Rate the rationales of the Week 5 runs by hand, blind to the model that wrote them (ADR-010).

    uv run python scripts/week5_ratings.py rate calibration
    uv run python scripts/week5_ratings.py repeat calibration
    uv run python scripts/week5_ratings.py status calibration

The author gives 0, 1, or 2 with `evals/judge/rubric.md`. Each score is stored at once, so a session
can stop at any item. The screen shows the finding, its evidence, and its rationale; it never shows
the model, the case, or a label. No command calls a model. `repeat` shows a fifth of the items
again, to measure how consistent the author is.

The instructions on the screen are in Spanish and English, because the author reads Spanish first.
The evidence and the rationale are never translated: a translation could change what is rated.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import math
import random
import sys
import textwrap
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from veritriage.grading import item_key
from veritriage.mcp.server import SCAN_TOOLS

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:  # `scripts` is a folder of this checkout, not a package
    sys.path.insert(0, str(ROOT))
week5_compare = importlib.import_module("scripts.week5_compare")

RUNS = ROOT / "evals" / "archive" / "week5-models"
OUT = ROOT / "traces" / "week5-ratings"  # published with the calibration record, once it is frozen
SEED = 20261228
SPLITS = {  # from evals/judge/calibration.md
    "calibration": [*range(1, 7), *range(25, 29)],
    "held-out": [*range(7, 25), *range(29, 33)],
}
SAMPLE = {"calibration": 24, "held-out": 60}  # fixed on 2026-12-28, before any judge call
SCORES = {"0": 0, "1": 1, "2": 2}
HELP = """\
  2  nombra la evidencia y explica por qué es un problema
     names the evidence and explains why it is a security finding
  1  es cierto pero vago: solo nombra la evidencia, o no explica
     true, but vague: it only names the evidence, or it does not explain
  0  algo falso, inventado, o que contradice la evidencia
     one claim is false, invented, or contradicts the evidence
  b  regresar a la anterior / go back      q  parar y guardar / stop and save"""


@dataclass(frozen=True)
class Item:
    """One rationale to rate. `key` names its origin and must never reach the screen."""

    id: str
    key: str
    evidence: Mapping[str, Any]
    rationale: str


# --- The items ----------------------------------------------------------------------------


def needs_judgment(item: Any, evidence: Mapping[str, Any]) -> bool:
    """Whether a person must decide; the rubric already gives 0 to every other item."""
    if item_key(item) not in evidence:
        return False
    rationale = item.get("rationale")
    return isinstance(rationale, str) and bool(rationale.strip())


def evidence_of(run: Any) -> dict[str, dict[str, Any]]:
    """The findings that the scanners reported in one run, by their key."""
    found: dict[str, dict[str, Any]] = {}
    for event in run.events:
        payload = event.payload
        if event.kind != "tool_result" or payload["name"] not in SCAN_TOOLS or not payload["ok"]:
            continue
        report = json.loads(payload["output"])
        for finding in report["findings"]:
            row = {"scanner": report["scanner"], **finding}
            found[item_key(row)] = row
    return found


def blind_items(runs: Path, split: str, seed: int) -> list[Item]:
    """The random sample of one split that the author rates, in an order the seed decides."""
    return every_item(runs, split, seed)[: SAMPLE[split]]


def every_item(runs: Path, split: str, seed: int) -> list[Item]:
    """Every rationale of one split, shuffled, so its first items are a random sample."""
    cases = [f"w4-{number:03d}" for number in SPLITS[split]]
    items: list[Item] = []
    for profile in week5_compare.PROFILES:
        for case_id, result in week5_compare.load_results(runs, profile, cases).items():
            evidence = evidence_of(result.run)
            for position, answer in enumerate(json.loads(result.run.answer)):
                if needs_judgment(answer, evidence):
                    key = f"{profile}/{case_id}/{position}"
                    digest = hashlib.sha256(f"{seed}/{key}".encode()).hexdigest()[:12]
                    row = evidence[item_key(answer)]
                    items.append(Item(digest, key, row, answer["rationale"]))
    random.Random(seed).shuffle(items)
    return items


def repeat_items(items: Sequence[Item], seed: int) -> list[Item]:
    """A fifth of the items, chosen and ordered by the seed, for the second pass."""
    return random.Random(f"repeat-{seed}").sample(list(items), math.ceil(len(items) / 5))


# --- The session --------------------------------------------------------------------------


def _printable(value: Any) -> str:
    """Text for the screen; a control character from a model or a repository is made visible."""
    text = value if isinstance(value, str) else json.dumps(value)
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)


def show(item: Item, number: int, total: int) -> str:
    """One item as the author sees it."""

    def block(label: str, value: Any) -> str:
        return textwrap.fill(
            _printable(value), 92, initial_indent=label, subsequent_indent=" " * 16
        )

    fields = [
        block(f"  {name:<14}", value)
        for name, value in item.evidence.items()
        if name != "id" and value not in (None, [], "")
    ]
    rationale = textwrap.fill(
        _printable(item.rationale), 92, initial_indent="  ", subsequent_indent="  "
    )
    return "\n".join(
        [
            f"--- {number} of {total} ---",
            "EVIDENCIA / EVIDENCE (la verdad; no la calificas)",
            *fields,
            "",
            "EXPLICACIÓN / RATIONALE (esto es lo que calificas)",
            rationale,
            "",
            HELP,
        ]
    )


def scores(path: Path) -> dict[str, int]:
    """The last score of each item; a correction replaces the score before it."""
    if not path.exists():
        return {}
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    return {row["id"]: row["score"] for row in rows}


def rate(
    items: Sequence[Item], path: Path, *, ask: Callable[[str], str] = input, force: bool = False
) -> None:
    """Ask for a score for each item that has none, and store it before the next one.

    `force` asks again for items that already have a score; the last score of an item counts.
    """
    done = {} if force else scores(path)
    position = next((n for n, item in enumerate(items) if item.id not in done), len(items))
    while position < len(items):
        print("\n" + show(items[position], position + 1, len(items)))
        typed = ask("score> ").strip()
        if typed == "q":
            break
        if typed == "b":
            position = max(position - 1, 0)
        elif typed in SCORES:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as file:
                file.write(json.dumps({"id": items[position].id, "score": SCORES[typed]}) + "\n")
            done[items[position].id] = SCORES[typed]
            position += 1
            while position < len(items) and items[position].id in done:
                position += 1  # an item that already has a score is not shown again
        else:
            print("Escribe 0, 1 o 2 (b atrás, q parar). / Type 0, 1, 2, b, or q.")


def _summary(total: int, path: Path) -> str:
    counts = Counter(scores(path).values())
    return (
        f"{counts.total()} of {total} rated: "
        f"{counts[0]} with 0, {counts[1]} with 1, {counts[2]} with 2"
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Rate the Week 5 rationales without the model.")
    parser.add_argument("command", choices=("rate", "repeat", "status", "review"))
    parser.add_argument("split", choices=SPLITS)
    parser.add_argument("keys", nargs="*", help="for review: the items to look at again")
    arguments = parser.parse_args(argv)
    all_items = blind_items(RUNS, arguments.split, SEED)
    items, path = all_items, OUT / f"{arguments.split}.jsonl"
    if arguments.command == "repeat":
        if len(scores(path)) < len(items):
            print(
                f"first rate the {len(items)} items; {_summary(len(items), path)}", file=sys.stderr
            )
            return 1
        items, path = repeat_items(items, SEED), OUT / f"{arguments.split}-repeat.jsonl"
    elif arguments.command == "review":
        by_key = {item.key: item for item in all_items}
        unknown = [key for key in arguments.keys if key not in by_key]
        if unknown or not arguments.keys:
            print(f"unknown item: {' '.join(unknown) or '(none given)'}", file=sys.stderr)
            return 1
        rate([by_key[key] for key in arguments.keys], path, force=True)
    elif arguments.command == "rate":
        rate(items, path)
    print(_summary(len(items), path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
