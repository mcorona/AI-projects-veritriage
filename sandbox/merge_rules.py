"""Merge the vendored Semgrep rule files into one JSON rules file, at image build time.

Semgrep parses each rule file on its own: with 688 files, loading the rules took about 106 seconds
on the sandbox's single CPU, while the scan itself took 0.3 seconds. One merged file loads in about
2 seconds. Each id is prefixed with its directory, as Semgrep does when it loads a directory, so
the same id may live in two directories; a duplicate or missing id still fails the build.

Usage: python merge_rules.py <rules-directory> <output.json>
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

Loader = Callable[[str], Any]
_RULE_SUFFIXES = (".yaml", ".yml")
_TEST_SUFFIXES = (".test.yaml", ".test.yml")


def collect(root: Path) -> list[Path]:
    """The rule files under `root`, sorted; Semgrep's test files are not rules."""
    return sorted(
        path
        for path in root.rglob("*")
        if path.is_file()
        and path.name.endswith(_RULE_SUFFIXES)
        and not path.name.endswith(_TEST_SUFFIXES)
    )


def sources(root: Path) -> list[tuple[str, str]]:
    """Each rule file's text with its namespace: its directory under `root`, dotted."""
    return [
        (".".join(path.relative_to(root).parent.parts), path.read_text(encoding="utf-8"))
        for path in collect(root)
    ]


def merge(sources: Iterable[tuple[str, str]], load: Loader) -> list[dict[str, Any]]:
    """Every rule of every rule file, in order, its id prefixed by its namespace.

    This is how Semgrep names rules loaded from a directory, so the same id may live in two
    directories. A YAML file with no rules list is skipped.
    """
    rules: list[dict[str, Any]] = []
    seen: set[str] = set()
    for namespace, text in sources:
        for rule in _rules_of(load(text)):
            full_id = _namespaced_id(namespace, rule)
            if full_id in seen:
                raise ValueError(f"duplicate rule id: {full_id}")
            seen.add(full_id)
            rules.append({**rule, "id": full_id})
    return rules


def _rules_of(document: Any) -> list[Any]:
    if isinstance(document, dict) and isinstance(document.get("rules"), list):
        return document["rules"]
    return []


def _namespaced_id(namespace: str, rule: Any) -> str:
    rule_id = rule.get("id") if isinstance(rule, dict) else None
    if not rule_id:
        raise ValueError("rule without an id")
    return f"{namespace}.{rule_id}" if namespace else rule_id


def main(argv: list[str], load: Loader) -> int:
    if len(argv) != 2:
        print("usage: merge_rules.py <rules-directory> <output.json>", file=sys.stderr)
        return 2
    root, out = Path(argv[0]), Path(argv[1])
    found = sources(root)
    rules = merge(found, load)
    if not rules:
        print(f"no rules found under {root}", file=sys.stderr)
        return 1
    out.write_text(json.dumps({"rules": rules}), encoding="utf-8")
    print(f"merged {len(rules)} rules from {len(found)} files")
    return 0


if __name__ == "__main__":
    from ruamel.yaml import YAML  # Semgrep's own YAML library; the only one in the image

    sys.exit(main(sys.argv[1:], load=YAML(typ="safe", pure=True).load))
