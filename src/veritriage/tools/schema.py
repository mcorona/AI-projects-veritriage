"""Check a model's argument object against a tool's schema before the tool runs.

Phase 0 schemas use only string properties, each with a length limit, and `required` and `enum`.
Anything else in the arguments is refused, so a model cannot pass a field the tool did not declare.
"""

from __future__ import annotations

from typing import Any


def check_arguments(schema: dict[str, Any], arguments: dict[str, Any]) -> None:
    """Return None if `arguments` matches `schema`; raise ToolError with the rule otherwise."""
    raise NotImplementedError
