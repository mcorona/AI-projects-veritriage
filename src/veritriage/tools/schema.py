"""Check a model's argument object against a tool's schema before the tool runs.

Phase 0 schemas use only string properties, each optionally with `maxLength`, and optionally
`required` and `enum`. Anything else in the arguments is refused, so a model cannot pass a field
the tool did not declare, even when the schema sent to the provider omits `additionalProperties`.
"""

from __future__ import annotations

from typing import Any

from veritriage.tools import ToolError


def check_arguments(schema: dict[str, Any], arguments: dict[str, Any]) -> None:
    """Return None if `arguments` matches `schema`; raise ToolError with the rule otherwise."""
    properties = schema["properties"]
    unknown = sorted(set(arguments) - set(properties))
    if unknown:
        raise ToolError(f"unknown argument(s): {', '.join(unknown)}")
    missing = [name for name in schema.get("required", []) if name not in arguments]
    if missing:
        raise ToolError(f"missing required argument(s): {', '.join(missing)}")
    for name, value in arguments.items():
        _check_string(name, value, properties[name])


def _check_string(name: str, value: Any, rule: dict[str, Any]) -> None:
    if not isinstance(value, str):
        raise ToolError(f"argument {name!r} must be a string")
    if "maxLength" in rule and len(value) > rule["maxLength"]:
        raise ToolError(f"argument {name!r} is longer than {rule['maxLength']} characters")
    if "enum" in rule and value not in rule["enum"]:
        raise ToolError(f"argument {name!r} must be one of: {', '.join(rule['enum'])}")
