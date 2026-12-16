"""Check a model's argument object against a tool's schema before the tool runs.

A property is a string (the default), with optional `maxLength` and `enum`, or an integer, with
optional `minimum` and `maximum`; `required` lists the mandatory ones. Anything else in the
arguments is refused, so a model cannot pass a field the tool did not declare, even when the schema
sent to the provider omits `additionalProperties`. Types are strict: "7" and true are not integers.
A schema type this check does not know fails closed.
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
        rule = properties[name]
        kind = rule.get("type", "string")
        if kind not in _CHECKS:
            raise ValueError(f"unsupported schema type {kind!r} for argument {name!r}")
        _CHECKS[kind](name, value, rule)


def _check_integer(name: str, value: Any, rule: dict[str, Any]) -> None:
    if type(value) is not int:  # bool is a subclass of int; true is not a number here
        raise ToolError(f"argument {name!r} must be an integer")
    if "minimum" in rule and value < rule["minimum"]:
        raise ToolError(f"argument {name!r} must be at least {rule['minimum']}")
    if "maximum" in rule and value > rule["maximum"]:
        raise ToolError(f"argument {name!r} must be at most {rule['maximum']}")


def _check_string(name: str, value: Any, rule: dict[str, Any]) -> None:
    if not isinstance(value, str):
        raise ToolError(f"argument {name!r} must be a string")
    if "maxLength" in rule and len(value) > rule["maxLength"]:
        raise ToolError(f"argument {name!r} is longer than {rule['maxLength']} characters")
    if "enum" in rule and value not in rule["enum"]:
        raise ToolError(f"argument {name!r} must be one of: {', '.join(rule['enum'])}")


_CHECKS = {"string": _check_string, "integer": _check_integer}
