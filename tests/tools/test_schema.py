"""The argument check every tool call passes, in the agent loop and in the MCP server alike.

The MCP SDK's high-level server drops unknown arguments and coerces "7" and True into integers;
this check refuses all three, so the server uses it instead of the SDK's validation.
"""

from __future__ import annotations

import pytest

from veritriage.tools import ToolError
from veritriage.tools.schema import check_arguments

SCAN_SCHEMA = {
    "type": "object",
    "properties": {
        "path": {"type": "string", "maxLength": 255},
        "limit": {"type": "integer", "minimum": 1, "maximum": 50},
    },
    "required": ["path"],
    "additionalProperties": False,
}


def test_valid_arguments_pass():
    assert check_arguments(SCAN_SCHEMA, {"path": "src"}) is None
    assert check_arguments(SCAN_SCHEMA, {"path": "src", "limit": 1}) is None
    assert check_arguments(SCAN_SCHEMA, {"path": "src", "limit": 50}) is None


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        ({"path": "src", "evil": "x"}, "unknown argument"),
        ({}, "missing required"),
        ({"path": 5}, "'path' must be a string"),
        ({"path": "x" * 256}, "longer than 255"),
        ({"path": "src", "limit": "7"}, "'limit' must be an integer"),
        # bool is a subclass of int in Python; a model sending true did not mean 1.
        ({"path": "src", "limit": True}, "'limit' must be an integer"),
        ({"path": "src", "limit": 7.0}, "'limit' must be an integer"),
        ({"path": "src", "limit": 0}, "'limit' must be at least 1"),
        ({"path": "src", "limit": 51}, "'limit' must be at most 50"),
    ],
)
def test_invalid_arguments_are_refused_with_the_rule_they_broke(arguments, message):
    with pytest.raises(ToolError, match=message):
        check_arguments(SCAN_SCHEMA, arguments)


def test_an_enum_still_restricts_a_string():
    schema = {"properties": {"scanner": {"type": "string", "enum": ["semgrep", "gitleaks"]}}}

    assert check_arguments(schema, {"scanner": "semgrep"}) is None
    with pytest.raises(ToolError, match="must be one of: semgrep, gitleaks"):
        check_arguments(schema, {"scanner": "bandit"})


def test_a_property_without_a_type_is_a_string_as_in_phase_0():
    schema = {"properties": {"pattern": {"maxLength": 3}}}

    assert check_arguments(schema, {"pattern": "abc"}) is None
    with pytest.raises(ToolError, match="must be a string"):
        check_arguments(schema, {"pattern": 3})


def test_a_schema_type_the_check_does_not_know_fails_closed():
    # A tool author's mistake must not let an unchecked value through.
    schema = {"properties": {"flags": {"type": "array"}}}

    with pytest.raises(ValueError, match="unsupported schema type 'array'"):
        check_arguments(schema, {"flags": []})
