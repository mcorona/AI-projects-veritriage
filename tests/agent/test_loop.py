"""The agent loop: budgets, the tool boundary, and the trace. A scripted model stands in for the gateway."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from veritriage.agent.loop import Budget, RunResult, run_agent
from veritriage.llm.client import Message, Reply, ToolCall, ToolSpec
from veritriage.tools import Tool, ToolError
from veritriage.trace import TraceWriter, read_trace

READ_FILE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"path": {"type": "string", "maxLength": 255}},
    "required": ["path"],
    "additionalProperties": False,
}


class ScriptedClient:
    """A model that answers from a script and keeps every conversation it was shown."""

    def __init__(self, replies: Sequence[Reply]) -> None:
        self._replies = list(replies)
        self.seen: list[list[Message]] = []

    def complete(self, messages: Sequence[Message], tools: Sequence[ToolSpec]) -> Reply:
        self.seen.append(list(messages))
        if not self._replies:
            raise AssertionError("the loop called the model more often than the script allows")
        return self._replies.pop(0)


def answer(text: str, tokens: int = 10) -> Reply:
    return Reply(text=text, tool_calls=(), total_tokens=tokens)


def call(name: str, arguments: str, *, tokens: int = 10, call_id: str = "c1") -> Reply:
    tool_call = ToolCall(id=call_id, name=name, arguments=arguments)
    return Reply(text="", tool_calls=(tool_call,), total_tokens=tokens)


def read_tool(output: str = "print('hi')", failure: str | None = None) -> tuple[Tool, list[Any]]:
    """A read_file tool that records each call it receives, and can be made to fail."""
    received: list[Any] = []

    def run(arguments: dict[str, Any]) -> str:
        received.append(arguments)
        if failure is not None:
            raise ToolError(failure)
        return output

    spec = ToolSpec(name="read_file", description="Read one file.", parameters=READ_FILE_SCHEMA)
    return Tool(spec=spec, run=run), received


def run_loop(
    client: ScriptedClient, tools: Sequence[Tool], budget: Budget, directory: Path
) -> tuple[RunResult, Path]:
    with TraceWriter(directory) as trace:
        result = run_agent(client, tools, "Review this repository.", budget, trace)
    return result, trace.path


def tool_messages(conversation: Sequence[Message]) -> list[Message]:
    return [message for message in conversation if message.role == "tool"]


def test_finishes_when_the_model_answers_without_a_tool_call(tmp_path):
    client = ScriptedClient([answer("No injection found.")])

    result, _ = run_loop(client, [], Budget(max_steps=3, max_tokens=1_000), tmp_path)

    assert result == RunResult(outcome="finished", answer="No injection found.", steps=1, tokens=10)


def test_runs_a_requested_tool_and_returns_its_result_to_the_model(tmp_path):
    tool, received = read_tool(output="print('hi')")
    client = ScriptedClient([call("read_file", '{"path": "app.py"}'), answer("Done.")])

    result, _ = run_loop(client, [tool], Budget(max_steps=3, max_tokens=1_000), tmp_path)

    assert received == [{"path": "app.py"}]
    assert result.outcome == "finished"
    [reply] = [m for m in client.seen[1] if m.role == "tool"]
    assert (reply.tool_call_id, reply.content) == ("c1", "print('hi')")


def test_stops_at_the_step_budget_and_rejects_an_empty_budget(tmp_path):
    with pytest.raises(ValueError):
        Budget(max_steps=0, max_tokens=1)
    tool, _ = read_tool()
    client = ScriptedClient([call("read_file", '{"path": "a"}')] * 2)

    result, _ = run_loop(client, [tool], Budget(max_steps=2, max_tokens=1_000), tmp_path)

    assert result.outcome == "step_budget"
    assert result.steps == 2
    assert len(client.seen) == 2  # the loop made no third model call


def test_stops_when_the_token_budget_is_spent_before_its_tools_run(tmp_path):
    tool, received = read_tool()
    client = ScriptedClient(
        [
            call("read_file", '{"path": "a"}', tokens=600, call_id="c1"),
            call("read_file", '{"path": "b"}', tokens=600, call_id="c2"),
        ]
    )

    result, _ = run_loop(client, [tool], Budget(max_steps=5, max_tokens=1_000), tmp_path)

    assert result.outcome == "token_budget"
    assert result.tokens == 1_200
    assert received == [{"path": "a"}]  # the reply that broke the budget did not run its tool


def test_refuses_a_tool_outside_the_allow_list(tmp_path):
    tool, received = read_tool()
    client = ScriptedClient([call("delete_repository", "{}"), answer("Nothing to report.")])

    result, _ = run_loop(client, [tool], Budget(max_steps=3, max_tokens=1_000), tmp_path)

    assert received == []
    assert result.outcome == "finished"
    [reply] = tool_messages(client.seen[1])
    assert reply.content.startswith("error:") and "not available" in reply.content


def test_refuses_arguments_that_are_not_an_object_or_break_the_schema(tmp_path):
    tool, received = read_tool()
    bad_arguments = [
        "[1, 2]",  # not an object
        '{"path":',  # not JSON
        '{"path": 5}',  # wrong type
        '{"path": "a", "extra": true}',  # undeclared field
        '{"path": "' + "a" * 300 + '"}',  # longer than the schema allows
    ]
    replies = [call("read_file", text, call_id=f"c{i}") for i, text in enumerate(bad_arguments)]
    client = ScriptedClient([*replies, answer("Gave up.")])

    result, _ = run_loop(client, [tool], Budget(max_steps=10, max_tokens=10_000), tmp_path)

    assert received == []
    assert result.outcome == "finished"
    refusals = tool_messages(client.seen[-1])
    assert len(refusals) == len(bad_arguments)
    assert all(message.content.startswith("error:") for message in refusals)


def test_returns_a_tool_failure_to_the_model_and_continues(tmp_path):
    tool, _ = read_tool(failure="path leaves the repository")
    client = ScriptedClient([call("read_file", '{"path": "a"}'), answer("Could not read it.")])

    result, _ = run_loop(client, [tool], Budget(max_steps=3, max_tokens=1_000), tmp_path)

    assert result.outcome == "finished"
    [reply] = tool_messages(client.seen[1])
    assert reply.content == "error: path leaves the repository"


def test_truncates_large_tool_output_before_the_model_and_the_trace_see_it(tmp_path):
    tool, _ = read_tool(output="x" * 10_000)
    client = ScriptedClient([call("read_file", '{"path": "big"}'), answer("Read it.")])

    _, path = run_loop(client, [tool], Budget(max_steps=3, max_tokens=1_000), tmp_path)

    [reply] = tool_messages(client.seen[1])
    assert len(reply.content) < 10_000
    assert "truncated" in reply.content
    [traced] = [event for event in read_trace(path) if event.kind == "tool_result"]
    assert traced.payload["output"] == reply.content


def test_records_each_step_in_order_in_the_trace(tmp_path):
    tool, _ = read_tool()
    client = ScriptedClient([call("read_file", '{"path": "a"}'), answer("Done.")])

    _, path = run_loop(client, [tool], Budget(max_steps=3, max_tokens=1_000), tmp_path)

    events = list(read_trace(path))
    assert [event.kind for event in events] == [
        "run_start",
        "model_call",
        "tool_call",
        "tool_result",
        "model_call",
        "decision",
        "run_end",
    ]
    assert [event.step for event in events] == list(range(len(events)))
    assert events[-1].payload == {"outcome": "ok"}
