"""The agent loop: budgets, the tool boundary and the trace, with a scripted model."""

from __future__ import annotations

import dataclasses
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from veritriage.agent.loop import MAX_TOOL_OUTPUT_CHARS, Budget, RunResult, run_agent
from veritriage.llm.client import Message, Reply, ToolCall, ToolSpec
from veritriage.tools import Tool, ToolError
from veritriage.trace import TraceWriter, read_trace

READ_FILE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"path": {"type": "string", "maxLength": 255}},
    "required": ["path"],
    "additionalProperties": False,
}
DEPTH_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"depth": {"type": "string", "maxLength": 4, "enum": ["fast", "deep"]}},
    "required": ["depth"],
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


def test_reasoning_goes_back_to_the_model_but_never_into_the_trace(tmp_path):
    tool, _ = read_tool()
    asks = dataclasses.replace(
        call("read_file", '{"path": "a.py"}'), reasoning="private thoughts", model="m-1"
    )
    client = ScriptedClient([asks, answer("done")])

    _, path = run_loop(client, [tool], Budget(max_steps=2, max_tokens=100), tmp_path)

    assert client.seen[1][2].reasoning == "private thoughts"
    assert "private thoughts" not in path.read_text(encoding="utf-8")
    calls = [event.payload for event in read_trace(path) if event.kind == "model_call"]
    assert [payload["model"] for payload in calls] == ["m-1", None]


def test_a_long_model_name_is_cut_in_the_trace(tmp_path):
    client = ScriptedClient([dataclasses.replace(answer("done"), model="m" * 5_000)])

    _, path = run_loop(client, [], Budget(max_steps=1, max_tokens=100), tmp_path)

    [payload] = [event.payload for event in read_trace(path) if event.kind == "model_call"]
    assert payload["model"] == "m" * 200


def tool_messages(conversation: Sequence[Message]) -> list[Message]:
    return [message for message in conversation if message.role == "tool"]


def test_finishes_when_the_model_answers_without_a_tool_call(tmp_path):
    client = ScriptedClient([answer("No injection found.")])

    # One step and exactly the token budget are both allowed: the limits are inclusive.
    result, _ = run_loop(client, [], Budget(max_steps=1, max_tokens=10), tmp_path)

    assert result == RunResult(outcome="finished", answer="No injection found.", steps=1, tokens=10)


def test_runs_a_requested_tool_and_returns_its_result_to_the_model(tmp_path):
    tool, received = read_tool(output="print('hi')")
    client = ScriptedClient([call("read_file", '{"path": "app.py"}'), answer("Done.")])

    result, _ = run_loop(client, [tool], Budget(max_steps=3, max_tokens=1_000), tmp_path)

    assert received == [{"path": "app.py"}]
    assert result.outcome == "finished"
    [reply] = tool_messages(client.seen[1])
    assert (reply.tool_call_id, reply.content) == ("c1", "print('hi')")


def test_stops_at_the_step_budget_and_rejects_an_empty_budget(tmp_path):
    with pytest.raises(ValueError):
        Budget(max_steps=0, max_tokens=1)
    with pytest.raises(ValueError):
        Budget(max_steps=1, max_tokens=0)
    assert Budget(max_steps=1, max_tokens=1).max_tokens == 1  # the smallest valid budget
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
    depth = Tool(
        spec=ToolSpec(name="set_depth", description="Set the depth.", parameters=DEPTH_SCHEMA),
        run=lambda arguments: "set",
    )
    bad_arguments = [
        "[1, 2]",  # not an object
        '{"path":',  # not JSON
        '{"path": 5}',  # wrong type
        '{"path": "a", "extra": true}',  # undeclared field
        '{"path": "' + "a" * 256 + '"}',  # one character over the limit
    ]
    replies = [call("read_file", text, call_id=f"c{i}") for i, text in enumerate(bad_arguments)]
    replies.append(call("set_depth", '{"depth": "slow"}', call_id="c5"))  # not in the enum
    replies.append(call("read_file", '{"path": "' + "a" * 255 + '"}', call_id="c6"))  # at the limit
    client = ScriptedClient([*replies, answer("Done.")])

    result, _ = run_loop(client, [tool, depth], Budget(max_steps=20, max_tokens=10_000), tmp_path)

    assert result.outcome == "finished"
    assert received == [{"path": "a" * 255}]  # only the valid call ran
    outputs = [message.content for message in tool_messages(client.seen[-1])]
    assert len([output for output in outputs if output.startswith("error:")]) == 6
    assert outputs[-1] == "print('hi')"


def test_returns_a_tool_failure_to_the_model_and_continues(tmp_path):
    tool, _ = read_tool(failure="path leaves the repository")
    client = ScriptedClient([call("read_file", '{"path": "a"}'), answer("Could not read it.")])

    result, path = run_loop(client, [tool], Budget(max_steps=3, max_tokens=1_000), tmp_path)

    assert result.outcome == "finished"
    [reply] = tool_messages(client.seen[1])
    assert reply.content == "error: path leaves the repository"
    [traced] = [event for event in read_trace(path) if event.kind == "tool_result"]
    assert traced.payload["ok"] is False


def test_truncates_large_tool_output_before_the_model_and_the_trace_see_it(tmp_path):
    tool, _ = read_tool(output="x" * 10_000)
    client = ScriptedClient([call("read_file", '{"path": "big"}'), answer("Read it.")])

    _, path = run_loop(client, [tool], Budget(max_steps=3, max_tokens=1_000), tmp_path)

    [reply] = tool_messages(client.seen[1])
    assert len(reply.content) < 10_000
    assert "[truncated: 6000 more characters]" in reply.content
    [traced] = [event for event in read_trace(path) if event.kind == "tool_result"]
    assert traced.payload["output"] == reply.content


def test_leaves_output_at_exactly_the_limit_unclipped(tmp_path):
    output = "y" * MAX_TOOL_OUTPUT_CHARS
    tool, _ = read_tool(output=output)
    client = ScriptedClient([call("read_file", '{"path": "exact"}'), answer("Read it.")])

    run_loop(client, [tool], Budget(max_steps=3, max_tokens=1_000), tmp_path)

    [reply] = tool_messages(client.seen[1])
    assert reply.content == output


def evidence_tool(output: str, failure: str | None = None) -> tuple[Tool, list[str]]:
    """A read_file tool whose evidence function records every text it is given."""
    seen: list[str] = []

    def run(arguments: dict[str, Any]) -> str:
        if failure is not None:
            raise ToolError(failure)
        return output

    def evidence(text: str) -> tuple[str, ...]:
        seen.append(text)
        return (text[:4], text[-4:])

    spec = ToolSpec(name="read_file", description="Read one file.", parameters=READ_FILE_SCHEMA)
    return Tool(spec=spec, run=run, evidence=evidence), seen


def test_records_evidence_from_the_unclipped_output_of_a_successful_tool(tmp_path):
    output = "head" + "x" * 10_000 + "tail"
    tool, seen = evidence_tool(output)
    client = ScriptedClient([call("read_file", '{"path": "big"}'), answer("Read it.")])

    _, path = run_loop(client, [tool], Budget(max_steps=3, max_tokens=1_000), tmp_path)

    assert seen == [output]  # the evidence function saw the full output, before clipping
    [traced] = [event for event in read_trace(path) if event.kind == "tool_result"]
    assert traced.payload["evidence"] == ["head", "tail"]
    assert "tail" not in traced.payload["output"]  # the model and the trace saw a clipped output
    [reply] = tool_messages(client.seen[1])
    assert reply.content == traced.payload["output"]


def test_a_failed_tool_or_a_tool_without_evidence_records_no_evidence(tmp_path):
    failing, seen = evidence_tool("unused", failure="scan failed")
    plain, _ = read_tool()
    plain = Tool(spec=ToolSpec("search_code", "Search.", READ_FILE_SCHEMA), run=plain.run)
    client = ScriptedClient(
        [
            call("read_file", '{"path": "a"}', call_id="c1"),
            call("search_code", '{"path": "a"}', call_id="c2"),
            answer("Done."),
        ]
    )

    _, path = run_loop(client, [failing, plain], Budget(max_steps=5, max_tokens=1_000), tmp_path)

    assert seen == []
    results = [event.payload for event in read_trace(path) if event.kind == "tool_result"]
    assert [result["ok"] for result in results] == [False, True]
    assert all(set(result) == {"id", "name", "ok", "output"} for result in results)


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
    assert [event.payload["ok"] for event in events if event.kind == "tool_result"] == [True]
    assert events[-1].payload == {"outcome": "ok"}
