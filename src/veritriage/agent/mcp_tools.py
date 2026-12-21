"""Expose the ADR-004 MCP scanner server as agent-loop tools for one session (ADR-007).

`run_agent` takes `Tool` objects, while the scanner server speaks MCP. `open_scan_tools` opens one
in-process client session on a worker thread and yields one `Tool` per server tool. A successful
scan envelope goes to the optional recorder as parsed JSON, and every scan tool reports the
canonical keys of its findings as trace evidence. Tool text is untrusted data: it is parsed as
JSON, never evaluated, and only an error result becomes a `ToolError`.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from anyio.from_thread import BlockingPortal, start_blocking_portal
from mcp import Client

from veritriage.agent.memory import scan_keys
from veritriage.llm.client import ToolSpec
from veritriage.mcp.server import SCAN_TOOLS, build_server
from veritriage.tools import Tool, ToolError
from veritriage.tools.sandbox import Runner

EMPTY_ERROR = "the tool failed without a message"

Recorder = Callable[[str, Any], object]


def _parse_json(text: str) -> tuple[bool, Any]:
    try:
        return True, json.loads(text)
    except (ValueError, RecursionError):
        return False, None


def _text_of(result: Any) -> str:
    """Join the text blocks of one MCP result; an error result becomes a `ToolError`."""
    text = "\n".join(block.text for block in result.content if block.type == "text")
    if result.is_error:
        raise ToolError(text or EMPTY_ERROR)
    return text


def _deliver(recorder: Recorder | None, name: str, text: str) -> None:
    """Pass a successful scan envelope to the recorder; unparseable text is not recorded."""
    if recorder is None or name not in SCAN_TOOLS:
        return
    parsed, envelope = _parse_json(text)
    if parsed:
        recorder(name, envelope)


def _scan_evidence(name: str, text: str) -> tuple[str, ...]:
    _, envelope = _parse_json(text)
    return scan_keys(name, envelope)


def _tool(
    spec: ToolSpec,
    portal: BlockingPortal,
    client: Client,
    recorder: Recorder | None,
) -> Tool:
    name = spec.name
    is_scan = name in SCAN_TOOLS

    def run(arguments: dict[str, Any]) -> str:
        result = portal.call(lambda: client.call_tool(name, arguments))
        text = _text_of(result)
        _deliver(recorder, name, text)
        return text

    evidence = (lambda text: _scan_evidence(name, text)) if is_scan else None
    return Tool(spec=spec, run=run, evidence=evidence)


def _specs(listed: Any) -> list[ToolSpec]:
    return [
        ToolSpec(
            name=item.name,
            description=item.description or "",
            parameters=dict(item.input_schema),
        )
        for item in listed.tools
    ]


@contextmanager
def open_scan_tools(
    root: Path,
    runner: Runner,
    recorder: Recorder | None = None,
) -> Iterator[list[Tool]]:
    """Yield one loop `Tool` per tool of the ADR-004 MCP server for `root`, in the server's order.

    The client session stays open for the whole `with` block, so `read_finding` sees the scans made
    inside it. The recorder receives each successful scan tool's parsed envelope.
    """
    with start_blocking_portal("asyncio") as portal:
        server = build_server(root, runner)
        with portal.wrap_async_context_manager(Client(server)) as client:
            specs = _specs(portal.call(client.list_tools))
            yield [_tool(spec, portal, client, recorder) for spec in specs]
