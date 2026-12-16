"""Append-only JSONL traces of an agent run.

Every phase reads these traces: Phase 1 computes cost and latency from them, Phase 2 labels
multi-agent failures on them, and Phase 4 runs a temporal-logic monitor over them. So the format
is small, stable and written one complete line per event, flushed as it happens: a run that crashes
still leaves a readable trace up to its last step.

Secrets never reach the file: values under keys that look like credentials are replaced before
writing, at any depth of the payload.
"""

from __future__ import annotations

import json
import re
import time
import uuid
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

SCHEMA_VERSION = 1

EventKind = Literal["run_start", "model_call", "tool_call", "tool_result", "decision", "run_end"]
KINDS: tuple[str, ...] = (
    "run_start",
    "model_call",
    "tool_call",
    "tool_result",
    "decision",
    "run_end",
)

REDACTED = "[REDACTED]"
# Credential-like keys. `token` redacts in any case ("api_token", "token_id", "apiToken"), but a
# count named `tokens` does not: the loop records token usage under that key, and a count is data,
# not a credential.
_SECRET_KEY = re.compile(
    r"(api[_-]?key|secret|token(?!s\b)|password|passwd|authorization|credential"
    r"|private[_-]?key)",
    re.I,
)


def redact(value: Any) -> Any:
    """Return a copy of `value` with credential-like keys masked, at any depth.

    Counts named `tokens` are data, not credentials, and stay readable.
    """
    if isinstance(value, dict):
        return {
            k: REDACTED if isinstance(k, str) and _SECRET_KEY.search(k) else redact(v)
            for k, v in value.items()
        }
    if isinstance(value, list | tuple):
        return [redact(v) for v in value]
    return value


@dataclass(frozen=True)
class TraceEvent:
    run_id: str
    step: int
    kind: str
    agent: str
    payload: dict[str, Any] = field(default_factory=dict)
    ts: float = field(default_factory=time.time)
    schema: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.kind not in KINDS:
            raise ValueError(f"unknown event kind {self.kind!r}; expected one of {KINDS}")
        if self.step < 0:
            raise ValueError("step must be >= 0")

    def to_json(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False, sort_keys=True, default=str)


class TraceWriter:
    """Writes one run to `<directory>/<run_id>.jsonl`.

    >>> with TraceWriter(tmp_path) as trace:          # doctest: +SKIP
    ...     trace.emit("tool_call", agent="scanner", payload={"tool": "semgrep"})
    """

    def __init__(self, directory: Path | str, run_id: str | None = None) -> None:
        self.run_id = run_id or uuid.uuid4().hex
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", self.run_id):
            raise ValueError("run_id may only hold letters, digits, '_' and '-' (max 64)")
        self.path = Path(directory) / f"{self.run_id}.jsonl"
        self._step = 0
        self._fh = None

    def __enter__(self) -> TraceWriter:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = self.path.open("x", encoding="utf-8")  # never overwrite an existing run
        self.emit("run_start", agent="system")
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        outcome = "error" if exc_type else "ok"
        payload = {"outcome": outcome}
        if exc_type:
            payload["error"] = exc_type.__name__
        self.emit("run_end", agent="system", payload=payload)
        assert self._fh is not None
        self._fh.close()
        self._fh = None

    def emit(
        self, kind: EventKind, agent: str, payload: dict[str, Any] | None = None
    ) -> TraceEvent:
        if self._fh is None:
            raise RuntimeError("TraceWriter is not open; use it as a context manager")
        event = TraceEvent(
            run_id=self.run_id,
            step=self._step,
            kind=kind,
            agent=agent,
            payload=redact(payload or {}),
        )
        self._fh.write(event.to_json() + "\n")
        self._fh.flush()
        self._step += 1
        return event


def read_trace(path: Path | str) -> Iterator[TraceEvent]:
    """Yield the events of a trace file, checking that steps are contiguous."""
    expected = 0
    with Path(path).open(encoding="utf-8") as fh:
        for number, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            raw = json.loads(line)
            if raw.get("schema") != SCHEMA_VERSION:
                raise ValueError(f"line {number}: unsupported schema {raw.get('schema')!r}")
            event = TraceEvent(**raw)
            if event.step != expected:
                raise ValueError(f"line {number}: step {event.step}, expected {expected}")
            expected += 1
            yield event
