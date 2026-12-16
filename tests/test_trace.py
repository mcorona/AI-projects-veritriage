import json

import pytest

from veritriage.trace import REDACTED, TraceEvent, TraceWriter, read_trace, redact


def test_a_run_is_bracketed_by_start_and_end(tmp_path):
    with TraceWriter(tmp_path, run_id="run-1") as trace:
        trace.emit("tool_call", agent="scanner", payload={"tool": "semgrep"})
        trace.emit("tool_result", agent="scanner", payload={"findings": 2})

    events = list(read_trace(tmp_path / "run-1.jsonl"))
    assert [e.kind for e in events] == ["run_start", "tool_call", "tool_result", "run_end"]
    assert [e.step for e in events] == [0, 1, 2, 3]
    assert events[-1].payload == {"outcome": "ok"}


def test_a_crash_still_leaves_a_closed_readable_trace(tmp_path):
    with pytest.raises(RuntimeError), TraceWriter(tmp_path, run_id="crash") as trace:
        trace.emit("model_call", agent="orchestrator")
        raise RuntimeError("boom")

    events = list(read_trace(tmp_path / "crash.jsonl"))
    assert events[-1].kind == "run_end"
    assert events[-1].payload == {"outcome": "error", "error": "RuntimeError"}


def test_secrets_never_reach_the_file(tmp_path):
    payload = {
        "headers": {"Authorization": "Bearer abc", "x-api-key": "sk-123"},
        "args": [{"password": "hunter2", "path": "app.py"}],
        "GITHUB_TOKEN": "ghp_xyz",
    }
    with TraceWriter(tmp_path, run_id="secrets") as trace:
        trace.emit("tool_call", agent="patcher", payload=payload)

    text = (tmp_path / "secrets.jsonl").read_text(encoding="utf-8")
    for secret in ("Bearer abc", "sk-123", "hunter2", "ghp_xyz"):
        assert secret not in text
    assert "app.py" in text


def test_redact_does_not_modify_its_input():
    original = {"token": "t", "nested": {"secret": "s"}}
    assert redact(original) == {"token": REDACTED, "nested": {"secret": REDACTED}}
    assert original == {"token": "t", "nested": {"secret": "s"}}


def test_token_counts_are_data_not_credentials(tmp_path):
    payload = {"tokens": 42, "total_tokens": 900}
    with TraceWriter(tmp_path, run_id="counts") as trace:
        trace.emit("model_call", agent="agent", payload=payload)

    text = (tmp_path / "counts.jsonl").read_text(encoding="utf-8")
    assert '"tokens": 42' in text
    assert '"total_tokens": 900' in text


def test_redact_masks_credential_words_but_not_token_counts():
    assert redact(
        {
            "tokens": 12,
            "total_tokens": 900,
            "api_token": "x",
            "token": "y",
            "token_id": "z",
        }
    ) == {
        "tokens": 12,
        "total_tokens": 900,
        "api_token": REDACTED,
        "token": REDACTED,
        "token_id": REDACTED,
    }


def test_an_existing_run_is_never_overwritten(tmp_path):
    with TraceWriter(tmp_path, run_id="same"):
        pass
    with pytest.raises(FileExistsError), TraceWriter(tmp_path, run_id="same"):
        pass


@pytest.mark.parametrize("run_id", ["../escape", "a/b", "run id", "x" * 65])
def test_run_ids_cannot_escape_the_trace_directory(tmp_path, run_id):
    with pytest.raises(ValueError):
        TraceWriter(tmp_path, run_id=run_id)


def test_unknown_event_kinds_are_rejected():
    with pytest.raises(ValueError):
        TraceEvent(run_id="r", step=0, kind="shell", agent="a")


def test_gaps_in_steps_are_detected(tmp_path):
    path = tmp_path / "gap.jsonl"
    lines = [
        TraceEvent(run_id="gap", step=0, kind="run_start", agent="system").to_json(),
        TraceEvent(run_id="gap", step=2, kind="run_end", agent="system").to_json(),
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="expected 1"):
        list(read_trace(path))


def test_each_line_is_one_complete_json_object(tmp_path):
    with TraceWriter(tmp_path, run_id="lines") as trace:
        trace.emit("decision", agent="reviewer", payload={"approve": False, "note": "naïve café"})
    for line in (tmp_path / "lines.jsonl").read_text(encoding="utf-8").splitlines():
        assert isinstance(json.loads(line), dict)
