"""ADR-011 and ADR-013: the four-model run, its resume rules, and the choice of a route."""

from __future__ import annotations

import dataclasses
import functools
import importlib.util
import json
import subprocess
import sys
from contextlib import contextmanager
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from test_week4_eval import LABELS, LabelRunner

from veritriage.llm.budget import BudgetError
from veritriage.llm.client import ModelError, UnfinishedReply, Usage
from veritriage.mcp.server import SCAN_TOOLS
from veritriage.tools import ToolError

POSITIVE, CLEAN = "w4-001", "w4-036"
PROMPT = "List every finding."


def load(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # dataclasses resolve their module through sys.modules
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def compare(pytestconfig):
    return load("week5_compare", pytestconfig.rootpath / "scripts" / "week5_compare.py")


@pytest.fixture
def runner(compare, tmp_path, monkeypatch):
    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    monkeypatch.setattr(compare.week4_fixture, "FIXTURES", fixtures)
    return LabelRunner(compare.week4_fixture, LABELS)


class Model:
    """A simulated model that scans with every tool and reports it all, or misbehaves on demand."""

    def __init__(self, compare, model, *, answer=None, fail_at=None, error=None, price="0.01"):
        self._scripted = compare.week4_eval.ScriptedClient()
        self._model = model
        self._answer = answer
        self._fail_at = fail_at
        self._error = error
        self._price = Decimal(price)
        self.calls = 0
        self.spent = Decimal(0)

    def complete(self, messages, tools):
        self.calls += 1
        if self.calls == self._fail_at:
            raise self._error
        self.spent += self._price
        reply = self._scripted.complete(messages, tools)
        text = reply.text if reply.tool_calls or self._answer is None else self._answer
        return dataclasses.replace(
            reply, text=text, total_tokens=110, usage=Usage(100, 10), model=self._model
        )


MODELS = {
    "qwen": "qwen/qwen4-35b-a3b",
    "claude-haiku": "claude-haiku-5-5",
    "deepseek-flash": "deepseek-flash",
    "claude-opus": "claude-opus-5-6",
}


def run(compare, runner, out, name="qwen", cases=(POSITIVE, CLEAN), prompt=PROMPT, **behavior):
    client = Model(compare, MODELS[name], **behavior)

    @contextmanager
    def open_client():
        yield client

    compare.run_profile(
        name, out, cases, prompt=prompt, image="sha256:one", runner=runner, open_client=open_client
    )
    return client


# --- One profile --------------------------------------------------------------------------


def test_a_run_stores_the_answer_the_cost_and_who_answered(compare, runner, tmp_path):
    run(compare, runner, tmp_path / "out")

    stored = json.loads((tmp_path / "out/qwen/cases" / POSITIVE / "case.json").read_text())
    assert stored["cost"] == "0.02"  # one call to scan and one to answer
    assert (stored["input_tokens"], stored["output_tokens"]) == (200, 20)
    assert stored["models"] == ["qwen/qwen4-35b-a3b"]
    assert stored["error"] is None
    results = compare.load_results(tmp_path / "out", "qwen", [POSITIVE, CLEAN])
    grade = compare.benchmark.grade_case(LABELS[POSITIVE], results[POSITIVE].run)
    assert (grade.valid, grade.missed) == (True, ())


def test_a_finished_case_is_never_paid_for_again(compare, runner, tmp_path):
    first = run(compare, runner, tmp_path / "out", cases=[POSITIVE])
    second = run(compare, runner, tmp_path / "out", cases=[POSITIVE, CLEAN])

    assert (first.calls, second.calls) == (2, 2)


@pytest.mark.parametrize("error", [ModelError("HTTP 529"), BudgetError("the cap")])
def test_an_outage_or_the_cap_stops_the_run_and_blames_no_model(compare, runner, tmp_path, error):
    out = tmp_path / "out"
    with pytest.raises(type(error)):
        run(compare, runner, out, fail_at=2, error=error)
    assert not (out / "qwen/cases" / POSITIVE / "case.json").exists()

    run(compare, runner, out)
    results = compare.load_results(out, "qwen", [POSITIVE, CLEAN])
    assert (results[POSITIVE].interrupted, results[CLEAN].interrupted) == (1, 0)
    # The call that the outage wasted counts too, because ADR-013 counts every call.
    assert (results[POSITIVE].cost, results[CLEAN].cost) == (Decimal("0.03"), Decimal("0.02"))


def test_a_reply_cut_by_the_model_is_its_result(compare, runner, tmp_path):
    out = tmp_path / "out"
    cut = UnfinishedReply("length", Usage(100, 50), MODELS["qwen"])
    run(compare, runner, out, fail_at=2, error=cut)

    results = compare.load_results(out, "qwen", [POSITIVE, CLEAN])
    assert results[POSITIVE].error == "the model reply did not finish: length"
    assert (results[POSITIVE].input_tokens, results[POSITIVE].output_tokens) == (200, 60)
    assert not compare.routes.accepted(results[POSITIVE].run)
    assert compare.routes.accepted(results[CLEAN].run)


@pytest.mark.parametrize("failure", [125, 137, ToolError("timed out")])
def test_a_broken_sandbox_stops_the_run_before_the_next_paid_call(
    compare, runner, tmp_path, failure
):
    class Breaks:
        def run(self, repo, argv):
            if argv[0] != "gitleaks":
                return runner.run(repo, argv)
            if isinstance(failure, Exception):
                raise failure
            return compare.Outcome(failure, "", "")

    client = Model(compare, MODELS["qwen"])

    @contextmanager
    def open_client():
        yield client

    options = {"prompt": PROMPT, "image": "sha256:one", "open_client": open_client}
    with pytest.raises(compare.RunError, match="gitleaks"):
        compare.run_profile("qwen", tmp_path / "out", [POSITIVE], runner=Breaks(), **options)
    assert client.calls == 1
    assert not list((tmp_path / "out").rglob("case.json"))


def test_a_second_run_of_the_same_model_is_refused(compare, runner, tmp_path):
    client = Model(compare, MODELS["qwen"])
    options = {"prompt": PROMPT, "image": "sha256:one", "runner": runner}

    @contextmanager
    def second():
        with pytest.raises(compare.RunError, match="already running"):
            run(compare, runner, tmp_path / "out")
        yield client

    compare.run_profile("qwen", tmp_path / "out", [POSITIVE], open_client=second, **options)
    assert client.calls == 2


@pytest.mark.parametrize(
    ("name", "other"),
    [
        ("qwen", "claude-opus-5-6"),
        ("qwen", None),
        ("deepseek-flash", "deepseek-flash-lite"),
        ("deepseek-flash", "not-deepseek-flash"),
    ],
)
def test_an_answer_from_another_model_stops_the_run(
    compare, runner, tmp_path, monkeypatch, name, other
):
    monkeypatch.setitem(MODELS, name, other)

    with pytest.raises(compare.RunError, match=f"another model answered: {other!r}"):
        run(compare, runner, tmp_path / "out", name)
    assert not list((tmp_path / "out").rglob("case.json"))


@pytest.mark.parametrize("same", ["Qwen4-35B-A3B", "lm-studio/qwen/qwen4-35b-a3b-20261101"])
def test_another_spelling_or_a_date_is_the_same_model(compare, runner, tmp_path, monkeypatch, same):
    monkeypatch.setitem(MODELS, "qwen", same)

    run(compare, runner, tmp_path / "out")
    assert len(compare.load_results(tmp_path / "out", "qwen", [POSITIVE, CLEAN])) == 2


def test_a_reply_without_a_token_count_stops_the_run(compare, runner, tmp_path):
    cut = UnfinishedReply("length", None, MODELS["qwen"])

    with pytest.raises(compare.RunError, match="did not report"):
        run(compare, runner, tmp_path / "out", fail_at=1, error=cut)


def test_a_run_cannot_continue_with_another_prompt(compare, runner, tmp_path):
    run(compare, runner, tmp_path / "out", cases=[POSITIVE])

    with pytest.raises(compare.RunError, match="settings"):
        run(compare, runner, tmp_path / "out", prompt="Another prompt.")


def test_the_model_sees_the_prompt_and_never_a_label(compare, runner, tmp_path):
    seen: list[str] = []
    client = Model(compare, MODELS["qwen"])
    complete = client.complete
    client.complete = lambda messages, tools: (
        seen.extend(message.content for message in messages) or complete(messages, tools)
    )

    @contextmanager
    def open_client():
        yield client

    compare.run_profile(
        "qwen",
        tmp_path / "out",
        [POSITIVE],
        prompt=PROMPT,
        image="i",
        runner=runner,
        open_client=open_client,
    )
    assert seen[1] == PROMPT
    text = "\n".join(seen)
    assert not any(word in text for word in (POSITIVE, "vulnerability_id", "python-eval"))


# --- The clients --------------------------------------------------------------------------


def test_the_local_model_is_charged_at_its_reference_price(compare):
    cut = UnfinishedReply("length", Usage(100, 10), "qwen")
    client = compare.ReferenceClient(
        Model(compare, "qwen", fail_at=2, error=cut), compare.QWEN_REFERENCE
    )
    question = [compare.Message(role="user", content="x")]

    client.complete(question, [])
    assert client.spent == Decimal("0.0000192")  # 100 at $0.12 and 10 at $0.72 per million
    with pytest.raises(UnfinishedReply):
        client.complete(question, [])
    assert client.spent == Decimal("0.0000384")


@pytest.fixture
def keys(compare, tmp_path, monkeypatch):
    monkeypatch.setenv("VERITRIAGE_ANTHROPIC_API_KEY", "sk-test")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-test")
    monkeypatch.setenv("OMNIROUTE_API_KEY", "sk-test")
    monkeypatch.setenv("OMNIROUTE_BASE_URL", "http://127.0.0.1:9/v1")
    monkeypatch.setattr(compare, "LEDGER", tmp_path / "ledger.jsonl")


class FakeProvider:
    """Both wire formats of the real adapters: three scans in one turn, then the answer."""

    def __init__(self, compare):
        self._scripted = compare.week4_eval.ScriptedClient()
        self._project = compare.week4_eval._answer_items
        self.urls = []

    def __call__(self, url, headers, body, timeout_s):
        self.urls.append(url)
        sent = json.loads(body)
        reply = self._anthropic(sent) if url.endswith("/messages") else self._openai(sent)
        return 200, json.dumps({"model": sent["model"], **reply}).encode()

    def _answer(self, results):
        return json.dumps([item for text in results for item in self._project(text)])

    def _anthropic(self, sent):
        usage = {"input_tokens": 1_000, "output_tokens": 100}
        thinking = {"type": "thinking", "thinking": "private", "signature": "s"}
        if len(sent["messages"]) == 1:
            calls = [
                {"type": "tool_use", "id": f"c{n}", "name": name, "input": {"path": "."}}
                for n, name in enumerate(SCAN_TOOLS)
            ]
            return {"content": [thinking, *calls], "stop_reason": "tool_use", "usage": usage}
        assert sent["messages"][1]["content"][0] == thinking
        text = self._answer([block["content"] for block in sent["messages"][2]["content"]])
        content = [thinking, {"type": "text", "text": text}]
        return {"content": content, "stop_reason": "end_turn", "usage": usage}

    def _openai(self, sent):
        usage = {"prompt_tokens": 1_000, "completion_tokens": 100, "total_tokens": 1_100}
        results = [m["content"] for m in sent["messages"] if m["role"] == "tool"]
        message = {"role": "assistant", "reasoning_content": "private"}
        if not results:
            message["content"] = None
            message["tool_calls"] = [
                {
                    "id": f"c{n}",
                    "type": "function",
                    "function": {"name": name, "arguments": '{"path": "."}'},
                }
                for n, name in enumerate(SCAN_TOOLS)
            ]
        else:
            message["content"] = self._answer(results)
        end = "stop" if results else "tool_calls"
        return {"choices": [{"message": message, "finish_reason": end}], "usage": usage}


@pytest.mark.parametrize(
    ("name", "cost", "charged"),
    [  # two calls of 1,000 input and 100 output tokens
        ("qwen", "0.000384", "0"),
        ("claude-haiku", "0.0003", "0.0003"),
        ("deepseek-flash", "0.00084", "0.00084"),
        ("claude-opus", "0.012", "0.012"),
    ],
)
def test_every_profile_runs_through_its_real_adapter(
    compare, runner, keys, tmp_path, monkeypatch, name, cost, charged
):
    provider = FakeProvider(compare)
    for client in ("OpenAICompatClient", "open_paid_client"):
        real = getattr(compare, client)
        monkeypatch.setattr(compare, client, functools.partial(real, transport=provider))
    out = tmp_path / "out"

    compare.run_profile(
        name,
        out,
        [POSITIVE],
        prompt=PROMPT,
        image="i",
        runner=runner,
        open_client=lambda: compare.open_client(name, out),
    )

    stored = compare.load_results(out, name, [POSITIVE])[POSITIVE]
    assert compare.routes.accepted(stored.run)
    assert stored.cost == Decimal(cost)
    assert compare._charged(out) == Decimal(charged)
    assert len(provider.urls) == 2
    assert "private" not in "".join(p.read_text() for p in out.rglob("*") if p.is_file())


def test_paid_cases_without_their_ledger_stop_the_next_paid_run(compare, runner, keys, tmp_path):
    run(compare, runner, tmp_path / "out", "claude-haiku")

    with pytest.raises(compare.RunError, match="ledger is gone"):
        with compare.open_client("claude-opus", tmp_path / "out"):
            pass


def test_the_three_paid_profiles_share_one_ledger_and_cap(compare, keys, tmp_path, monkeypatch):
    seen = []

    @contextmanager
    def fake(resolved, ledger, cap, *, max_tokens):
        seen.append((resolved.model, ledger, cap, max_tokens))
        yield None

    monkeypatch.setattr(compare, "open_paid_client", fake)
    for name in ("claude-haiku", "deepseek-flash", "claude-opus"):
        with compare.open_client(name, tmp_path / name):  # another --out is not another cap
            pass

    assert {entry[1:] for entry in seen} == {(tmp_path / "ledger.jsonl", Decimal(5), 8_192)}
    assert [entry[0] for entry in seen] == [
        "claude-haiku-5-5",
        "deepseek-flash",
        "claude-opus-5-6",
    ]


# --- The route ----------------------------------------------------------------------------


def results(compare, runner, out, name, **behavior):
    run(compare, runner, out, name, **behavior)
    return compare.load_results(out, name, [POSITIVE, CLEAN])


def labels():
    return {case_id: LABELS[case_id] for case_id in (POSITIVE, CLEAN)}


def test_a_complete_answer_never_reaches_the_reviewer(compare, runner, tmp_path):
    cheap = results(compare, runner, tmp_path, "qwen")
    opus = results(compare, runner, tmp_path, "claude-opus", price="1")

    route = compare.routes.follow("qwen", cheap, opus, labels())

    assert (route.missed, route.human_review, route.escalated) == (0, (), ())
    assert route.cost == Decimal("0.04")


def test_a_hidden_finding_goes_to_the_reviewer_and_both_are_paid(compare, runner, tmp_path):
    cheap = results(compare, runner, tmp_path, "qwen", answer="[]")
    opus = results(compare, runner, tmp_path, "claude-opus", price="1")

    route = compare.routes.follow("qwen", cheap, opus, labels())

    assert (route.missed, route.human_review, route.escalated) == (0, (), (POSITIVE,))
    assert route.cost == Decimal("2.04")


def test_two_failed_checks_need_a_person_and_are_not_a_miss(compare, runner, tmp_path):
    cheap = results(compare, runner, tmp_path, "qwen", answer="[]")
    opus = results(compare, runner, tmp_path, "claude-opus", answer="Everything is fine.")

    route = compare.routes.follow("qwen", cheap, opus, labels())

    assert (route.missed, route.human_review) == (0, (POSITIVE, CLEAN)[:1])
    alone = compare.routes.follow("claude-opus", opus, None, labels())
    assert (alone.human_review, alone.escalated) == ((POSITIVE, CLEAN), ())


def test_a_vulnerability_that_no_scanner_reported_is_a_miss(compare, runner, tmp_path):
    cheap = results(compare, runner, tmp_path, "qwen", cases=(CLEAN, POSITIVE))
    planted = {**LABELS[POSITIVE]["vulnerabilities"][0]}
    unseen = {**planted["accepted_findings"][0], "line": 99}
    label = {
        **LABELS[POSITIVE],
        "vulnerabilities": [{**planted, "accepted_findings": [unseen]}],
    }

    route = compare.routes.follow("qwen", cheap, None, {POSITIVE: label})

    assert (route.missed, route.human_review) == (1, ())


@pytest.mark.parametrize(
    ("better", "worse"),
    [
        ({"cost": "9"}, {"missed": 1}),
        ({"cost": "9"}, {"human_review": ("a",)}),
        ({"human_review": ("a", "b")}, {"missed": 1}),
        ({"cost": "1"}, {"cost": "2"}),
        ({"starter": "a"}, {"starter": "b"}),
    ],
)
def test_the_order_of_the_rule_is_misses_then_people_then_cost_then_name(compare, better, worse):
    base = {
        "starter": "m",
        "missed": 0,
        "human_review": (),
        "escalated": (),
        "false_alarms": 0,
        "cost": "1",
    }

    def route(changes):
        fields = {**base, **changes}
        return compare.routes.Route(**{**fields, "cost": Decimal(fields["cost"])})

    assert compare.routes.best([route(worse), route(better)]) == route(better)


# --- The report and the command line ------------------------------------------------------


def test_the_report_compares_the_four_models_and_applies_the_rule(compare, runner, tmp_path):
    out = tmp_path / "out"
    every = list(LABELS)
    run(compare, runner, out, "qwen", every, answer="[]", price="0.001")
    run(compare, runner, out, "claude-haiku", every, price="0.002")
    run(compare, runner, out, "deepseek-flash", every, price="0.003")
    run(compare, runner, out, "claude-opus", every, price="0.1")

    report = compare.report(out)

    assert "| claude-haiku | PASS | 38/38 | 0/15 |" in report
    assert "| qwen | FAIL | 0/38 | 0/15 |" in report
    assert "| qwen, then claude-opus | 0 | 0 | 35 |" in report
    assert "**Chosen: claude-haiku, then claude-opus**" in report
    assert "estimate" in report


def test_the_report_says_why_a_model_is_not_valid(compare, runner, keys, tmp_path):
    out = tmp_path / "out"
    run(compare, runner, out, "qwen", list(LABELS), answer="Everything is fine.")
    for name in ("claude-haiku", "deepseek-flash", "claude-opus"):
        run(compare, runner, out, name, list(LABELS))

    report = compare.report(out)
    assert "qwen is INVALID: invalid answer: w4-001; invalid answer: w4-002;" in report


def test_the_published_report_comes_from_the_archived_runs(compare):
    archive = compare.ROOT / "evals" / "archive" / "week5-models"

    assert compare.report(archive) + "\n" == (archive / "report.md").read_text(encoding="utf-8")


def test_the_report_refuses_a_partial_or_mixed_comparison(compare, runner, tmp_path):
    out = tmp_path / "out"
    run(compare, runner, out, "qwen", list(LABELS))
    with pytest.raises(compare.RunError, match="claude-haiku: 0 of 50"):
        compare.report(out)

    for name in ("claude-haiku", "deepseek-flash", "claude-opus"):
        run(compare, runner, out, name, list(LABELS), prompt="Another prompt.")
    with pytest.raises(compare.RunError, match="settings"):
        compare.report(out)


def test_a_paid_run_needs_an_explicit_confirmation(compare, tmp_path, monkeypatch, capsys):
    prompt = tmp_path / "prompt.md"
    prompt.write_text(PROMPT, encoding="utf-8")
    monkeypatch.setattr(compare, "run_profile", lambda *a, **k: pytest.fail("a run started"))
    arguments = ["--out", str(tmp_path / "out"), "--prompt", str(prompt), "run", "claude-opus"]

    assert compare.main(arguments) == 1
    assert "--confirm-paid" in capsys.readouterr().err


def docker(returncode, stdout=""):
    def run(command, **options):
        assert command[:3] == ["docker", "image", "inspect"]
        return subprocess.CompletedProcess(command, returncode, stdout, "")

    return run


def test_a_confirmed_run_goes_through_the_probe_and_every_case(
    compare, runner, tmp_path, monkeypatch, capsys
):
    prompt = tmp_path / "prompt.md"
    prompt.write_text(PROMPT, encoding="utf-8")
    client = Model(compare, MODELS["claude-opus"])

    @contextmanager
    def fake(name, out):
        assert (name, out) == ("claude-opus", tmp_path / "out")
        yield client

    monkeypatch.setattr(compare.subprocess, "run", docker(0, "sha256:abc\n"))
    monkeypatch.setattr(compare, "SandboxRunner", lambda script: runner)
    monkeypatch.setattr(compare, "open_client", fake)
    options = ["--out", str(tmp_path / "out"), "--prompt", str(prompt)]

    assert compare.main([*options, "run", "claude-opus", "--confirm-paid"]) == 0
    assert "w4-050 (50 of 50), $1.00 so far" in capsys.readouterr().out
    settings = json.loads((tmp_path / "out/claude-opus/settings.json").read_text())
    assert settings["sandbox_image"] == "sha256:abc"
    assert client.calls == 100


def test_a_missing_sandbox_image_stops_the_run(compare, tmp_path, monkeypatch, capsys):
    prompt = tmp_path / "prompt.md"
    prompt.write_text(PROMPT, encoding="utf-8")
    monkeypatch.setattr(compare.subprocess, "run", docker(1))

    assert compare.main(["--out", str(tmp_path), "--prompt", str(prompt), "run", "qwen"]) == 1
    assert "make sandbox-build" in capsys.readouterr().err


def test_a_command_is_required(compare):
    with pytest.raises(SystemExit):
        compare.main([])


@pytest.mark.parametrize("content", [None, "", "  \n"])
def test_a_run_needs_the_prompt_of_the_author(compare, tmp_path, monkeypatch, capsys, content):
    prompt = tmp_path / "prompt.md"
    if content is not None:
        prompt.write_text(content, encoding="utf-8")
    monkeypatch.setattr(compare, "run_profile", lambda *a, **k: pytest.fail("a run started"))

    assert compare.main(["--out", str(tmp_path), "--prompt", str(prompt), "run", "qwen"]) == 1
    assert "prompt" in capsys.readouterr().err


def test_the_plan_names_what_is_missing_and_never_shows_a_key(
    compare, runner, tmp_path, monkeypatch, capsys
):
    monkeypatch.setenv("VERITRIAGE_ANTHROPIC_API_KEY", "sk-very-secret")
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    monkeypatch.delenv("OMNIROUTE_API_KEY", raising=False)
    run(compare, runner, tmp_path / "out", "claude-opus")

    assert compare.main(["--out", str(tmp_path / "out"), "plan"]) == 0
    shown = capsys.readouterr().out
    assert "claude-opus: ready, 2 of 50 cases done" in shown
    assert "deepseek-flash: set DEEPSEEK_API_KEY" in shown
    assert "sk-very-secret" not in shown


def test_the_scanners_must_work_before_a_model_is_blamed(compare, runner, monkeypatch, tmp_path):
    compare.check_scanners(runner, tmp_path)

    class Broken:
        def run(self, repo, argv):
            return compare.Outcome(137, "", "killed")

    with pytest.raises(compare.RunError, match="run_osv_scan"):
        compare.check_scanners(Broken(), tmp_path)
