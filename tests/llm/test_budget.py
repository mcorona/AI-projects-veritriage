"""The spending guard: no paid call starts unless its worst case still fits under the cap."""

from __future__ import annotations

import dataclasses
import json
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
from pathlib import Path

import pytest

from veritriage.llm.anthropic import AnthropicClient
from veritriage.llm.budget import (
    HIDDEN_INPUT_TOKENS,
    PRICES,
    BudgetError,
    open_paid_client,
)
from veritriage.llm.client import Message, ModelError, Reply, ToolSpec, UnfinishedReply, Usage
from veritriage.llm.profiles import ResolvedProfile, load_profiles, resolve

KEY = "sk-ant-test-KEY-123"
CAP = Decimal(5)
QUESTION = [Message(role="user", content="Score this private rationale.")]


def profile(name: str = "anthropic", **changes: str) -> ResolvedProfile:
    env = {
        "VERITRIAGE_ANTHROPIC_API_KEY": KEY,
        "DEEPSEEK_API_KEY": KEY,
        "OMNIROUTE_API_KEY": KEY,
        "OMNIROUTE_BASE_URL": "http://localhost:20128/v1",
        **changes,
    }
    return resolve(load_profiles()[name], env=env, synthetic_target=True)


class FakeApi:
    """Stands in for the paid endpoint and counts the calls that reach it."""

    def __init__(self, input_tokens: int = 1_000, output_tokens: int = 100, status: int = 200):
        self.calls = 0
        self.status = status
        self.usage = {"input_tokens": input_tokens, "output_tokens": output_tokens}

    def __call__(self, url: str, headers: dict[str, str], body: bytes, timeout_s: float):
        self.calls += 1
        reply = {
            "content": [{"type": "text", "text": "[2]"}],
            "stop_reason": "end_turn",
            "usage": self.usage,
        }
        return self.status, json.dumps(reply).encode()


def spent(ledger: Path) -> Decimal:
    with open_paid_client(profile(), ledger, CAP) as client:
        return client.spent


def worst_case(folder: Path, messages: list[Message] = QUESTION) -> Decimal:
    """What one call reserves, read from the ledger of a call that failed."""
    ledger = folder / "worst-case.jsonl"
    with open_paid_client(profile(), ledger, CAP, transport=FakeApi(status=500)) as client:
        with pytest.raises(ModelError):
            client.complete(messages, [])
        return client.spent


def test_a_call_is_charged_its_real_usage_and_a_later_run_remembers_it(tmp_path):
    ledger = tmp_path / "new" / "folder" / "spend.jsonl"
    with open_paid_client(profile(), ledger, CAP, transport=FakeApi()) as client:
        assert client.complete(QUESTION, []).text == "[2]"
        assert client.spent == Decimal("0.003")  # 1,000 at $2 and 100 at $10 per million

    assert spent(ledger) == Decimal("0.003")


def test_a_call_that_could_pass_the_cap_never_reaches_the_api(tmp_path):
    limit = worst_case(tmp_path)
    api = FakeApi()

    with open_paid_client(
        profile(), tmp_path / "a", limit - Decimal("0.000001"), transport=api
    ) as client:
        with pytest.raises(BudgetError, match="cap"):
            client.complete(QUESTION, [])
        assert (api.calls, client.spent) == (0, 0)
    with open_paid_client(profile(), tmp_path / "b", limit, transport=api) as client:
        client.complete(QUESTION, [])  # a worst case that fits exactly is allowed
    assert api.calls == 1


def test_a_long_loop_stops_under_the_cap_even_when_every_call_costs_the_most(tmp_path):
    api = FakeApi(input_tokens=1_000, output_tokens=4_096)

    with open_paid_client(profile(), tmp_path / "spend", Decimal("0.5"), transport=api) as client:
        with pytest.raises(BudgetError):
            for _ in range(1_000):
                client.complete(QUESTION, [])
        assert Decimal("0.4") < client.spent <= Decimal("0.5")


@pytest.mark.parametrize("failure", [KeyboardInterrupt, OSError])
def test_a_call_cut_off_midway_stays_charged_at_its_worst_case(tmp_path, failure):
    def interrupted(*request):
        raise failure

    ledger = tmp_path / "spend"
    with open_paid_client(profile(), ledger, CAP, transport=interrupted) as client:
        with pytest.raises((KeyboardInterrupt, ModelError)):
            client.complete(QUESTION, [])

    assert spent(ledger) == worst_case(tmp_path) > Decimal("0.04")  # 4,096 output tokens at $10


def test_a_reply_that_hides_its_usage_stays_charged_at_its_worst_case(tmp_path, monkeypatch):
    silent = Reply(text="[2]", tool_calls=(), total_tokens=0)
    monkeypatch.setattr(AnthropicClient, "complete", lambda self, messages, tools: silent)
    ledger = tmp_path / "spend"

    with open_paid_client(profile(), ledger, CAP) as client:
        assert client.complete(QUESTION, []) == silent

    assert spent(ledger) > Decimal("0.04")


def test_the_worst_case_counts_every_byte_of_the_input(tmp_path):
    text = "漢字🔒\n" * 10_000
    messages = [Message(role="user", content=text)]

    assert worst_case(tmp_path, messages) > Decimal(2 * len(text.encode())) / 1_000_000


def test_a_bill_at_the_worst_case_is_normal(tmp_path):
    limit = worst_case(tmp_path)
    most_input = int((limit - Decimal("0.04096")) * 1_000_000 / 2)  # 4,096 output tokens at $10
    api = FakeApi(input_tokens=most_input, output_tokens=4_096)

    with open_paid_client(profile(), tmp_path / "full", CAP, transport=api) as client:
        client.complete(QUESTION, [])
    assert spent(tmp_path / "full") == limit


def test_a_bill_above_its_worst_case_is_recorded_and_stops_the_run(tmp_path):
    ledger = tmp_path / "spend"
    api = FakeApi(input_tokens=1_000_000)

    with open_paid_client(profile(), ledger, CAP, transport=api) as client:
        with pytest.raises(BudgetError, match="more than its worst case"):
            client.complete(QUESTION, [])

        with pytest.raises(BudgetError, match="review the bound"):  # catching it changes nothing
            client.complete(QUESTION, [])

    assert spent(ledger) == Decimal("2.001")
    with open_paid_client(profile(), ledger, CAP, transport=api) as client:
        with pytest.raises(BudgetError, match="review the bound"):
            client.complete(QUESTION, [])
    assert api.calls == 1


def test_threads_that_share_a_client_cannot_pass_the_cap_together(tmp_path):
    api = FakeApi(input_tokens=1_000, output_tokens=4_096)

    def slow(*request):
        time.sleep(0.01)
        return api(*request)

    def attempt(client) -> bool:
        try:
            client.complete(QUESTION, [])
        except BudgetError:
            return False
        return True

    with open_paid_client(profile(), tmp_path / "spend", Decimal("0.1"), transport=slow) as client:
        with ThreadPoolExecutor(20) as pool:
            accepted = sum(pool.map(attempt, [client] * 20))
        assert client.spent <= Decimal("0.1")
    assert accepted == api.calls == 2


def test_a_forked_process_cannot_spend_from_a_copy_of_the_ledger(tmp_path, monkeypatch):
    api = FakeApi()
    with open_paid_client(profile(), tmp_path / "spend", CAP, transport=api) as client:
        monkeypatch.setattr("veritriage.llm.budget.os.getpid", lambda: -1)
        with pytest.raises(BudgetError, match="another process"):
            client.complete(QUESTION, [])
    assert api.calls == 0


@pytest.mark.parametrize("replacement", [None, ""])
def test_a_ledger_removed_or_replaced_during_a_run_stops_it(tmp_path, replacement):
    ledger, api = tmp_path / "spend", FakeApi()
    with open_paid_client(profile(), ledger, CAP, transport=api) as client:
        ledger.rename(tmp_path / "moved")
        if replacement is not None:
            ledger.write_text(replacement)
        with pytest.raises(BudgetError, match="moved or replaced"):
            client.complete(QUESTION, [])
    assert api.calls == 0


def test_the_worst_case_covers_tools_and_the_tokens_the_api_adds(tmp_path):
    tool = ToolSpec(name="scan", description="x" * 50_000, parameters={"type": "object"})
    ledger = tmp_path / "spend"
    with open_paid_client(profile(), ledger, CAP, transport=FakeApi(status=500)) as client:
        with pytest.raises(ModelError):
            client.complete(QUESTION, [tool])
        assert client.spent - worst_case(tmp_path) > Decimal(2 * 50_000) / 1_000_000

    output = Decimal("0.04096")
    assert worst_case(tmp_path) - output > Decimal(2 * 1_000) / 1_000_000


@pytest.mark.parametrize("model", ["misAIPower", "claude-opus-4-1", "claude-sonnet-5-6 "])
def test_a_model_without_a_known_price_is_refused(tmp_path, model):
    resolved = dataclasses.replace(profile(), model=model)

    with pytest.raises(BudgetError, match="no price"):
        with open_paid_client(resolved, tmp_path / "spend", CAP):
            pass


def test_the_local_qwen_never_enters_the_ledger_of_paid_calls(tmp_path):
    with pytest.raises(BudgetError, match="no price"):
        with open_paid_client(profile("qwen"), tmp_path / "spend", CAP):
            pass


@pytest.mark.parametrize(
    ("name", "bill"),
    [  # one million tokens each way, at the published price
        ("anthropic", "12"),
        ("claude-haiku", "0.6"),
        ("claude-opus", "24"),
        ("deepseek-flash", "1.5"),
    ],
)
def test_every_measured_model_has_its_own_price(name, bill):
    million = Usage(input_tokens=1_000_000, output_tokens=1_000_000)

    assert PRICES[profile(name).model].cost(million) == Decimal(bill)


def test_deepseek_is_capped_through_its_own_endpoint(tmp_path):
    sent: list[tuple[str, dict]] = []

    def endpoint(url: str, headers: dict[str, str], body: bytes, timeout_s: float):
        sent.append((url, json.loads(body)))
        usage = {"prompt_tokens": 1_000, "completion_tokens": 100, "total_tokens": 1_100}
        choice = {"message": {"role": "assistant", "content": "[2]"}, "finish_reason": "stop"}
        return 200, json.dumps({"choices": [choice], "usage": usage}).encode()

    with open_paid_client(
        profile("deepseek-flash"), tmp_path / "spend", CAP, effort="low", transport=endpoint
    ) as client:
        assert client.complete(QUESTION, []).text == "[2]"
        assert client.spent == Decimal("0.00042")  # 1,000 at $0.30 and 100 at $1.20 per million

    [(url, body)] = sent
    assert url == "https://api.deepseek.com/chat/completions"
    assert (body["max_tokens"], body["reasoning_effort"]) == (4_096, "low")


def test_a_paid_key_never_travels_in_clear_text(tmp_path):
    resolved = dataclasses.replace(profile("deepseek-flash"), base_url="http://api.deepseek.com")

    with pytest.raises(BudgetError, match="https"):
        with open_paid_client(resolved, tmp_path / "spend", CAP):
            pass


@pytest.mark.parametrize("reason", [None, "unknown"])
def test_a_paid_reply_must_say_that_it_finished(tmp_path, reason):
    def endpoint(url: str, headers: dict[str, str], body: bytes, timeout_s: float):
        choice = {"message": {"role": "assistant", "content": "part"}, "finish_reason": reason}
        return 200, json.dumps({"choices": [choice]}).encode()

    with open_paid_client(
        profile("deepseek-flash"), tmp_path / "spend", CAP, transport=endpoint
    ) as client:
        with pytest.raises(ModelError, match="did not finish"):
            client.complete(QUESTION, [])


def test_a_bill_without_input_tokens_keeps_the_worst_case(tmp_path):
    with open_paid_client(
        profile(), tmp_path / "spend", CAP, transport=FakeApi(input_tokens=0, output_tokens=0)
    ) as client:
        client.complete(QUESTION, [])
        assert client.spent == worst_case(tmp_path)


def test_a_bill_of_one_input_token_is_believed(tmp_path):
    with open_paid_client(
        profile(), tmp_path / "spend", CAP, transport=FakeApi(input_tokens=1, output_tokens=0)
    ) as client:
        client.complete(QUESTION, [])
        assert client.spent == Decimal("0.000002")


def test_replayed_thinking_is_reserved_at_the_length_it_was_billed(tmp_path):
    """The blocks sent back can be shorter than the thinking they stand for."""
    turn = Message(role="assistant", content="", reasoning='[{"type": "thinking"}]')
    folders = [tmp_path / "one", tmp_path / "two"]
    [one, two] = [
        worst_case(folder, [*QUESTION, *[turn] * count])
        for count, folder in enumerate(folders, start=1)
    ]

    assert two - one > Decimal("0.008192")  # 4,096 more input tokens at $2 per million


def cut_off(url: str, headers: dict[str, str], body: bytes, timeout_s: float):
    usage = {"input_tokens": 1_000, "output_tokens": 100}
    return 200, json.dumps({"stop_reason": "max_tokens", "content": [], "usage": usage}).encode()


def test_a_reply_cut_by_the_model_is_charged_at_its_real_cost(tmp_path):
    with open_paid_client(profile(), tmp_path / "spend", CAP, transport=cut_off) as client:
        with pytest.raises(UnfinishedReply):
            client.complete(QUESTION, [])
        assert client.spent == Decimal("0.003")  # 1,000 at $2 and 100 at $10 per million


def test_thinking_without_a_token_count_keeps_the_worst_case(tmp_path):
    def uncounted(url: str, headers: dict[str, str], body: bytes, timeout_s: float):
        message = {"role": "assistant", "content": "x", "reasoning_content": "private"}
        choice = {"message": message, "finish_reason": "stop"}
        return 200, json.dumps({"choices": [choice]}).encode()

    with open_paid_client(
        profile("deepseek-flash"), tmp_path / "spend", CAP, transport=uncounted
    ) as client:
        assert client.complete(QUESTION, []).reasoning == "private"
        assert client.spent > Decimal("0.0049")  # 4,096 output tokens at $1.20 per million


def test_replayed_thinking_reserves_what_it_was_billed_and_not_the_limit(tmp_path):
    """Haiku refuses prompts past 100,000 tokens, so a loose bound would block a normal run."""
    bodies = []

    def thinking(url: str, headers: dict[str, str], body: bytes, timeout_s: float):
        bodies.append(body)
        block = {"type": "thinking", "thinking": f"step {len(bodies)}", "signature": "s"}
        reply = {
            "content": [block],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 500, "output_tokens": 300},
        }
        return 200, json.dumps(reply).encode()

    conversation = list(QUESTION)
    with open_paid_client(
        profile("claude-haiku"), tmp_path / "spend", CAP, max_tokens=8_192, transport=thinking
    ) as client:
        for _ in range(20):
            reply = client.complete(conversation, [])
            turn = Message(role="assistant", content=reply.text, reasoning=reply.reasoning)
            conversation += [turn, *QUESTION]
    assert len(bodies) == 20

    reserved = [
        Decimal(entry["usd"])
        for entry in map(json.loads, (tmp_path / "spend").read_text().splitlines())
        if "input_tokens" not in entry
    ]
    extra = Decimal(len(bodies[-1]) - len(bodies[0]) + 19 * 300)
    assert reserved[-1] - reserved[0] == extra * Decimal("0.10") / 1_000_000


def test_a_prompt_beyond_the_priced_length_is_refused(tmp_path):
    api = FakeApi()
    long_prompt = [Message(role="user", content="x" * 100_000)]  # Haiku costs more past 100,000

    with open_paid_client(
        profile("claude-haiku"), tmp_path / "spend", CAP, transport=api
    ) as client:
        with pytest.raises(BudgetError, match="longer than"):
            client.complete(long_prompt, [])
        client.complete(QUESTION, [])
    assert api.calls == 1


def test_the_priced_length_itself_is_still_allowed(tmp_path):
    haiku = profile("claude-haiku")
    empty = len(AnthropicClient(haiku).request_body([Message(role="user", content="")], []))
    room = 100_000 - HIDDEN_INPUT_TOKENS - empty

    with open_paid_client(haiku, tmp_path / "spend", CAP, transport=FakeApi()) as client:
        client.complete([Message(role="user", content="x" * room)], [])
        with pytest.raises(BudgetError, match="longer than"):
            client.complete([Message(role="user", content="x" * (room + 1))], [])


def test_a_profile_kind_without_an_adapter_is_refused(tmp_path):
    bedrock = dataclasses.replace(profile().profile, kind="bedrock_converse")

    with pytest.raises(BudgetError, match="bedrock_converse"):
        with open_paid_client(
            dataclasses.replace(profile(), profile=bedrock), tmp_path / "spend", CAP
        ):
            pass


def test_models_can_share_one_ledger_and_one_cap(tmp_path):
    ledger = tmp_path / "spend"
    for name in ("anthropic", "claude-opus"):
        with open_paid_client(profile(name), ledger, CAP, transport=FakeApi()) as client:
            client.complete(QUESTION, [])

    assert spent(ledger) == Decimal("0.009")  # $0.003 for Sonnet and $0.006 for Opus


@pytest.mark.parametrize("cap", [Decimal(0), Decimal(-1), Decimal("NaN"), Decimal("Infinity")])
def test_the_cap_must_be_a_positive_amount(tmp_path, cap):
    with pytest.raises(ValueError, match="cap"):
        with open_paid_client(profile(), tmp_path / "spend", cap):
            pass


@pytest.mark.parametrize(
    "line",
    [
        "not json",
        '{"call": "a", "usd": "0.1"',
        "[]",
        '{"usd": "0.1"}',
        '{"call": "a"}',
        '{"call": "a", "usd": 0.1}',
        '{"call": "a", "usd": "-0.1"}',
        '{"call": "a", "usd": "0"}',
        '{"call": "a", "usd": "NaN"}',
        '{"call": "a", "usd": "free"}',
        "",
    ],
)
def test_a_damaged_ledger_is_refused_instead_of_read_as_zero(tmp_path, line):
    ledger = tmp_path / "spend"
    ledger.write_text(f'{{"call": "z", "usd": "1"}}\n{line}\n')

    with pytest.raises(BudgetError, match="line 2"):
        spent(ledger)


def test_a_last_line_cut_short_by_a_crash_is_refused(tmp_path):
    ledger = tmp_path / "spend"
    ledger.write_text('{"call": "a", "usd": "1"}')  # valid JSON, but the newline never arrived

    with pytest.raises(BudgetError, match="line 1"):
        spent(ledger)


def test_two_runs_cannot_share_a_ledger_at_the_same_time(tmp_path):
    ledger = tmp_path / "spend"
    with open_paid_client(profile(), ledger, CAP):
        with pytest.raises(BudgetError, match="in use"):
            spent(ledger)

    assert spent(ledger) == 0  # the lock ends with the run


def test_the_ledger_holds_amounts_but_no_text_and_no_key(tmp_path):
    ledger = tmp_path / "spend"
    with open_paid_client(profile(), ledger, CAP, transport=FakeApi()) as client:
        client.complete(QUESTION, [])

    records = [json.loads(line) for line in ledger.read_text().splitlines()]
    assert [set(record) for record in records] == [
        {"call", "usd"},
        {"call", "usd", "input_tokens", "output_tokens"},
    ]
    assert records[0]["call"] == records[1]["call"]


def test_the_output_limit_and_effort_reach_the_request(tmp_path):
    sent: list[dict] = []

    def recording(url: str, headers: dict[str, str], body: bytes, timeout_s: float):
        sent.append(json.loads(body))
        return FakeApi(output_tokens=10)(url, headers, body, timeout_s)

    options: dict[str, Callable | int | str] = {"transport": recording, "effort": "medium"}
    with open_paid_client(profile(), tmp_path / "a", CAP, max_tokens=50, **options) as client:
        client.complete(QUESTION, [])

    assert (sent[0]["max_tokens"], sent[0]["output_config"]) == (50, {"effort": "medium"})


def test_nothing_else_in_the_project_builds_the_paid_client():
    root = Path(__file__).resolve().parents[2]
    users = {
        path.name
        for folder in ("src", "scripts", "evals")
        for path in (root / folder).rglob("*.py")
        if "AnthropicClient(" in path.read_text(encoding="utf-8")
    }

    assert users == {"budget.py"}
