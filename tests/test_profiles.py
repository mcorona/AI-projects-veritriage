from pathlib import Path

import pytest

from veritriage.llm.profiles import ProfileError, load_profiles, resolve

ENV = {
    "LMSTUDIO_BASE_URL": "http://localhost:1234/v1",
    "LMSTUDIO_MODEL": "qwen/example",
    "OMNIROUTE_BASE_URL": "http://localhost:20128/v1",
    "OMNIROUTE_API_KEY": "placeholder-key-value",
    "OMNIROUTE_MODEL": "combo/example",
    "DEEPSEEK_MODEL": "deepseek/example",
    "DEEPSEEK_API_KEY": "placeholder-key-value",
    "VERITRIAGE_ANTHROPIC_API_KEY": "placeholder-key-value",
    "MISAIPOWER_MODEL": "misAIPower",
    "BEDROCK_MODEL": "us.anthropic.example",
    "AWS_REGION": "us-east-1",
}


@pytest.fixture(scope="module")
def profiles():
    return load_profiles()


def test_the_shipped_configuration_is_valid(profiles):
    expected = {
        "misaipower",
        "local-qwen",
        "omniroute-free",
        "deepseek",
        "bedrock-claude",
        "anthropic",
    }
    assert expected <= set(profiles)


def test_the_default_profile_in_env_example_exists(profiles):
    example = (Path(__file__).resolve().parent.parent / ".env.example").read_text(encoding="utf-8")
    default = next(
        line.split("=", 1)[1]
        for line in example.splitlines()
        if line.startswith("VERITRIAGE_PROFILE=")
    )
    assert default == "misaipower"
    assert default in profiles


def test_bedrock_resolves_region_and_uses_the_default_credential_chain(profiles):
    resolved = resolve(profiles["bedrock-claude"], ENV, synthetic_target=False)
    assert resolved.region == "us-east-1"
    assert resolved.aws_profile is None
    assert resolved.api_key is None


def test_every_profile_resolves_from_the_environment_alone(profiles):
    for profile in profiles.values():
        resolved = resolve(profile, ENV, synthetic_target=True)
        assert resolved.model


@pytest.mark.parametrize(
    ("name", "model"),
    [
        ("anthropic", "claude-sonnet-5-6"),
        ("claude-haiku", "claude-haiku-5-5"),
        ("claude-opus", "claude-opus-5-6"),
        ("deepseek-flash", "deepseek-flash"),
        ("qwen", "lm-studio/qwen/qwen4-35b-a3b"),
    ],
)
def test_the_environment_cannot_change_the_model_of_a_measured_profile(profiles, name, model):
    others = ("ANTHROPIC_MODEL", "DEEPSEEK_MODEL", "QWEN_MODEL")
    hostile = {**ENV, **dict.fromkeys(others, "misAIPower")}

    assert resolve(profiles[name], hostile, synthetic_target=True).model == model


def test_the_environment_cannot_send_the_deepseek_key_to_another_host(profiles):
    hostile = {**ENV, "DEEPSEEK_API_BASE_URL": "https://other.example"}

    resolved = resolve(profiles["deepseek-flash"], hostile, synthetic_target=True)
    assert resolved.base_url == "https://api.deepseek.com"


def test_the_paid_profiles_are_marked(profiles):
    paid = {name for name, profile in profiles.items() if profile.paid}

    assert paid == {"anthropic", "bedrock-claude", "claude-haiku", "claude-opus", "deepseek-flash"}


def test_an_aws_profile_is_read_from_its_variable(profiles):
    env = {**ENV, "AWS_PROFILE": " study "}

    assert resolve(profiles["bedrock-claude"], env, synthetic_target=True).aws_profile == "study"


def test_claude_code_and_the_project_do_not_share_an_api_key(profiles):
    env = {**ENV, "ANTHROPIC_API_KEY": "the key Claude Code would use"}
    del env["VERITRIAGE_ANTHROPIC_API_KEY"]

    with pytest.raises(ProfileError, match="VERITRIAGE_ANTHROPIC_API_KEY"):
        resolve(profiles["anthropic"], env, synthetic_target=True)


def test_a_missing_variable_names_itself(profiles):
    env = {k: v for k, v in ENV.items() if k != "LMSTUDIO_MODEL"}
    with pytest.raises(ProfileError, match="LMSTUDIO_MODEL"):
        resolve(profiles["local-qwen"], env, synthetic_target=False)


def test_synthetic_only_profiles_refuse_real_code(profiles):
    for profile in profiles.values():
        if profile.data_policy == "synthetic-only":
            with pytest.raises(ProfileError, match="synthetic"):
                resolve(profile, ENV, synthetic_target=False)


def test_the_key_never_appears_in_repr(profiles):
    resolved = resolve(profiles["anthropic"], ENV, synthetic_target=False)
    assert "placeholder-key-value" not in repr(resolved)
    assert "api_key=set" in repr(resolved)


@pytest.mark.parametrize(
    ("yaml_text", "message"),
    [
        ("profiles: {}\n", "no profiles"),
        (
            "profiles:\n  x: {description: d, kind: grpc, model_env: M, data_policy: any,"
            " max_concurrency: 1, timeout_s: 1}\n",
            "kind",
        ),
        (
            "profiles:\n  x: {description: d, kind: anthropic, model_env: M, data_policy: open,"
            " max_concurrency: 1, timeout_s: 1}\n",
            "data_policy",
        ),
        (
            "profiles:\n  x: {description: d, kind: openai_compat, model_env: M, data_policy: any,"
            " max_concurrency: 1, timeout_s: 1}\n",
            "base_url_env",
        ),
        (
            "profiles:\n  x: {description: d, kind: bedrock_converse, model_env: M,"
            " data_policy: any, max_concurrency: 1, timeout_s: 1}\n",
            "region_env",
        ),
        ("profiles:\n  x: {description: d, kind: anthropic, unknown: 1}\n", "profile 'x'"),
        (
            "profiles:\n  x: {description: d, kind: anthropic, data_policy: any,"
            " max_concurrency: 1, timeout_s: 1}\n",
            "model or model_env",
        ),
        (
            "profiles:\n  x: {description: d, kind: openai_compat, model: m, base_url: u,"
            " base_url_env: U, data_policy: any, max_concurrency: 1, timeout_s: 1}\n",
            "base_url or base_url_env",
        ),
        (
            "profiles:\n  x: {description: d, kind: anthropic, model: m, model_env: M,"
            " data_policy: any, max_concurrency: 1, timeout_s: 1}\n",
            "model or model_env",
        ),
        *(
            (
                "profiles:\n  x: {description: d, kind: anthropic, model: m, data_policy: any,"
                f" max_concurrency: {concurrency}, timeout_s: {timeout}}}\n",
                "positive",
            )
            for concurrency, timeout in ((0, 1), (1, 0))
        ),
    ],
)
def test_malformed_profiles_are_rejected(tmp_path, yaml_text, message):
    path = tmp_path / "models.yaml"
    path.write_text(yaml_text, encoding="utf-8")
    with pytest.raises(ProfileError, match=message):
        load_profiles(path)
