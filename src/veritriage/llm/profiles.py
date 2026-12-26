"""Model profiles: which model a run uses, where it lives, and what data it may see.

Profiles are declared in `config/models.yaml`. Keys come from the environment at the moment a
profile is resolved, never from a file; an address or a model name comes from either one. A resolved
profile never shows its key in `repr`, logs or traces.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

import yaml

DEFAULT_PATH = Path(__file__).resolve().parents[3] / "config" / "models.yaml"
KINDS = ("openai_compat", "anthropic", "bedrock_converse")
DATA_POLICIES = ("any", "synthetic-only")


class ProfileError(ValueError):
    """A profile is missing, malformed, or cannot be resolved from the environment."""


@dataclass(frozen=True)
class Profile:
    name: str
    description: str
    kind: str
    data_policy: str
    max_concurrency: int
    timeout_s: int
    model: str | None = None
    model_env: str | None = None
    paid: bool = False
    base_url: str | None = None
    base_url_env: str | None = None
    api_key_env: str | None = None
    region_env: str | None = None
    aws_profile_env: str | None = None


@dataclass(frozen=True)
class ResolvedProfile:
    profile: Profile
    model: str
    base_url: str | None
    api_key: str | None = field(default=None, repr=False)
    region: str | None = None
    aws_profile: str | None = None

    def __repr__(self) -> str:
        key = "set" if self.api_key else "unset"
        return (
            f"ResolvedProfile(name={self.profile.name!r}, model={self.model!r}, "
            f"base_url={self.base_url!r}, region={self.region!r}, api_key={key})"
        )


def load_profiles(path: Path | str = DEFAULT_PATH) -> dict[str, Profile]:
    with Path(path).open(encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}
    profiles: dict[str, Profile] = {}
    for name, spec in (raw.get("profiles") or {}).items():
        try:
            profile = Profile(name=name, **spec)
        except TypeError as err:
            raise ProfileError(f"profile {name!r}: {err}") from None
        for is_valid, rule in _rules(profile):
            if not is_valid:
                raise ProfileError(f"profile {name!r}: {rule}")
        profiles[name] = profile
    if not profiles:
        raise ProfileError("no profiles defined")
    return profiles


def _rules(profile: Profile) -> tuple[tuple[bool, str], ...]:
    """Each rule a declared profile must meet, with the message that explains it."""
    has_one_address = bool(profile.base_url) != bool(profile.base_url_env)
    return (
        (profile.kind in KINDS, f"kind must be one of {KINDS}"),
        (profile.data_policy in DATA_POLICIES, f"data_policy must be one of {DATA_POLICIES}"),
        (bool(profile.model) != bool(profile.model_env), "give either model or model_env"),
        (
            profile.kind != "openai_compat" or has_one_address,
            "an openai_compat profile needs either base_url or base_url_env",
        ),
        (
            profile.kind != "bedrock_converse" or bool(profile.region_env),
            "a bedrock_converse profile needs region_env",
        ),
        (min(profile.max_concurrency, profile.timeout_s) > 0, "limits must be positive"),
    )


def resolve(
    profile: Profile,
    env: Mapping[str, str] | None = None,
    *,
    synthetic_target: bool,
) -> ResolvedProfile:
    """Read the profile's settings from the environment and enforce its data policy.

    `synthetic_target` states whether the run's target is one of the repository's own fixtures.
    A `synthetic-only` profile refuses any other target before a single call is made.
    """
    env = os.environ if env is None else env
    if profile.data_policy == "synthetic-only" and not synthetic_target:
        raise ProfileError(
            f"profile {profile.name!r} may only see synthetic fixtures; "
            "choose a local profile for real code"
        )

    return ResolvedProfile(
        profile=profile,
        model=profile.model or _setting(profile, env, profile.model_env),
        base_url=profile.base_url or _setting(profile, env, profile.base_url_env),
        api_key=_setting(profile, env, profile.api_key_env),
        region=_setting(profile, env, profile.region_env),
        # Empty means the default credential chain (for example, a role in AWS).
        aws_profile=env.get(profile.aws_profile_env or "", "").strip() or None,
    )


def _setting(profile: Profile, env: Mapping[str, str], var: str | None) -> str | None:
    """Read a variable the profile declares; a declared one must be set."""
    if var is None:
        return None
    value = env.get(var, "").strip()
    if not value:
        raise ProfileError(f"profile {profile.name!r}: set {var} (see .env.example)")
    return value
