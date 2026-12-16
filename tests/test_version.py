"""Tests for the package version.

The version must change in exactly two places, together: `pyproject.toml` and
`src/veritriage/__init__.py`. This test fails the moment they drift.
"""

import tomllib
from pathlib import Path

import veritriage

REPOSITORY = Path(__file__).resolve().parents[1]


def test_the_package_version_matches_pyproject():
    with (REPOSITORY / "pyproject.toml").open("rb") as handle:
        declared = tomllib.load(handle)["project"]["version"]
    assert veritriage.__version__ == declared
