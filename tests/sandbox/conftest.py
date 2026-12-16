"""Load the scripts in sandbox/ as modules: they run inside the image, so they are not a package."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

# No resolve(): under the mutator's symlink overlay, resolve() would load the unmutated original.
SANDBOX_DIR = Path(__file__).parents[2] / "sandbox"


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"sandbox_{name}", SANDBOX_DIR / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def check() -> ModuleType:
    return _load("check")


@pytest.fixture
def merge_rules() -> ModuleType:
    return _load("merge_rules")
