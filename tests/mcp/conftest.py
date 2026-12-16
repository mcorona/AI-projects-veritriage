"""Async support for the MCP tests: anyio's pytest plugin, on asyncio (trio is not installed)."""

from __future__ import annotations

import pytest


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"
