"""Path confinement: every path the model supplies stays inside the repository."""

from __future__ import annotations

import pytest

from veritriage.tools import ToolError
from veritriage.tools.paths import confine


def test_accepts_a_relative_path_inside_the_repository(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("print('hi')")

    assert confine(tmp_path, "src/app.py") == "src/app.py"


def test_refuses_paths_that_escape_the_repository_or_name_nothing(tmp_path):
    for bad in ["../secret", "src/../../secret", "/etc/passwd", "", ".", "a\x00b", "src\\app.py"]:
        with pytest.raises(ToolError):
            confine(tmp_path, bad)


def test_refuses_a_symbolic_link_that_leaves_the_repository(tmp_path):
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    repo.mkdir()
    outside.mkdir()
    (outside / "key.txt").write_text("secret")
    (repo / "link").symlink_to(outside)

    with pytest.raises(ToolError):
        confine(repo, "link/key.txt")
