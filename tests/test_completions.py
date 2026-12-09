"""Tests for Stryx shell completion."""

from __future__ import annotations

import pytest

from stryx.interface.completions import completion_candidates, run_completions


def test_root_commands() -> None:
    assert completion_candidates(["s"]) == ["schedule"]
    assert "cloud" not in completion_candidates([""])


def test_schedule_actions() -> None:
    assert completion_candidates(["schedule", "r"]) == ["remove", "run"]


def test_report_flags() -> None:
    assert "--type" in completion_candidates(["report", "--t"])


@pytest.mark.parametrize("shell", ["zsh", "bash", "fish"])
def test_scripts(shell: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert run_completions([shell]) == 0
    assert "stryx" in capsys.readouterr().out


def test_unknown_shell() -> None:
    assert run_completions(["nope"]) == 2
