from __future__ import annotations

from types import SimpleNamespace
from typing import TYPE_CHECKING
from unittest.mock import AsyncMock

import pytest

from stryx.config import loader
from stryx.interface import cli


if TYPE_CHECKING:
    from pathlib import Path


@pytest.mark.asyncio
async def test_headless_panel_lists_all_configured_models_before_activity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("STRYX_LLM", "provider/main")
    monkeypatch.setenv("STRYX_EFFORT_LLMS", "provider/flash,provider/pro")
    monkeypatch.setattr(loader, "_cached", None)
    monkeypatch.setattr(loader, "_override", tmp_path / "cli-config.json")
    monkeypatch.setattr(cli, "run_stryx_scan", AsyncMock())
    monkeypatch.setattr(cli.atexit, "register", lambda *_: None)
    monkeypatch.setattr(cli.signal, "signal", lambda *_: None)
    monkeypatch.setattr(cli, "set_global_report_state", lambda _: None)
    await cli.run_cli(
        SimpleNamespace(
            run_name="model-display", targets_info=[], instruction="", non_interactive=True
        )
    )

    output = capsys.readouterr().out
    assert "Model provider/main" in output
    assert "Sub-agent models provider/flash, provider/pro" in output
