"""Move saved scan directories between history and a local trash folder."""

from __future__ import annotations

import shutil
from pathlib import Path
from threading import Lock

from stryx.core.paths import run_record_path
from stryx.interface.viewer.transcript import read_run_summary


TRASH_NAME = ".trash"
_lock = Lock()


def saved_run(base: Path, name: str) -> Path | None:
    if (
        name.casefold() == TRASH_NAME
        or not name
        or name.endswith((".", " "))
        or Path(name).name != name
        or any(c in name for c in "/\\:\0")
    ):
        return None
    path = base / name
    if path.is_symlink() or path.is_junction() or not path.is_dir():
        return None
    record = run_record_path(path)
    return path if record.is_file() and not record.is_symlink() else None


def saved_runs(base: Path) -> list[Path]:
    if not base.is_dir():
        return []
    modified: dict[Path, float] = {}
    for child in base.iterdir():
        try:
            if saved_run(base, child.name) is not None:
                modified[child] = run_record_path(child).stat().st_mtime
        except FileNotFoundError:
            continue
    return sorted(modified, key=modified.__getitem__, reverse=True)


def trash_dir(base: Path) -> Path:
    path = base / TRASH_NAME
    if path.is_symlink() or path.is_junction():
        raise ValueError("The scan trash folder must be a local directory.")
    return path


def manage_run(base: Path, name: str, action: str, *, live_run: Path | None) -> None:
    with _lock:
        trash = trash_dir(base)
        source = saved_run(base if action == "trash" else trash, name)
        if source is None:
            raise FileNotFoundError("Scan is no longer in this list.")
        if action == "trash":
            if source == live_run or not read_run_summary(source).get("finished"):
                raise ValueError("Only finished scans can be moved to Trash.")
            trash.mkdir(exist_ok=True)
            destination = trash / name
        elif action == "restore":
            destination = base / name
        elif action == "delete":
            shutil.rmtree(source)
            return
        else:
            raise ValueError("Unknown scan action.")
        if destination.exists() or destination.is_symlink() or destination.is_junction():
            raise ValueError("A scan with that directory name already exists at the destination.")
        source.rename(destination)
