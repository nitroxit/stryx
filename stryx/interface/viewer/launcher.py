"""Start Stryx scans and retests from the web UI as background ``stryx -n`` processes.

Each launch gets a fixed run name so its run directory (and the retest plan in
it) is known up front. Jobs are tracked in memory for this viewer process and
persisted to the workspace so the list survives a restart; a job's live state
is always re-read from its run record.
"""

from __future__ import annotations

import json
import re
import secrets
import subprocess  # nosec B404
import sys
import threading
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from stryx.core.paths import run_record_path
from stryx.interface.viewer import retests, workspace
from stryx.interface.viewer.transcript import read_run_summary


if TYPE_CHECKING:
    from pathlib import Path


SCAN_MODES = ("quick", "standard", "deep")
_JOBS_FILE = "scan_jobs.json"
_MAX_JOBS = 200
_lock = threading.Lock()
_processes: dict[str, subprocess.Popen[bytes]] = {}


class LaunchError(ValueError):
    """Raised for an invalid launch request."""


def _slug(text: str) -> str:
    host = re.sub(r"^[a-z]+://", "", text.lower()).split("/")[0]
    return re.sub(r"[^a-z0-9]+", "-", host).strip("-")[:32] or "target"


def _load_jobs() -> list[dict[str, Any]]:
    try:
        data = json.loads((workspace.WORKSPACE_DIR / _JOBS_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [j for j in data if isinstance(j, dict)] if isinstance(data, list) else []


def _save_jobs(jobs: list[dict[str, Any]]) -> None:
    workspace.WORKSPACE_DIR.mkdir(parents=True, exist_ok=True)
    (workspace.WORKSPACE_DIR / _JOBS_FILE).write_text(
        json.dumps(jobs[-_MAX_JOBS:], indent=2), encoding="utf-8"
    )


def _clean_target(raw: Any) -> str:
    target = str(raw or "").strip()
    if (
        not target
        or len(target) > 500
        or target.startswith("-")
        or any(c in target for c in "\r\n\0")
    ):
        raise LaunchError("enter a valid target (URL, domain, IP or repository)")
    return target


def start(
    base_dir: Path,
    *,
    target: Any,
    kind: str,
    scan_mode: Any = None,
    instruction: Any = "",
    references: list[dict[str, Any]] | None = None,
    include_retests: bool = False,
) -> dict[str, Any]:
    """Launch a scan (``kind='scan'``) or a retest (``kind='retest'``) for ``target``."""
    target = _clean_target(target)
    if kind not in retests.KINDS:
        raise LaunchError("unknown scan kind")
    refs = references or []
    if kind == "retest" and not refs:
        raise LaunchError("select at least one finding to retest")
    mode = scan_mode if scan_mode in SCAN_MODES else ("quick" if kind == "retest" else "standard")
    extra = str(instruction or "")[:4000]
    name = f"{'retest' if kind == 'retest' else 'scan'}-{_slug(target)}_{secrets.token_hex(3)}"
    run_dir = base_dir / name
    plan = retests.new_plan(kind, target, refs, scan_mode=mode, include_retests=include_retests)
    retests.write_plan(run_dir, plan)
    command = [
        sys.executable,
        "-c",
        "from stryx.interface.main import main; main()",
        "-n",
        "-t",
        target,
        "--scan-mode",
        mode,
        "--run-name",
        name,
    ]
    if refs or extra.strip():
        text = retests.build_instruction(kind, refs, extra) if refs else extra
        (run_dir / retests.INSTRUCTION_FILE).write_text(text, encoding="utf-8")
        command += ["--instruction-file", str(run_dir / retests.INSTRUCTION_FILE)]
    log = (run_dir / "launcher.log").open("wb")
    try:
        process = subprocess.Popen(  # nosec B603
            command,
            cwd=str(base_dir.parent),
            stdout=log,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
        )
    finally:
        log.close()
    job = {
        "id": secrets.token_hex(6),
        "run": name,
        "kind": kind,
        "target": target,
        "scan_mode": mode,
        "references": len(refs),
        "pid": process.pid,
        "started": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    with _lock:
        _processes[job["id"]] = process
        _save_jobs([*_load_jobs(), job])
    workspace.audit(f"{kind}.started", run=name, target=target, references=len(refs), mode=mode)
    return _with_state(job, base_dir)


def _with_state(job: dict[str, Any], base_dir: Path) -> dict[str, Any]:
    process = _processes.get(job["id"])
    code = process.poll() if process is not None else None
    run_dir = base_dir / job["run"]
    has_record = run_record_path(run_dir).is_file()
    record = read_run_summary(run_dir) if has_record else {}
    if record.get("finished"):
        state = str(record.get("status") or "completed")
    elif process is not None and code is None:
        state = "running"
    elif process is not None:
        state = "failed" if code not in (0, 2) else "completed"
    else:
        state = str(record.get("status") or "unknown")
    return {**job, "state": state, "exit_code": code, "has_record": has_record}


def jobs(base_dir: Path) -> list[dict[str, Any]]:
    with _lock:
        saved = _load_jobs()
    return [_with_state(j, base_dir) for j in reversed(saved) if (base_dir / j["run"]).is_dir()]


def stop(job_id: str) -> bool:
    process = _processes.get(job_id)
    if process is None or process.poll() is not None:
        return False
    process.terminate()
    workspace.audit("scan.stopped", job=job_id)
    return True


def read_log(base_dir: Path, run: str, limit: int = 8000) -> str:
    root = base_dir.resolve()
    path = (root / run / "launcher.log").resolve()
    if path.parent.parent != root:
        return ""
    try:
        data = path.read_bytes()
    except OSError:
        return ""
    return data[-limit:].decode("utf-8", "replace")
