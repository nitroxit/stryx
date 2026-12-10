"""Recurring scans and the ``stryx schedule`` / ``stryx report`` commands.

Schedules live in the viewer workspace settings (``~/.stryx/workspace``), so
they can be edited from the web UI and run by ``stryx schedule run``, a small
foreground loop that launches ``stryx -n`` for every due schedule.
"""

from __future__ import annotations

import argparse
import secrets
import subprocess  # nosec B404
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from stryx.interface.viewer import integrations, workspace


SCAN_MODES = ("quick", "standard", "deep")
INTERVAL_HOURS = {"hourly": 1, "daily": 24, "weekly": 168, "monthly": 720}


def clean_schedule(raw: dict[str, Any]) -> dict[str, Any] | None:
    """Validate one schedule; returns None when it has no usable target."""
    target = str(raw.get("target") or "").strip()[:500]
    if not target:
        return None
    interval = raw.get("interval") if raw.get("interval") in INTERVAL_HOURS else "weekly"
    mode = raw.get("scan_mode") if raw.get("scan_mode") in SCAN_MODES else "standard"
    return {
        "id": str(raw.get("id") or secrets.token_hex(6))[:32],
        "name": str(raw.get("name") or target)[:120],
        "target": target,
        "scan_mode": mode,
        "interval": interval,
        "instruction": str(raw.get("instruction") or "")[:4000],
        "enabled": raw.get("enabled", True) is not False,
        "last_run": str(raw.get("last_run") or "")[:32] or None,
    }


def is_due(schedule: dict[str, Any], now: datetime | None = None) -> bool:
    if not schedule.get("enabled"):
        return False
    last = schedule.get("last_run")
    if not last:
        return True
    try:
        previous = datetime.fromisoformat(str(last).replace("Z", "+00:00"))
    except ValueError:
        return True
    now = now or datetime.now(UTC)
    return now - previous >= timedelta(hours=INTERVAL_HOURS[schedule["interval"]])


def _mark_run(schedule_id: str) -> None:
    settings = workspace.get_settings()
    stamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    schedules = [
        {**s, "last_run": stamp} if s.get("id") == schedule_id else s
        for s in settings.get("schedules") or []
    ]
    workspace.save_settings({"schedules": schedules})


def launch(schedule: dict[str, Any]) -> int:
    """Run one scheduled scan to completion and fire the scan.completed webhook."""
    command = [
        sys.executable,
        "-c",
        "from stryx.interface.main import main; main()",
        "-n",
        "-t",
        schedule["target"],
        "--scan-mode",
        schedule["scan_mode"],
    ]
    if schedule.get("instruction"):
        command += ["--instruction", schedule["instruction"]]
    workspace.audit("schedule.started", schedule=schedule["name"], target=schedule["target"])
    _mark_run(schedule["id"])
    code = subprocess.run(command, check=False).returncode  # nosec B603
    workspace.audit("schedule.finished", schedule=schedule["name"], exit_code=code)
    integrations.dispatch(
        "scan.completed",
        {"run": schedule["name"], "title": schedule["target"], "exit_code": code},
        background=False,
    )
    return code


def run_schedule(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="stryx schedule", description="Manage recurring scans.")
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("list", help="Show configured schedules.")
    add = sub.add_parser("add", help="Add a recurring scan.")
    add.add_argument("target")
    add.add_argument("--name")
    add.add_argument("--interval", choices=sorted(INTERVAL_HOURS), default="weekly")
    add.add_argument("--scan-mode", choices=SCAN_MODES, default="standard")
    add.add_argument("--instruction", default="")
    remove = sub.add_parser("remove", help="Delete a schedule by id.")
    remove.add_argument("id")
    run = sub.add_parser("run", help="Run due schedules in the foreground.")
    run.add_argument("--once", action="store_true", help="Check once and exit.")
    run.add_argument("--poll-seconds", type=int, default=60)
    args = parser.parse_args(argv)

    schedules = workspace.get_settings().get("schedules") or []
    if args.action == "list":
        for item in schedules:
            state = "on" if item.get("enabled", True) else "off"
            print(f"{item['id']}  {item['interval']:<8} {item['scan_mode']:<8} {state:<3} "
                  f"{item['target']}  last={item.get('last_run') or 'never'}")
        return 0
    if args.action == "add":
        item = clean_schedule(
            {
                "target": args.target,
                "name": args.name,
                "interval": args.interval,
                "scan_mode": args.scan_mode,
                "instruction": args.instruction,
            }
        )
        if item is None:
            print("A target is required.", file=sys.stderr)
            return 2
        workspace.save_settings({"schedules": [*schedules, item]})
        print(f"Added schedule {item['id']}")
        return 0
    if args.action == "remove":
        kept = [s for s in schedules if s.get("id") != args.id]
        if len(kept) == len(schedules):
            print("No schedule with that id.", file=sys.stderr)
            return 1
        workspace.save_settings({"schedules": kept})
        return 0
    while True:
        for item in workspace.get_settings().get("schedules") or []:
            cleaned = clean_schedule(item)
            if cleaned and is_due(item):
                launch(cleaned)
        if args.once:
            return 0
        time.sleep(max(args.poll_seconds, 5))


def run_report(argv: list[str]) -> int:
    from stryx.core.paths import latest_run_dir, run_dir_for
    from stryx.interface.viewer.report_pdf import REPORT_TYPES, build_report

    parser = argparse.ArgumentParser(
        prog="stryx report", description="Generate a branded PDF report for a run."
    )
    parser.add_argument("run", nargs="?", help="Run name (defaults to the most recent run).")
    parser.add_argument("--type", choices=sorted(REPORT_TYPES), default="technical")
    parser.add_argument("--title", help="Report / scan name shown on the cover.")
    parser.add_argument("--client", help="Client name.")
    parser.add_argument("--provider", help="Provider name.")
    parser.add_argument("--baseline", help="Earlier run to compare against (retest reports).")
    parser.add_argument(
        "--baselines", nargs="+", metavar="RUN",
        help="Up to 5 earlier runs to compare a condensed report against (implies --compare).",
    )
    parser.add_argument(
        "--compare", action="store_true",
        help="Compare a condensed report with earlier scans (default: the latest earlier runs).",
    )
    parser.add_argument(
        "--ai-match", action="store_true",
        help="Validate cross-run finding matches with the configured LLM (condensed).",
    )
    parser.add_argument("--password", help="Encrypt the PDF with this password.")
    parser.add_argument("--out", help="Output file (default: ./<generated name>.pdf).")
    args = parser.parse_args(argv)

    run_dir = run_dir_for(args.run) if args.run else latest_run_dir()
    if run_dir is None or not run_dir.is_dir():
        print("Run not found.", file=sys.stderr)
        return 1
    options: dict[str, Any] = {
        **(workspace.get_settings().get("branding") or {}),
        "assetNames": workspace.get_settings().get("assetNames") or {},
        "reportType": args.type,
        "compareHistory": bool(args.compare or args.baselines),
    }
    for key, value in (("title", args.title), ("clientName", args.client),
                       ("providerName", args.provider)):
        if value:
            options[key] = value
    baseline = run_dir_for(args.baseline) if args.baseline else None
    baselines = [run_dir_for(name) for name in args.baselines or []]
    if len(baselines) > 5 or any(not d.is_dir() for d in baselines):
        print("--baselines takes up to 5 existing runs.", file=sys.stderr)
        return 1
    try:
        pdf, filename = build_report(
            run_dir, options, baseline_dir=baseline, password=args.password,
            baseline_dirs=baselines, ai_match=args.ai_match,
        )
    except ValueError as exc:
        print(f"Cannot build report: {exc}", file=sys.stderr)
        return 1
    target = Path(args.out or filename)
    target.write_bytes(pdf)
    workspace.audit("report.generated", run=run_dir.name, report_type=args.type, source="cli")
    print(target)
    return 0
