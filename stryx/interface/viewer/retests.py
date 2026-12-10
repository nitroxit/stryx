"""Retest plans: which earlier findings a scan was asked to re-verify, and how it went.

A scan started from the web UI can carry a *plan* (``scan_plan.json`` in its run
directory) listing references to earlier findings. A ``retest`` plan asks the
agents to strictly re-validate only those findings; a ``scan`` plan runs a
normal assessment that also re-verifies them. Outcomes are derived after the
run so that history only marks a finding remediated when a scan actually
re-tested it and found it no longer reproducible.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from stryx.core.paths import run_record_path
from stryx.interface.viewer import workspace
from stryx.interface.viewer.history import MAX_BASELINES, _run_time, similarity
from stryx.interface.viewer.insights import asset_inventory, enriched_findings, run_dirs
from stryx.interface.viewer.transcript import read_report_markdown, read_run_summary


if TYPE_CHECKING:
    from pathlib import Path


PLAN_FILE = "scan_plan.json"
INSTRUCTION_FILE = "scan_instruction.md"
MAX_REFERENCES = 100
KINDS = ("scan", "retest")
_SKIP_TRIAGE = {"ignored", "accepted_risk"}
_INCOMPLETE = {"failed", "stopped", "interrupted"}


class RetestError(ValueError):
    """Raised for an invalid retest selection."""


def read_plan(run_dir: Path) -> dict[str, Any] | None:
    try:
        data = json.loads((run_dir / PLAN_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def write_plan(run_dir: Path, plan: dict[str, Any]) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / PLAN_FILE).write_text(json.dumps(plan, indent=2), encoding="utf-8")


def run_kind(run_dir: Path) -> str:
    plan = read_plan(run_dir)
    return "retest" if plan and plan.get("kind") == "retest" else "scan"


def run_targets(run_dir: Path) -> set[str]:
    record = read_run_summary(run_dir)
    found = {
        str(t.get("original"))
        for t in record.get("targets_info") or []
        if isinstance(t, dict) and t.get("original")
    }
    plan = read_plan(run_dir)
    if not found and plan and plan.get("target"):
        found.add(str(plan["target"]))
    return found


def _clip(value: Any, limit: int) -> str:
    text = str(value or "").strip()
    return text if len(text) <= limit else text[: limit - 3] + "..."


def make_reference(run: str, finding: dict[str, Any]) -> dict[str, Any]:
    return {
        "run": run,
        "id": finding["id"],
        "fingerprint": finding["fingerprint"],
        "title": _clip(finding.get("title") or "Untitled", 200),
        "severity": finding.get("severity") or "info",
        "endpoint": _clip(finding.get("endpoint"), 300),
        "method": _clip(finding.get("method"), 12),
        "cwe": _clip(finding.get("cwe"), 40),
        "description": _clip(finding.get("description"), 700),
        "poc": _clip(finding.get("poc_description") or finding.get("poc_script_code"), 900),
    }


def _label(refs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{**ref, "label": f"RT-{n:02d}"} for n, ref in enumerate(refs, 1)]


def select_references(base_dir: Path, selections: Any) -> list[dict[str, Any]]:
    """Resolve ``[{run, ids}]`` from the follow-up page into labelled references."""
    if not isinstance(selections, list) or not selections:
        raise RetestError("select at least one finding to retest")
    root = base_dir.resolve()
    refs: dict[str, dict[str, Any]] = {}
    for item in selections:
        if not isinstance(item, dict):
            continue
        run_dir = (root / str(item.get("run") or "")).resolve()
        if run_dir.parent != root or not run_record_path(run_dir).is_file():
            raise RetestError(f"unknown run: {item.get('run')}")
        wanted = {str(i) for i in item.get("ids") or []}
        by_id = {f["id"]: f for f in enriched_findings(run_dir)}
        missing = wanted - set(by_id)
        if missing:
            raise RetestError(f"unknown finding in {run_dir.name}: {sorted(missing)[0]}")
        for vid in sorted(wanted):
            ref = make_reference(run_dir.name, by_id[vid])
            refs.setdefault(ref["fingerprint"], ref)
    if not refs:
        raise RetestError("select at least one finding to retest")
    if len(refs) > MAX_REFERENCES:
        raise RetestError(f"retest at most {MAX_REFERENCES} findings at a time")
    return _label(list(refs.values()))


def _target_runs(base_dir: Path, target: str, include_retests: bool = True) -> list[Path]:
    runs = [d for d in run_dirs(base_dir) if target in run_targets(d)]
    if not include_retests:
        runs = [d for d in runs if run_kind(d) != "retest"]
    return sorted(runs, key=_run_time, reverse=True)


def open_references(
    base_dir: Path, target: str, include_retests: bool = True
) -> list[dict[str, Any]]:
    """Findings of ``target`` not yet verified fixed, from its latest scans (and retests)."""
    from stryx.interface.viewer.history import compare_history

    runs = _target_runs(base_dir, target, include_retests)[: MAX_BASELINES + 1]
    if not runs:
        return []
    current, earlier = runs[0], [d.name for d in runs[1:]]
    index = {d.name: {f["id"]: f for f in enriched_findings(d)} for d in runs}
    refs: list[dict[str, Any]] = []
    if not earlier:
        picks = [(current.name, f) for f in index[current.name].values()]
    else:
        data = compare_history(base_dir, current.name, earlier)
        picks = []
        for track in data["tracks"]:
            if track["status"] == "fixed":
                continue
            run = track["last_seen"]
            finding = index.get(run, {}).get(track["finding_ids"].get(run, ""))
            if finding is not None:
                picks.append((run, finding))
    seen: set[str] = set()
    for run, finding in picks:
        if finding["triage"].get("status") in _SKIP_TRIAGE or finding["fingerprint"] in seen:
            continue
        seen.add(finding["fingerprint"])
        refs.append(make_reference(run, finding))
    return _label(refs[:MAX_REFERENCES])


def build_instruction(kind: str, refs: list[dict[str, Any]], extra: str = "") -> str:
    """The agent instruction for a retest or a scan that also re-verifies ``refs``."""
    lines: list[str] = []
    if kind == "retest":
        lines += [
            "REMEDIATION RETEST ONLY. This is not a full penetration test.",
            "Strictly re-test and validate only the previously reported findings listed below.",
            "Do not hunt for new vulnerabilities and do not expand the scope beyond what is "
            "needed to reproduce each finding.",
        ]
    else:
        lines += [
            "Run the normal assessment. In addition, re-verify every previously reported "
            "finding listed below, even if it is outside the areas you would otherwise focus on.",
        ]
    lines += [
        "",
        "For each listed finding:",
        "- Try to reproduce it the way it was originally reported (same endpoint, parameter and payload "
        "where possible), then try reasonable variants in case the fix was partial.",
        "- If it still reproduces, report it as a vulnerability using exactly the listed title, "
        "with fresh evidence.",
        "- In your final report include a 'Retest results' section with one line per finding in the "
        "form '<ID>: FIXED', '<ID>: STILL VULNERABLE' or '<ID>: COULD NOT TEST', followed by a short reason.",
        "- Only state FIXED after you actually attempted the reproduction. If you could not reach "
        "or exercise it, state COULD NOT TEST.",
        "",
        "Findings to re-test:",
    ]
    for ref in refs:
        where = " ".join(p for p in (ref.get("method"), ref.get("endpoint")) if p) or "n/a"
        lines += [
            "",
            f"[{ref['label']}] {ref['title']}",
            f"Severity: {ref['severity']} | Location: {where}"
            + (f" | {ref['cwe']}" if ref.get("cwe") else "")
            + f" | Originally reported in scan {ref['run']} ({ref['id']})",
        ]
        if ref.get("description"):
            lines.append(f"Description: {ref['description']}")
        if ref.get("poc"):
            lines.append(f"Original proof of concept: {ref['poc']}")
    if extra.strip():
        lines += ["", "Additional instructions from the operator:", extra.strip()]
    return "\n".join(lines)


def new_plan(kind: str, target: str, refs: list[dict[str, Any]], **extra: Any) -> dict[str, Any]:
    return {
        "kind": kind if kind in KINDS else "scan",
        "target": target,
        "created": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "references": refs,
        **extra,
    }


_STATEMENTS = (
    (
        "untested",
        re.compile(
            r"could\s*not\s*(?:be\s*)?test|unable\s*to\s*test|inconclusive|not\s*tested", re.I
        ),
    ),
    ("vulnerable", re.compile(r"still\s*vulnerable|still\s*reproduc|still\s*exploitable", re.I)),
    (
        "fixed",
        re.compile(r"\bfixed\b|remediated|no\s*longer\s*(?:reproduc|vulnerable|exploitable)", re.I),
    ),
)


def stated_outcome(report: str, label: str) -> str | None:
    """What the scan's final report says about ``label`` (``RT-01``), if anything."""
    pattern = re.compile(rf"(?<![A-Za-z0-9-]){re.escape(label)}(?![0-9])")
    for line in report.splitlines():
        if not pattern.search(line):
            continue
        for name, rx in _STATEMENTS:
            if rx.search(line):
                return name
    return None


def outcomes(run_dir: Path) -> list[dict[str, Any]]:
    """Each planned reference with ``outcome``: reproduced, not_reproduced, inconclusive or pending."""
    plan = read_plan(run_dir)
    if not plan:
        return []
    record = read_run_summary(run_dir)
    finished = bool(record.get("finished"))
    complete = finished and record.get("status") not in _INCOMPLETE
    findings = enriched_findings(run_dir) if run_record_path(run_dir).is_file() else []
    report = read_report_markdown(run_dir)
    out: list[dict[str, Any]] = []
    for ref in plan.get("references") or []:
        if not isinstance(ref, dict) or not ref.get("label"):
            continue
        match = next((f for f in findings if f["fingerprint"] == ref.get("fingerprint")), None)
        if match is None:
            close = [f for f in findings if similarity(f, ref) >= 0.7]
            match = max(close, key=lambda f: similarity(f, ref)) if close else None
        stated = stated_outcome(report, ref["label"])
        if match is not None:
            outcome, reason = "reproduced", "Reported again in this scan"
        elif not finished:
            outcome, reason = "pending", "Scan has not finished"
        elif not complete:
            outcome, reason = "inconclusive", f"Scan ended as {record.get('status')}"
        elif stated == "vulnerable":
            outcome, reason = "reproduced", "Final report states it is still vulnerable"
        elif stated == "fixed":
            outcome, reason = "not_reproduced", "Re-tested; no longer reproducible"
        elif stated == "untested":
            outcome, reason = "inconclusive", "Final report states it could not be tested"
        else:
            outcome, reason = "inconclusive", "Final report gives no retest result for it"
        out.append(
            {
                **ref,
                "outcome": outcome,
                "reason": reason,
                "matched_id": match["id"] if match else None,
            }
        )
    return out


def hosts(base_dir: Path) -> list[dict[str, Any]]:
    return [
        {"target": a["target"], "name": a["name"], "runs": a["runs"], "last_scan": a["last_scan"]}
        for a in sorted(
            asset_inventory(base_dir), key=lambda a: str(a["last_scan"] or ""), reverse=True
        )
    ]


def host_scans(base_dir: Path, target: str) -> list[dict[str, Any]]:
    """Every scan and retest of ``target`` (newest first) with its findings and retest outcomes."""
    settings = workspace.get_settings()
    scans = []
    for run_dir in _target_runs(base_dir, target):
        record = read_run_summary(run_dir)
        findings = [
            {
                "id": f["id"],
                "title": f.get("title") or "Untitled",
                "severity": f["severity"],
                "endpoint": f.get("endpoint") or "",
                "triage": f["triage"].get("status", "open"),
            }
            for f in enriched_findings(run_dir, settings)
        ]
        scans.append(
            {
                "run": run_dir.name,
                "kind": run_kind(run_dir),
                "start_time": record.get("start_time"),
                "status": record.get("status"),
                "finished": bool(record.get("finished")),
                "findings": findings,
                "outcomes": [
                    {
                        k: o[k]
                        for k in ("label", "run", "id", "title", "severity", "outcome", "reason")
                    }
                    for o in outcomes(run_dir)
                ],
            }
        )
    return scans
