"""Download formats for a run: CSV, JSON, SARIF, Markdown, standalone HTML and
Jira-importable CSV. Each builder returns ``(bytes, content_type, filename)``."""

from __future__ import annotations

import csv
import html
import io
import json
import re
from typing import TYPE_CHECKING, Any

from stryx.interface.viewer.insights import (
    enriched_findings,
    risk_grade,
    risk_score,
)
from stryx.interface.viewer.transcript import primary_target, read_run_summary, severity_counts
from stryx.interface.viewer.workspace import get_settings
from stryx.report.writer import csv_safe


if TYPE_CHECKING:
    from pathlib import Path


EXPORT_FORMATS = ("csv", "json", "sarif", "markdown", "html", "jira")

_SEV_COLORS = {
    "critical": "#dc2626",
    "high": "#ea580c",
    "medium": "#ca8a04",
    "low": "#2563eb",
    "info": "#64748b",
}


def _slug(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", value).strip("-")[:80] or "run"


def _remediation(value: Any) -> str:
    if isinstance(value, list):
        return "\n".join(f"- {step}" for step in value)
    return str(value or "")


def build_export(run_dir: Path, fmt: str, *, include_poc: bool = True) -> tuple[bytes, str, str]:
    if fmt not in EXPORT_FORMATS:
        raise ValueError("unknown_format")
    record = read_run_summary(run_dir)
    findings = enriched_findings(run_dir)
    if not include_poc:
        for f in findings:
            f.pop("poc_script_code", None)
            f.pop("evidence", None)
    stem = f"stryx-{_slug(str(record.get('run_name') or run_dir.name))}"
    builder = {
        "csv": _csv,
        "json": _json,
        "sarif": _sarif,
        "markdown": _markdown,
        "html": _html,
        "jira": _jira,
    }[fmt]
    return builder(record, findings, stem)


def _csv(record: dict[str, Any], findings: list[dict[str, Any]], stem: str) -> tuple[bytes, str, str]:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    cols = ["id", "title", "severity", "cvss", "cwe", "owasp", "asset", "endpoint", "method",
            "status", "assignee", "sla_due", "description", "remediation"]
    writer.writerow(cols)
    for f in findings:
        row = [
            f.get("id"), f.get("title"), f.get("severity"), f.get("cvss"), f.get("cwe"),
            (f.get("compliance") or {}).get("owasp"), f.get("asset"), f.get("endpoint"),
            f.get("method"), f["triage"].get("status"), f["triage"].get("assignee"),
            f.get("sla_due"), f.get("description"), _remediation(f.get("remediation_steps")),
        ]
        writer.writerow([csv_safe(v if v is not None else "") for v in row])
    return buffer.getvalue().encode("utf-8-sig"), "text/csv; charset=utf-8", f"{stem}.csv"


def _jira(record: dict[str, Any], findings: list[dict[str, Any]], stem: str) -> tuple[bytes, str, str]:
    """CSV laid out for Jira's built-in CSV issue importer (also works for Linear)."""
    priority = {"critical": "Highest", "high": "High", "medium": "Medium", "low": "Low", "info": "Lowest"}
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["Summary", "Issue Type", "Priority", "Labels", "Due Date", "Description"])
    for f in findings:
        description = "\n\n".join(
            part
            for part in (
                f"*Severity:* {f['severity'].upper()}  *CVSS:* {f.get('cvss') or 'n/a'}  "
                f"*CWE:* {f.get('cwe') or 'n/a'}",
                f"*Asset:* {f.get('asset')}  *Endpoint:* {f.get('endpoint') or 'n/a'}",
                str(f.get("description") or ""),
                f"h3. Impact\n{f.get('impact')}" if f.get("impact") else "",
                f"h3. Remediation\n{_remediation(f.get('remediation_steps'))}"
                if f.get("remediation_steps")
                else "",
            )
            if part
        )
        writer.writerow(
            [
                csv_safe(f"[Stryx] {f.get('title')}"),
                "Bug",
                priority[f["severity"]],
                csv_safe(f"security stryx {f['severity']}"),
                csv_safe(f.get("sla_due") or ""),
                csv_safe(description),
            ]
        )
    return buffer.getvalue().encode("utf-8-sig"), "text/csv; charset=utf-8", f"{stem}-jira.csv"


def _json(record: dict[str, Any], findings: list[dict[str, Any]], stem: str) -> tuple[bytes, str, str]:
    counts = severity_counts(findings)
    doc = {
        "run": {k: record.get(k) for k in ("run_name", "scan_mode", "status", "start_time",
                                           "end_time", "targets_info")},
        "risk": {"score": risk_score(counts), "grade": risk_grade(risk_score(counts))},
        "severity_counts": counts,
        "scan_results": record.get("scan_results"),
        "findings": findings,
    }
    return json.dumps(doc, indent=2, default=str).encode(), "application/json", f"{stem}.json"


def _sarif(record: dict[str, Any], findings: list[dict[str, Any]], stem: str) -> tuple[bytes, str, str]:
    from stryx.report.sarif import build_sarif_report

    doc = build_sarif_report(findings)
    return json.dumps(doc, indent=2).encode(), "application/sarif+json", f"{stem}.sarif"


def _markdown(
    record: dict[str, Any], findings: list[dict[str, Any]], stem: str
) -> tuple[bytes, str, str]:
    counts = severity_counts(findings)
    lines = [
        f"# {record.get('run_name') or 'Stryx run'}",
        "",
        f"**Target:** {primary_target(record) or 'n/a'}  ",
        f"**Risk:** {risk_score(counts)}/100 (grade {risk_grade(risk_score(counts))})  ",
        "**Findings:** " + ", ".join(f"{n} {s}" for s, n in counts.items()),
        "",
        "| # | Severity | Title | Asset | Status |",
        "|---|---|---|---|---|",
    ]
    lines.extend(
        f"| {i} | {f['severity'].upper()} | {str(f.get('title')).replace('|', '/')} | "
        f"{str(f.get('asset')).replace('|', '/')} | {f['triage'].get('status')} |"
        for i, f in enumerate(findings, 1)
    )
    for i, f in enumerate(findings, 1):
        lines += ["", f"## {i}. {f.get('title')}", "", f"*{f['severity'].upper()}*", ""]
        for label, key in (("Description", "description"), ("Impact", "impact"),
                           ("Technical analysis", "technical_analysis"),
                           ("Proof of concept", "poc_description")):
            if f.get(key):
                lines += [f"### {label}", "", str(f[key]), ""]
        if f.get("poc_script_code"):
            lines += ["```", str(f["poc_script_code"]), "```", ""]
        if f.get("remediation_steps"):
            lines += ["### Remediation", "", _remediation(f["remediation_steps"]), ""]
    return "\n".join(lines).encode(), "text/markdown; charset=utf-8", f"{stem}.md"


def render_html(record: dict[str, Any], findings: list[dict[str, Any]], *, title: str | None = None) -> str:
    """Self-contained, read-only HTML report (used for downloads and share links)."""
    settings = get_settings()
    accent = html.escape(settings["branding"].get("accentColor") or "#16a34a")
    counts = severity_counts(findings)
    score = risk_score(counts)
    esc = html.escape
    name = esc(title or str(record.get("run_name") or "Security Assessment"))
    cards = "".join(
        f'<div class="card" style="border-top:3px solid {_SEV_COLORS[s]}"><b style="color:'
        f'{_SEV_COLORS[s]}">{n}</b><span>{s.upper()}</span></div>'
        for s, n in counts.items()
    )
    items = []
    for i, f in enumerate(findings, 1):
        sev = f["severity"]
        body = "".join(
            f"<h4>{label}</h4><p>{esc(str(f[key]))}</p>"
            for label, key in (("Description", "description"), ("Impact", "impact"),
                               ("Proof of concept", "poc_description"))
            if f.get(key)
        )
        if f.get("poc_script_code"):
            body += f"<h4>PoC</h4><pre>{esc(str(f['poc_script_code']))}</pre>"
        if f.get("remediation_steps"):
            body += f"<h4>Remediation</h4><p>{esc(_remediation(f['remediation_steps']))}</p>"
        owasp = (f.get("compliance") or {}).get("owasp")
        chips = "".join(
            f'<span class="chip">{esc(str(c))}</span>'
            for c in (f.get("cwe"), owasp, f.get("asset"), f["triage"].get("status"))
            if c
        )
        items.append(
            f'<details class="finding"><summary><span class="sev" style="background:'
            f'{_SEV_COLORS.get(sev, "#64748b")}">{sev.upper()}</span> {i}. '
            f"{esc(str(f.get('title')))}</summary><div>{chips}</div>{body}</details>"
        )
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{name} - Stryx</title>
<style>body{{font:15px/1.6 system-ui,sans-serif;margin:0;background:#0b0f14;color:#e5e7eb}}
header{{padding:48px 8vw;background:linear-gradient(135deg,{accent}33,#0b0f14);border-bottom:1px solid #1f2937}}
main{{padding:24px 8vw 64px}}h1{{margin:0 0 6px;font-size:32px}}.muted{{color:#9ca3af}}
.grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:24px 0}}
.card{{background:#111827;padding:16px;border-radius:10px;text-align:center}}.card b{{font-size:28px;display:block}}
.card span{{font-size:11px;letter-spacing:.1em;color:#9ca3af}}.finding{{background:#111827;border-radius:10px;
margin:10px 0;padding:14px 18px}}summary{{cursor:pointer;font-weight:600}}.sev{{color:#fff;font-size:11px;
padding:2px 8px;border-radius:999px;margin-right:6px}}.chip{{display:inline-block;font-size:12px;background:#1f2937;
padding:2px 8px;border-radius:6px;margin:8px 6px 0 0}}pre{{background:#030712;padding:12px;border-radius:8px;
overflow:auto;font-size:12px}}h4{{margin:16px 0 4px;color:{accent}}}</style></head><body>
<header><div class="muted">STRYX SECURITY REPORT</div><h1>{name}</h1>
<div class="muted">{esc(primary_target(record) or "")} &middot; Risk score {score}/100 (grade {risk_grade(score)})</div></header>
<main><div class="grid">{cards}</div>{"".join(items) or "<p>No findings recorded.</p>"}</main></body></html>"""


def _html(record: dict[str, Any], findings: list[dict[str, Any]], stem: str) -> tuple[bytes, str, str]:
    return render_html(record, findings).encode(), "text/html; charset=utf-8", f"{stem}.html"
