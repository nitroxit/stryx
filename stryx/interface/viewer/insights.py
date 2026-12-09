"""Cross-run insights computed locally from run directories.

Risk scoring, compliance mapping, finding fingerprints, enriched findings
(triage + SLA + compliance), portfolio analytics, run comparison (retests),
an asset inventory and global search. Pure functions over the files Stryx
already writes; no network access and no extra state beyond ``triage.json``.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from stryx.core.paths import run_record_path
from stryx.interface.viewer.transcript import (
    primary_target,
    read_run_summary,
    read_vulnerabilities,
    severity_counts,
)
from stryx.interface.viewer.workspace import (
    RESOLVED_STATUSES,
    get_settings,
    read_triage,
    sla_due,
)


if TYPE_CHECKING:
    from pathlib import Path


SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_WEIGHTS = {"critical": 10.0, "high": 6.0, "medium": 3.0, "low": 1.0, "info": 0.2}

OWASP_2021 = {
    "A01": "Broken Access Control",
    "A02": "Cryptographic Failures",
    "A03": "Injection",
    "A04": "Insecure Design",
    "A05": "Security Misconfiguration",
    "A06": "Vulnerable and Outdated Components",
    "A07": "Identification and Authentication Failures",
    "A08": "Software and Data Integrity Failures",
    "A09": "Security Logging and Monitoring Failures",
    "A10": "Server-Side Request Forgery",
}

_CWE_TO_OWASP = {
    "A01": {22, 23, 35, 59, 200, 201, 219, 264, 275, 276, 284, 285, 352, 359, 377, 402, 425,
            441, 497, 538, 540, 548, 552, 566, 601, 639, 651, 668, 706, 862, 863, 913, 922, 1275},
    "A02": {261, 296, 310, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 335,
            336, 337, 338, 340, 347, 523, 720, 757, 759, 760, 780, 818, 916},
    "A03": {20, 74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99,
            113, 116, 138, 184, 470, 471, 564, 610, 643, 644, 652, 917, 943, 1336},
    "A04": {73, 183, 209, 213, 235, 256, 257, 266, 269, 280, 311, 312, 313, 316, 419, 430, 434,
            444, 451, 472, 501, 522, 525, 539, 579, 598, 602, 642, 646, 650, 653, 656, 657, 799,
            807, 840, 841, 927, 1021, 1173},
    "A05": {2, 11, 13, 15, 16, 260, 315, 520, 526, 537, 541, 547, 611, 614, 756, 776, 942,
            1004, 1032, 1174},
    "A06": {937, 1035, 1104},
    "A07": {255, 259, 287, 288, 290, 294, 295, 297, 300, 302, 304, 306, 307, 346, 384, 521,
            613, 620, 640, 798, 940, 1216},
    "A08": {345, 353, 426, 494, 502, 565, 784, 829, 830, 915},
    "A09": {117, 223, 532, 778},
    "A10": {918},
}

_KEYWORD_TO_OWASP = (
    ("A10", ("ssrf", "server-side request")),
    ("A03", ("injection", "xss", "cross-site scripting", "sqli", "command exec", "ssti", "rce")),
    ("A01", ("idor", "access control", "authorization", "privilege", "traversal", "csrf",
             "open redirect")),
    ("A07", ("authentication", "session", "password", "jwt", "brute", "credential", "mfa")),
    ("A02", ("crypto", "tls", "ssl", "cipher", "plaintext", "hash")),
    ("A08", ("deserializ", "integrity", "supply chain")),
    ("A06", ("outdated", "vulnerable component", "cve-", "dependency")),
    ("A05", ("misconfig", "header", "cors", "debug", "default", "exposed", "directory listing")),
    ("A09", ("logging", "monitoring")),
)

_FRAMEWORK_CONTROLS = {
    "A01": {"PCI DSS 4.0": "6.2.4, 7.2", "SOC 2": "CC6.1, CC6.3", "ISO 27001": "A.5.15, A.8.3",
            "NIST 800-53": "AC-3, AC-6"},
    "A02": {"PCI DSS 4.0": "3.5, 4.2", "SOC 2": "CC6.1, CC6.7", "ISO 27001": "A.8.24",
            "NIST 800-53": "SC-8, SC-13"},
    "A03": {"PCI DSS 4.0": "6.2.4", "SOC 2": "CC7.1, CC8.1", "ISO 27001": "A.8.28",
            "NIST 800-53": "SI-10"},
    "A04": {"PCI DSS 4.0": "6.2.1", "SOC 2": "CC3.2, CC8.1", "ISO 27001": "A.8.25, A.8.27",
            "NIST 800-53": "SA-8, SA-11"},
    "A05": {"PCI DSS 4.0": "2.2", "SOC 2": "CC7.1", "ISO 27001": "A.8.9",
            "NIST 800-53": "CM-6, CM-7"},
    "A06": {"PCI DSS 4.0": "6.3.3", "SOC 2": "CC7.1", "ISO 27001": "A.8.8",
            "NIST 800-53": "RA-5, SI-2"},
    "A07": {"PCI DSS 4.0": "8.3, 8.4", "SOC 2": "CC6.1, CC6.2", "ISO 27001": "A.5.17, A.8.5",
            "NIST 800-53": "IA-2, IA-5"},
    "A08": {"PCI DSS 4.0": "6.3.2, 11.6", "SOC 2": "CC7.1, CC8.1", "ISO 27001": "A.8.28",
            "NIST 800-53": "SI-7"},
    "A09": {"PCI DSS 4.0": "10.2", "SOC 2": "CC7.2, CC7.3", "ISO 27001": "A.8.15, A.8.16",
            "NIST 800-53": "AU-2, AU-6"},
    "A10": {"PCI DSS 4.0": "6.2.4", "SOC 2": "CC6.6", "ISO 27001": "A.8.20, A.8.28",
            "NIST 800-53": "SC-7"},
}


def normalize_severity(value: Any) -> str:
    sev = str(value or "").strip().lower()
    if sev in {"informational", "none"}:
        return "info"
    return sev if sev in SEVERITIES else "low"


def cwe_number(value: Any) -> int | None:
    match = re.search(r"(\d+)", str(value or ""))
    return int(match.group(1)) if match else None


def owasp_category(vuln: dict[str, Any]) -> str | None:
    number = cwe_number(vuln.get("cwe"))
    if number is not None:
        for code, cwes in _CWE_TO_OWASP.items():
            if number in cwes:
                return code
    haystack = f"{vuln.get('title', '')} {vuln.get('description', '')[:400]}".lower()
    for code, words in _KEYWORD_TO_OWASP:
        if any(word in haystack for word in words):
            return code
    return None


def compliance_for(vuln: dict[str, Any]) -> dict[str, Any]:
    code = owasp_category(vuln)
    if code is None:
        return {}
    return {
        "owasp": f"{code}:2021",
        "owasp_name": OWASP_2021[code],
        "controls": _FRAMEWORK_CONTROLS[code],
    }


def risk_score(counts: dict[str, int]) -> int:
    """0-100 exposure score; saturates so one critical already scores high."""
    weighted = sum(SEVERITY_WEIGHTS.get(sev, 0) * n for sev, n in counts.items())
    return round(100 * (1 - math.exp(-weighted / 18)))


def risk_grade(score: int) -> str:
    for limit, grade in ((10, "A"), (30, "B"), (55, "C"), (75, "D")):
        if score <= limit:
            return grade
    return "F"


def fingerprint(vuln: dict[str, Any]) -> str:
    """Stable identity for a finding across runs (used to diff retests)."""
    title = re.sub(r"[^a-z0-9]+", " ", str(vuln.get("title") or "").lower()).strip()
    endpoint = re.sub(r"[?#].*$", "", str(vuln.get("endpoint") or "")).lower().rstrip("/")
    cwe = cwe_number(vuln.get("cwe")) or ""
    raw = f"{title}|{endpoint}|{cwe}|{str(vuln.get('method') or '').upper()}"
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]


def asset_label(target: str | None, asset_names: dict[str, str]) -> str:
    if not target:
        return "Unknown asset"
    return asset_names.get(target) or target


def enriched_findings(run_dir: Path, settings: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Findings merged with triage state, SLA due dates and compliance mapping."""
    settings = settings or get_settings()
    record = read_run_summary(run_dir)
    triage = read_triage(run_dir)
    asset_names = settings.get("assetNames") or {}
    default_target = primary_target(record)
    out: list[dict[str, Any]] = []
    for index, vuln in enumerate(read_vulnerabilities(run_dir)):
        if not isinstance(vuln, dict):
            continue
        item = dict(vuln)
        vid = str(item.get("id") or f"finding-{index + 1}")
        item["id"] = vid
        item["severity"] = normalize_severity(item.get("severity"))
        tri = triage.get(vid) or {}
        item["triage"] = {"status": "open", **tri}
        item["fingerprint"] = fingerprint(item)
        item["compliance"] = compliance_for(item)
        first_seen = item.get("timestamp") or record.get("start_time")
        item["sla_due"] = tri.get("due_date") or sla_due(
            first_seen, item["severity"], settings.get("sla") or {}
        )
        target = item.get("target") or default_target
        item["asset"] = asset_label(target, asset_names)
        out.append(item)
    return out


def open_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [f for f in findings if f["triage"].get("status") not in RESOLVED_STATUSES]


def run_dirs(base_dir: Path) -> list[Path]:
    if not base_dir.is_dir():
        return []
    dirs = [c for c in base_dir.iterdir() if run_record_path(c).is_file()]
    dirs.sort(key=lambda c: run_record_path(c).stat().st_mtime, reverse=True)
    return dirs


def _parse_dt(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw:
        return None
    text = raw.strip().replace(" UTC", "+00:00").replace("Z", "+00:00")
    if "T" not in text and " " in text:
        text = text.replace(" ", "T", 1)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def analytics(base_dir: Path) -> dict[str, Any]:
    """Portfolio KPIs and trends across every run in ``base_dir``."""
    settings = get_settings()
    today = datetime.now(UTC).strftime("%Y-%m-%d")
    timeline: list[dict[str, Any]] = []
    cwe_counter: Counter[str] = Counter()
    owasp_counter: Counter[str] = Counter()
    status_counter: Counter[str] = Counter()
    asset_counter: Counter[str] = Counter()
    resolve_days: list[float] = []
    open_counts: Counter[str] = Counter()
    overdue = 0
    total = 0
    heatmap: Counter[str] = Counter()
    for run_dir in run_dirs(base_dir):
        record = read_run_summary(run_dir)
        findings = enriched_findings(run_dir, settings)
        counts = severity_counts(findings)
        started = _parse_dt(record.get("start_time"))
        if started:
            heatmap[started.strftime("%Y-%m-%d")] += 1
        timeline.append(
            {
                "run": run_dir.name,
                "name": record.get("run_name") or run_dir.name,
                "target": primary_target(record),
                "date": started.strftime("%Y-%m-%d") if started else None,
                "counts": counts,
                "total": len(findings),
                "risk": risk_score(counts),
            }
        )
        for f in findings:
            total += 1
            status = f["triage"].get("status", "open")
            status_counter[status] += 1
            asset_counter[f["asset"]] += 1
            if f.get("cwe"):
                cwe_counter[str(f["cwe"]).upper()] += 1
            if f["compliance"]:
                owasp_counter[f["compliance"]["owasp"]] += 1
            if status not in RESOLVED_STATUSES:
                open_counts[f["severity"]] += 1
                if f.get("sla_due") and f["sla_due"] < today:
                    overdue += 1
            else:
                opened = _parse_dt(f.get("timestamp")) or started
                closed = _parse_dt(f["triage"].get("resolved_at"))
                if opened and closed and closed >= opened:
                    resolve_days.append((closed - opened).total_seconds() / 86400)
    timeline.reverse()
    open_total = sum(open_counts.values())
    return {
        "runs": len(timeline),
        "findings": total,
        "open": open_total,
        "resolved": total - open_total,
        "overdue": overdue,
        "open_by_severity": {s: open_counts.get(s, 0) for s in SEVERITIES},
        "risk_score": risk_score(dict(open_counts)),
        "risk_grade": risk_grade(risk_score(dict(open_counts))),
        "mttr_days": round(sum(resolve_days) / len(resolve_days), 1) if resolve_days else None,
        "status": dict(status_counter),
        "top_cwes": cwe_counter.most_common(8),
        "owasp": [
            {"code": code, "name": OWASP_2021[code[:3]], "count": n}
            for code, n in owasp_counter.most_common()
        ],
        "top_assets": asset_counter.most_common(8),
        "timeline": timeline,
        "heatmap": dict(heatmap),
    }


def compare_runs(base_dir: Path, baseline: str, current: str) -> dict[str, Any] | None:
    """Diff two runs by finding fingerprint: new, fixed (gone) and persisting."""
    base = base_dir / baseline
    cur = base_dir / current
    if not run_record_path(base).is_file() or not run_record_path(cur).is_file():
        return None
    settings = get_settings()
    before = {f["fingerprint"]: f for f in enriched_findings(base, settings)}
    after = {f["fingerprint"]: f for f in enriched_findings(cur, settings)}

    def slim(f: dict[str, Any]) -> dict[str, Any]:
        keys = ("id", "title", "severity", "endpoint", "asset", "cwe", "fingerprint")
        return {k: f.get(k) for k in keys}

    new = [slim(f) for fp, f in after.items() if fp not in before]
    fixed = [slim(f) for fp, f in before.items() if fp not in after]
    persisting = []
    for fp, f in after.items():
        if fp in before:
            row = slim(f)
            row["previous_severity"] = before[fp]["severity"]
            persisting.append(row)
    b_counts = severity_counts(list(before.values()))
    a_counts = severity_counts(list(after.values()))
    return {
        "baseline": {"run": baseline, "counts": b_counts, "risk": risk_score(b_counts)},
        "current": {"run": current, "counts": a_counts, "risk": risk_score(a_counts)},
        "new": new,
        "fixed": fixed,
        "persisting": persisting,
    }


def asset_inventory(base_dir: Path) -> list[dict[str, Any]]:
    """Every target ever scanned with its latest posture."""
    settings = get_settings()
    names = settings.get("assetNames") or {}
    assets: dict[str, dict[str, Any]] = {}
    for run_dir in run_dirs(base_dir):
        record = read_run_summary(run_dir)
        targets = [
            str(t.get("original"))
            for t in record.get("targets_info") or []
            if isinstance(t, dict) and t.get("original")
        ] or [primary_target(record) or run_dir.name]
        findings = enriched_findings(run_dir, settings)
        for target in targets:
            entry = assets.get(target)
            if entry is None:
                mine = [f for f in findings if (f.get("target") or targets[0]) == target]
                counts = severity_counts(open_findings(mine))
                entry = assets[target] = {
                    "target": target,
                    "name": names.get(target, ""),
                    "last_run": run_dir.name,
                    "last_scan": record.get("start_time"),
                    "scan_mode": record.get("scan_mode"),
                    "runs": 0,
                    "open_by_severity": counts,
                    "risk": risk_score(counts),
                }
                entry["grade"] = risk_grade(entry["risk"])
            entry["runs"] += 1
    return sorted(assets.values(), key=lambda a: -a["risk"])


def search(base_dir: Path, query: str, limit: int = 60) -> list[dict[str, Any]]:
    """Case-insensitive search across finding text and run metadata."""
    needle = query.strip().lower()
    if len(needle) < 2:
        return []
    hits: list[dict[str, Any]] = []
    fields = ("title", "description", "endpoint", "target", "cwe", "cve", "impact")
    settings = get_settings()
    for run_dir in run_dirs(base_dir):
        record = read_run_summary(run_dir)
        run_name = record.get("run_name") or run_dir.name
        target = primary_target(record) or ""
        if needle in f"{run_name} {target}".lower():
            hits.append({"kind": "run", "run": run_dir.name, "title": run_name, "target": target})
        for f in enriched_findings(run_dir, settings):
            text = " ".join(str(f.get(k) or "") for k in fields).lower()
            if needle in text:
                hits.append(
                    {
                        "kind": "finding",
                        "run": run_dir.name,
                        "id": f["id"],
                        "title": f.get("title"),
                        "severity": f["severity"],
                        "status": f["triage"].get("status"),
                        "target": f.get("asset"),
                    }
                )
            if len(hits) >= limit:
                return hits
    return hits
