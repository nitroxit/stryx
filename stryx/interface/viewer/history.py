"""Multi-run finding history with optional AI validation of matches.

``compare_history`` follows every finding across up to five earlier scans and
the current one. Findings are linked into *tracks* (one track is one real
issue seen over time): identical fingerprints link immediately, similar
findings are either accepted by a similarity threshold or, with ``ai=True``,
judged by the configured LLM (the same judge Stryx uses to de-duplicate
reports). Judgements are cached so a re-run does not spend tokens again.

A finding missing from a later scan is *not* treated as remediated: it is
``unverified`` until a scan with a retest plan (see ``retests``) re-tested it
and found it no longer reproducible.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from stryx.core.paths import run_record_path
from stryx.interface.viewer import workspace
from stryx.interface.viewer.insights import (
    cwe_number,
    enriched_findings,
    risk_score,
    run_dirs,
)
from stryx.interface.viewer.transcript import read_run_summary, severity_counts


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

MAX_BASELINES = 5
AI_CANDIDATES = 6
_AI_FLOOR = 0.2
_ACCEPT = 0.7
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_CACHE_FILE = "match_cache.json"
_AI_KEYS = (
    "title",
    "description",
    "impact",
    "target",
    "endpoint",
    "method",
    "technical_analysis",
    "poc_description",
    "cve",
)


class HistoryError(ValueError):
    """Raised for an invalid run selection."""


def _tokens(text: Any) -> set[str]:
    return set(re.findall(r"[a-z0-9]{3,}", str(text or "").lower()))


def _endpoint(finding: dict[str, Any]) -> str:
    return re.sub(r"[?#].*$", "", str(finding.get("endpoint") or "")).lower().rstrip("/")


def _jaccard(a: dict[str, Any], b: dict[str, Any]) -> float:
    ta, tb = _tokens(a.get("title")), _tokens(b.get("title"))
    return len(ta & tb) / len(ta | tb) if ta and tb else 0.0


def similarity(a: dict[str, Any], b: dict[str, Any]) -> float:
    """0..1 score of how likely two findings describe the same issue."""
    ea, eb = _endpoint(a), _endpoint(b)
    if ea and ea == eb:
        place = 1.0
    elif not ea or not eb:
        place = 0.4
    else:
        place = 0.0
    ca, cb = cwe_number(a.get("cwe")), cwe_number(b.get("cwe"))
    cwe = 1.0 if ca and ca == cb else 0.0
    return 0.5 * _jaccard(a, b) + 0.3 * place + 0.2 * cwe


def _heuristic_accepts(a: dict[str, Any], b: dict[str, Any]) -> bool:
    if similarity(a, b) < _ACCEPT:
        return False
    same_place = _endpoint(a) != "" and _endpoint(a) == _endpoint(b)
    return same_place or _jaccard(a, b) >= 0.8


def _run_time(run_dir: Path) -> datetime:
    parsed = None
    raw = read_run_summary(run_dir).get("start_time")
    if isinstance(raw, str) and raw:
        text = raw.strip().replace(" UTC", "+00:00").replace("Z", "+00:00")
        if "T" not in text:
            text = text.replace(" ", "T", 1)
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            parsed = None
    if parsed is None:
        parsed = datetime.fromtimestamp(run_record_path(run_dir).stat().st_mtime, UTC)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _targets(run_dir: Path) -> set[str]:
    record = read_run_summary(run_dir)
    return {
        str(t.get("original"))
        for t in record.get("targets_info") or []
        if isinstance(t, dict) and t.get("original")
    }


def previous_runs(base_dir: Path, current: str, limit: int = MAX_BASELINES) -> list[str]:
    """Earlier runs of the same target(s), oldest first, at most ``limit``."""
    current_dir = base_dir / current
    if not run_record_path(current_dir).is_file():
        return []
    when = _run_time(current_dir)
    targets = _targets(current_dir)
    found = []
    for candidate in run_dirs(base_dir):
        if candidate.name == current:
            continue
        other = _targets(candidate)
        if (not targets or not other or targets & other) and _run_time(candidate) < when:
            found.append(candidate)
    found.sort(key=_run_time, reverse=True)
    keep = found[: max(0, min(limit, MAX_BASELINES))]
    return [d.name for d in sorted(keep, key=_run_time)]


def _load_cache() -> dict[str, Any]:
    try:
        data = json.loads((workspace.WORKSPACE_DIR / _CACHE_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _save_cache(cache: dict[str, Any]) -> None:
    try:
        workspace.WORKSPACE_DIR.mkdir(parents=True, exist_ok=True)
        trimmed = dict(list(cache.items())[-2000:])
        (workspace.WORKSPACE_DIR / _CACHE_FILE).write_text(json.dumps(trimmed), encoding="utf-8")
    except OSError:
        logger.debug("could not write match cache", exc_info=True)


def default_judge(candidate: dict[str, Any], existing: list[dict[str, Any]]) -> dict[str, Any]:
    """Ask the configured dedupe/LLM model whether ``candidate`` matches one of ``existing``."""
    from stryx.report.dedupe import check_duplicate

    return asyncio.run(check_duplicate(candidate, existing))


def _ai_view(finding: dict[str, Any], ident: str) -> dict[str, Any]:
    view = {k: finding[k] for k in _AI_KEYS if finding.get(k)}
    view["id"] = ident
    view.setdefault("target", finding.get("asset"))
    return view


class _Track:
    def __init__(self, tid: int) -> None:
        self.id = tid
        self.members: dict[str, dict[str, Any]] = {}
        self.links: list[dict[str, Any]] = []

    @property
    def last(self) -> dict[str, Any]:
        return next(reversed(self.members.values()))

    def add(self, run: str, finding: dict[str, Any], link: dict[str, Any]) -> None:
        self.members[run] = finding
        self.links.append({"run": run, **link})


class _Matcher:
    def __init__(self, ai: bool, judge: Any) -> None:
        self.ai = ai
        self.judge = judge or default_judge
        self.cache = _load_cache() if ai else {}
        self.stats: dict[str, Any] = {
            "requested": ai,
            "calls": 0,
            "cached": 0,
            "ai_matches": 0,
            "ai_rejections": 0,
            "fallbacks": 0,
            "errors": [],
        }

    def _by_similarity(
        self, finding: dict[str, Any], cands: list[_Track]
    ) -> tuple[_Track, dict[str, Any]] | None:
        accepted = [t for t in cands if _heuristic_accepts(finding, t.last)]
        if not accepted:
            return None
        best = max(accepted, key=lambda t: similarity(finding, t.last))
        link = {
            "method": "heuristic",
            "confidence": round(similarity(finding, best.last), 2),
            "reason": "Similar title, location and CWE",
        }
        return best, link

    def _ask(self, finding: dict[str, Any], cands: list[_Track]) -> dict[str, Any]:
        key = hashlib.sha256(
            (
                finding["fingerprint"]
                + "|"
                + ",".join(sorted(t.last["fingerprint"] for t in cands))
            ).encode()
        ).hexdigest()
        if key in self.cache:
            self.stats["cached"] += 1
            return dict(self.cache[key])
        self.stats["calls"] += 1
        result = self.judge(
            _ai_view(finding, "candidate"), [_ai_view(t.last, f"T{t.id}") for t in cands]
        )
        if not (result.get("error") or str(result.get("reason", "")).startswith("No LLM")):
            self.cache[key] = {
                k: result.get(k) for k in ("is_duplicate", "duplicate_id", "confidence", "reason")
            }
        return result

    def decide(
        self, finding: dict[str, Any], cands: list[_Track]
    ) -> tuple[_Track, dict[str, Any]] | None:
        if not self.ai:
            return self._by_similarity(finding, cands)
        result = self._ask(finding, cands)
        if result.get("error") or str(result.get("reason", "")).startswith("No LLM"):
            self.stats["fallbacks"] += 1
            note = str(result.get("reason") or result.get("error"))[:200]
            if note not in self.stats["errors"]:
                self.stats["errors"].append(note)
            fallback = self._by_similarity(finding, cands)
            if fallback is not None:
                fallback[1]["reason"] = "AI unavailable; matched by similarity"
            return fallback
        if result.get("is_duplicate"):
            for track in cands:
                if f"T{track.id}" == result.get("duplicate_id"):
                    self.stats["ai_matches"] += 1
                    link = {
                        "method": "ai",
                        "confidence": float(result.get("confidence") or 0),
                        "reason": str(result.get("reason") or "")[:300],
                    }
                    return track, link
        self.stats["ai_rejections"] += 1
        return None

    def finish(self) -> None:
        if self.ai and (self.stats["calls"] or self.stats["cached"]):
            _save_cache(self.cache)


def _slim(finding: dict[str, Any]) -> dict[str, Any]:
    keys = ("id", "title", "severity", "endpoint", "asset", "cwe", "cvss", "fingerprint")
    out = {k: finding.get(k) for k in keys}
    out["triage"] = (finding.get("triage") or {}).get("status", "open")
    return out


def compare_history(
    base_dir: Path,
    current: str,
    baselines: list[str],
    *,
    ai: bool = False,
    judge: Any = None,
) -> dict[str, Any]:
    """Follow findings through up to five earlier runs and the current one."""
    names = list(dict.fromkeys(b for b in baselines if b and b != current))
    if not names:
        raise HistoryError("select at least one earlier run to compare against")
    if len(names) > MAX_BASELINES:
        raise HistoryError(f"compare at most {MAX_BASELINES} earlier runs")
    root = base_dir.resolve()
    dirs: dict[str, Path] = {}
    for name in [*names, current]:
        run_dir = (root / name).resolve()
        if run_dir.parent != root or not run_record_path(run_dir).is_file():
            raise HistoryError(f"unknown run: {name}")
        dirs[name] = run_dir
    order = [*sorted(names, key=lambda n: _run_time(dirs[n])), current]

    from stryx.interface.viewer.retests import outcomes, run_kind

    settings = workspace.get_settings()
    checks = {run: outcomes(dirs[run]) for run in order}
    matcher = _Matcher(ai, judge)
    tracks: list[_Track] = []
    run_rows: list[dict[str, Any]] = []
    for run in order:
        findings = sorted(
            enriched_findings(dirs[run], settings),
            key=lambda f: _SEVERITY_RANK.get(f["severity"], 4),
        )
        counts = severity_counts(findings)
        run_rows.append(
            {
                "run": run,
                "kind": run_kind(dirs[run]),
                "start_time": read_run_summary(dirs[run]).get("start_time"),
                "total": len(findings),
                "counts": counts,
                "risk": risk_score(counts),
            }
        )
        claimed: set[int] = set()
        pending: list[dict[str, Any]] = []
        by_fp = {m["fingerprint"]: t for t in tracks for m in t.members.values()}
        for finding in findings:
            track = by_fp.get(finding["fingerprint"])
            if track is not None and track.id not in claimed:
                claimed.add(track.id)
                track.add(run, finding, {"method": "fingerprint", "confidence": 1.0, "reason": ""})
            else:
                pending.append(finding)
        for finding in pending:
            free = [t for t in tracks if t.id not in claimed]
            ranked = sorted(free, key=lambda t: similarity(finding, t.last), reverse=True)
            cands = [t for t in ranked if similarity(finding, t.last) >= _AI_FLOOR][:AI_CANDIDATES]
            decision = matcher.decide(finding, cands) if cands else None
            if decision is None:
                track = _Track(len(tracks) + 1)
                tracks.append(track)
                link = {"method": "new", "confidence": 1.0, "reason": ""}
            else:
                track, link = decision
            claimed.add(track.id)
            track.add(run, finding, link)
    matcher.finish()
    return _assemble(order, current, run_rows, tracks, matcher.stats, checks)


def _cells(track: _Track, order: list[str], checks: dict[str, list[dict[str, Any]]]) -> list[str]:
    """Per run: ``found``, ``fixed`` (re-tested, not reproducible) or ``unchecked``."""
    prints = {m["fingerprint"] for m in track.members.values()}
    ids = {(r, m["id"]) for r, m in track.members.items()}
    cells = []
    for run in order:
        if run in track.members:
            cells.append("found")
            continue
        state = "unchecked"
        for ref in checks.get(run, []):
            if (ref.get("run"), ref.get("id")) in ids or ref.get("fingerprint") in prints:
                if ref["outcome"] == "not_reproduced":
                    state = "fixed"
                elif ref["outcome"] == "reproduced":
                    state = "found"
                break
        cells.append(state)
    return cells


def _status(cells: list[str]) -> str:
    """Track status in the current run; only a re-test can mark a finding fixed."""
    checked = [c for c in cells[:-1] if c != "unchecked"]
    last = checked[-1] if checked else None
    if cells[-1] == "found":
        if "found" not in cells[:-1]:
            return "new"
        return "persisting" if last == "found" else "regressed"
    if cells[-1] == "fixed" or last == "fixed":
        return "fixed"
    return "unverified"


def _assemble(
    order: list[str],
    current: str,
    run_rows: list[dict[str, Any]],
    tracks: list[_Track],
    ai_stats: dict[str, Any],
    checks: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    out: list[dict[str, Any]] = []
    for track in tracks:
        cells = _cells(track, order, checks)
        presence = [c == "found" for c in cells]
        status = _status(cells)
        last_found = max(i for i, c in enumerate(cells) if c == "found") if any(presence) else -1
        fixed_in = next(
            (order[i] for i in range(last_found + 1, len(order)) if cells[i] == "fixed"), None
        )
        row = _slim(track.last)
        row.update(
            {
                "track": track.id,
                "presence": presence,
                "cells": cells,
                "fixed_in": fixed_in if status == "fixed" else None,
                "severities": [
                    track.members[r]["severity"] if r in track.members else None for r in order
                ],
                "finding_ids": {r: m["id"] for r, m in track.members.items()},
                "first_seen": next(r for r in order if r in track.members),
                "last_seen": next(r for r in reversed(order) if r in track.members),
                "times_seen": sum(presence),
                "status": status,
                "was_previous": any(presence[:-1]),
                "matches": [link for link in track.links if link["method"] != "new"],
            }
        )
        out.append(row)
    out.sort(key=lambda r: (_SEVERITY_RANK.get(r["severity"], 4), r["title"] or ""))
    previous = [r for r in out if r["was_previous"]]
    fixed = [r for r in previous if r["status"] == "fixed"]
    return {
        "current": current,
        "baselines": order[:-1],
        "order": order,
        "runs": run_rows,
        "tracks": out,
        "ai": ai_stats,
        "summary": {
            "previous": len(previous),
            "fixed": len(fixed),
            "remaining": len(previous) - len(fixed),
            "regressed": sum(1 for r in out if r["status"] == "regressed"),
            "unverified": sum(1 for r in out if r["status"] == "unverified"),
            "new": sum(1 for r in out if r["status"] == "new"),
            "closure_rate": round(100 * len(fixed) / len(previous)) if previous else 100,
        },
    }
