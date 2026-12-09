"""Local workspace state for the viewer: settings, triage, audit log, share links.

Everything the managed platform kept server-side lives here on disk instead:

- ``~/.stryx/workspace/settings.json``  report branding, asset names, SLA
  policy, webhooks and schedules.
- ``~/.stryx/workspace/audit.ndjson``   append-only audit trail of viewer actions.
- ``~/.stryx/workspace/shares.json``    read-only share tokens.
- ``<run_dir>/triage.json``             per-finding status, assignee, notes and
  due dates, kept next to the run so it travels with the run directory.
"""

from __future__ import annotations

import contextlib
import csv
import io
import json
import os
import secrets
import tempfile
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from stryx.report.writer import csv_safe


WORKSPACE_DIR = Path.home() / ".stryx" / "workspace"
TRIAGE_FILENAME = "triage.json"

TRIAGE_STATUSES = ("open", "in_progress", "snoozed", "fixed", "ignored", "accepted_risk")
RESOLVED_STATUSES = frozenset({"fixed", "ignored", "accepted_risk"})

DEFAULT_SLA_DAYS = {"critical": 7, "high": 30, "medium": 90, "low": 180, "info": 365}

DEFAULT_SETTINGS: dict[str, Any] = {
    "branding": {
        "providerName": "",
        "clientName": "",
        "preparedBy": [],
        "logo": "",
        "accentColor": "#16a34a",
        "classification": "CONFIDENTIAL",
        "footerNote": "",
    },
    "assetNames": {},
    "sla": dict(DEFAULT_SLA_DAYS),
    "webhooks": [],
    "schedules": [],
}

_MAX_TEXT = 20000
_MAX_LOGO = 1_500_000
_lock = threading.RLock()


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _workspace() -> Path:
    return WORKSPACE_DIR


def read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def write_json(path: Path, data: Any) -> None:
    """Atomically replace ``path`` with ``data`` serialized as JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)
        Path(tmp).replace(path)
    finally:
        with contextlib.suppress(OSError):
            Path(tmp).unlink()


def _clip(value: Any, limit: int = 500) -> str:
    return str(value if value is not None else "").strip()[:limit]


# --- settings ---------------------------------------------------------------


def get_settings() -> dict[str, Any]:
    stored = read_json(_workspace() / "settings.json", {})
    if not isinstance(stored, dict):
        stored = {}
    merged = json.loads(json.dumps(DEFAULT_SETTINGS))
    for key, value in stored.items():
        if isinstance(merged.get(key), dict) and isinstance(value, dict):
            merged[key].update(value)
        elif key in merged:
            merged[key] = value
    return merged


def _clean_branding(raw: Any) -> dict[str, Any]:
    raw = raw if isinstance(raw, dict) else {}
    prepared = []
    for member in raw.get("preparedBy") or []:
        if isinstance(member, dict) and _clip(member.get("name")):
            prepared.append(
                {
                    "name": _clip(member.get("name"), 120),
                    "email": _clip(member.get("email"), 200),
                    "role": _clip(member.get("role"), 120),
                }
            )
    logo = str(raw.get("logo") or "")
    if logo and (not logo.startswith("data:image/") or len(logo) > _MAX_LOGO):
        logo = ""
    accent = _clip(raw.get("accentColor"), 7)
    if not (len(accent) == 7 and accent.startswith("#")):
        accent = DEFAULT_SETTINGS["branding"]["accentColor"]
    return {
        "providerName": _clip(raw.get("providerName"), 160),
        "clientName": _clip(raw.get("clientName"), 160),
        "preparedBy": prepared[:12],
        "logo": logo,
        "accentColor": accent,
        "classification": _clip(raw.get("classification"), 40) or "CONFIDENTIAL",
        "footerNote": _clip(raw.get("footerNote"), 300),
    }


def save_settings(patch: dict[str, Any]) -> dict[str, Any]:
    """Merge a validated partial update into the stored settings."""
    with _lock:
        current = get_settings()
        if "branding" in patch:
            current["branding"] = _clean_branding(patch["branding"])
        if isinstance(patch.get("assetNames"), dict):
            current["assetNames"] = {
                _clip(k, 500): _clip(v, 160)
                for k, v in patch["assetNames"].items()
                if _clip(k, 500) and _clip(v, 160)
            }
        if isinstance(patch.get("sla"), dict):
            sla = dict(DEFAULT_SLA_DAYS)
            for sev, days in patch["sla"].items():
                if sev in sla and isinstance(days, int | float) and 0 < days <= 3650:
                    sla[sev] = int(days)
            current["sla"] = sla
        for key in ("webhooks", "schedules"):
            if isinstance(patch.get(key), list):
                current[key] = [item for item in patch[key] if isinstance(item, dict)][:50]
        write_json(_workspace() / "settings.json", current)
        return current


# --- audit log --------------------------------------------------------------


def audit(action: str, **details: Any) -> None:
    """Append one audit entry. Never raises: auditing must not break a request."""
    entry = {"ts": _now(), "action": action, **{k: v for k, v in details.items() if v is not None}}
    with _lock, contextlib.suppress(OSError):
        path = _workspace() / "audit.ndjson"
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, default=str) + "\n")


def read_audit(limit: int = 500) -> list[dict[str, Any]]:
    path = _workspace() / "audit.ndjson"
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    entries: list[dict[str, Any]] = []
    for line in reversed(lines):
        with contextlib.suppress(json.JSONDecodeError):
            item = json.loads(line)
            if isinstance(item, dict):
                entries.append(item)
        if len(entries) >= limit:
            break
    return entries


def audit_csv(entries: list[dict[str, Any]]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["timestamp", "action", "details"])
    for entry in entries:
        details = {k: v for k, v in entry.items() if k not in {"ts", "action"}}
        writer.writerow(
            [
                csv_safe(entry.get("ts")),
                csv_safe(entry.get("action")),
                csv_safe(json.dumps(details, default=str)),
            ]
        )
    return buffer.getvalue()


# --- triage -----------------------------------------------------------------


def read_triage(run_dir: Path) -> dict[str, dict[str, Any]]:
    data = read_json(run_dir / TRIAGE_FILENAME, {})
    return data if isinstance(data, dict) else {}


def sla_due(first_seen: str | None, severity: str, sla: dict[str, int]) -> str | None:
    if not first_seen:
        return None
    try:
        start = datetime.fromisoformat(first_seen.replace(" UTC", "+00:00").replace("Z", "+00:00"))
    except ValueError:
        return None
    days = sla.get(severity) or DEFAULT_SLA_DAYS.get(severity)
    if not days:
        return None
    return (start + timedelta(days=days)).strftime("%Y-%m-%d")


def update_triage(run_dir: Path, vuln_id: str, patch: dict[str, Any]) -> dict[str, Any]:
    """Apply a status / assignee / due-date / note change to one finding."""
    with _lock:
        triage = read_triage(run_dir)
        entry = dict(triage.get(vuln_id) or {})
        status = patch.get("status")
        if status is not None:
            if status not in TRIAGE_STATUSES:
                raise ValueError("invalid_status")
            if status != entry.get("status"):
                entry["status"] = status
                entry["status_changed_at"] = _now()
                if status in RESOLVED_STATUSES:
                    entry["resolved_at"] = _now()
                else:
                    entry.pop("resolved_at", None)
        if "assignee" in patch:
            entry["assignee"] = _clip(patch.get("assignee"), 200)
        if "due_date" in patch:
            entry["due_date"] = _clip(patch.get("due_date"), 10)
        if "tags" in patch and isinstance(patch["tags"], list):
            entry["tags"] = [_clip(t, 40) for t in patch["tags"] if _clip(t, 40)][:20]
        note = _clip(patch.get("note"), _MAX_TEXT)
        if note:
            notes = list(entry.get("notes") or [])
            notes.append({"ts": _now(), "text": note, "author": _clip(patch.get("author"), 120)})
            entry["notes"] = notes[-200:]
        entry["updated_at"] = _now()
        triage[vuln_id] = entry
        write_json(run_dir / TRIAGE_FILENAME, triage)
    audit(
        "finding.triaged",
        run=run_dir.name,
        finding=vuln_id,
        status=patch.get("status"),
        assignee=patch.get("assignee"),
        noted=bool(note) or None,
    )
    return entry


# --- read-only share links --------------------------------------------------


def create_share(run_name: str, *, days: int = 7, include_poc: bool = False) -> dict[str, Any]:
    days = max(1, min(int(days or 7), 90))
    token = secrets.token_urlsafe(24)
    expires = (datetime.now(UTC) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    share = {
        "token": token,
        "run": run_name,
        "created_at": _now(),
        "expires_at": expires,
        "include_poc": bool(include_poc),
    }
    with _lock:
        shares = list_shares(include_expired=True)
        shares.append(share)
        write_json(_workspace() / "shares.json", shares[-200:])
    audit("share.created", run=run_name, expires_at=expires)
    return share


def list_shares(*, include_expired: bool = False) -> list[dict[str, Any]]:
    shares = read_json(_workspace() / "shares.json", [])
    if not isinstance(shares, list):
        return []
    now = _now()
    return [
        s
        for s in shares
        if isinstance(s, dict) and (include_expired or str(s.get("expires_at", "")) > now)
    ]


def resolve_share(token: str) -> dict[str, Any] | None:
    if not token:
        return None
    for share in list_shares():
        if secrets.compare_digest(str(share.get("token", "")), token):
            return share
    return None


def revoke_share(token: str) -> bool:
    with _lock:
        shares = list_shares(include_expired=True)
        kept = [s for s in shares if s.get("token") != token]
        write_json(_workspace() / "shares.json", kept)
    if len(kept) != len(shares):
        audit("share.revoked")
        return True
    return False
