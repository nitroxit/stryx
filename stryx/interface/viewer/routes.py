"""Workspace API routes for the viewer: triage, reports, analytics and integrations.

Every route here requires the viewer session (the caller in ``server.py``
checks it) except ``handle_share``, whose unguessable expiring token is the
capability. Handlers return a ``Reply`` so the HTTP layer stays in one place.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from http import HTTPStatus
from typing import TYPE_CHECKING, Any

from stryx.interface.viewer import (
    exports,
    history,
    insights,
    integrations,
    launcher,
    retests,
    scan_assets,
    scan_history,
    workspace,
)
from stryx.interface.viewer.transcript import read_run_summary


if TYPE_CHECKING:
    from pathlib import Path

    from stryx.interface.viewer.server import _ViewerState


MAX_BODY = 4_000_000
logger = logging.getLogger(__name__)

GET_ROUTES = frozenset(
    {
        "/api/settings",
        "/api/findings",
        "/api/analytics",
        "/api/compare",
        "/api/history",
        "/api/scans/jobs",
        "/api/scans/log",
        "/api/scans/references",
        "/api/followup",
        "/api/assets",
        "/api/run/assets",
        "/api/search",
        "/api/audit",
        "/api/shares",
        "/api/export",
        "/api/report/pdf",
        "/api/schedules",
    }
)

POST_ROUTES = frozenset(
    {
        "/api/settings",
        "/api/triage",
        "/api/report/pdf",
        "/api/webhooks/test",
        "/api/findings/push",
        "/api/shares",
        "/api/shares/revoke",
        "/api/scans/start",
        "/api/scans/stop",
        "/api/retests/start",
        "/api/runs/manage",
    }
)


@dataclass
class Reply:
    status: HTTPStatus
    payload: Any = None
    body: bytes = b""
    content_type: str = "application/json"
    filename: str | None = None


def _ok(payload: Any) -> Reply:
    return Reply(HTTPStatus.OK, payload)


def _err(status: HTTPStatus, code: str) -> Reply:
    return Reply(status, {"error": code})


def _file(body: bytes, content_type: str, filename: str | None) -> Reply:
    safe = re.sub(r"[^A-Za-z0-9._-]+", "-", filename or "")[:120] or None
    return Reply(HTTPStatus.OK, body=body, content_type=content_type, filename=safe)


def _q(query: dict[str, list[str]], key: str) -> str:
    values = query.get(key) or [""]
    return str(values[0] or "")


def _run(state: _ViewerState, name: Any) -> Path | None:
    """Resolve a run name to a run directory under the viewer's base dir."""
    if not name:
        return state.default_run
    return scan_history.saved_run(state.base_dir, str(name))


def _report_options(raw: Any) -> dict[str, Any]:
    """Saved branding/asset names/SLA, overridden by the builder's options."""
    settings = workspace.get_settings()
    merged: dict[str, Any] = {
        **(settings.get("branding") or {}),
        "assetNames": settings.get("assetNames") or {},
        "sla": settings.get("sla") or {},
    }
    if isinstance(raw, dict):
        merged.update({k: v for k, v in raw.items() if v not in (None, "")})
    return merged


def handle_get(path: str, query: dict[str, list[str]], state: Any) -> Reply:
    base = state.base_dir
    if path == "/api/settings":
        return _ok(workspace.get_settings())
    if path == "/api/schedules":
        return _ok({"schedules": workspace.get_settings().get("schedules") or []})
    if path == "/api/analytics":
        return _ok(insights.analytics(base))
    if path == "/api/assets":
        return _ok({"assets": insights.asset_inventory(base)})
    if path == "/api/search":
        return _ok({"results": insights.search(base, _q(query, "q"))})
    if path == "/api/shares":
        return _ok({"shares": workspace.list_shares()})
    if path == "/api/audit":
        entries = workspace.read_audit()
        if _q(query, "format") == "csv":
            body = workspace.audit_csv(entries).encode("utf-8")
            return _file(body, "text/csv; charset=utf-8", "stryx-audit-log.csv")
        return _ok({"entries": entries})
    if path == "/api/compare":
        result = insights.compare_runs(base, _q(query, "baseline"), _q(query, "current"))
        return _ok(result) if result is not None else _err(HTTPStatus.NOT_FOUND, "unknown run")

    if path == "/api/history":
        return _history_reply(query, base)
    if path == "/api/scans/jobs":
        return _ok({"jobs": launcher.jobs(base)})
    if path == "/api/scans/log":
        return _ok({"log": launcher.read_log(base, _q(query, "run"))})
    if path == "/api/scans/references":
        target = _q(query, "target")
        include = _q(query, "includeRetests") != "0"
        return _ok({"references": retests.open_references(base, target, include) if target else []})
    if path == "/api/followup":
        target = _q(query, "target")
        if not target:
            return _ok({"hosts": retests.hosts(base)})
        return _ok({"target": target, "scans": retests.host_scans(base, target)})

    run_dir = _run(state, _q(query, "run"))
    if run_dir is None:
        return _err(HTTPStatus.NOT_FOUND, "unknown run")
    if path == "/api/run/assets":
        return _ok(scan_assets.inventory(run_dir))
    if path == "/api/findings":
        return _ok({"findings": insights.enriched_findings(run_dir)})
    if path == "/api/export":
        fmt = _q(query, "format") or "csv"
        if fmt not in exports.EXPORT_FORMATS:
            return _err(HTTPStatus.BAD_REQUEST, "unknown_format")
        body, content_type, filename = exports.build_export(
            run_dir, fmt, include_poc=_q(query, "poc") != "0"
        )
        workspace.audit("export.downloaded", run=run_dir.name, format=fmt)
        return _file(body, content_type, filename)
    if path == "/api/report/pdf":
        return _pdf_reply(run_dir, {"reportType": _q(query, "type") or None}, None, None)
    return _err(HTTPStatus.NOT_FOUND, "unknown endpoint")


def _history_reply(query: dict[str, list[str]], base: Path) -> Reply:
    current = _q(query, "current")
    raw = _q(query, "baselines")
    if not raw:
        return _ok({"suggested": history.previous_runs(base, current), "max": history.MAX_BASELINES})
    names = [n for n in raw.split(",") if n]
    ai = _q(query, "ai") == "1"
    try:
        result = history.compare_history(base, current, names, ai=ai)
    except history.HistoryError as exc:
        return _err(HTTPStatus.BAD_REQUEST, str(exc))
    if ai:
        workspace.audit("history.ai_compared", run=current, baselines=names, calls=result["ai"]["calls"])
    return _ok(result)


def _launch_reply(path: str, body: dict[str, Any], state: Any) -> Reply:
    base = state.base_dir
    if path == "/api/scans/stop":
        return _ok({"ok": launcher.stop(str(body.get("id") or ""))})
    try:
        if path == "/api/retests/start":
            refs = retests.select_references(base, body.get("selections"))
            job = launcher.start(
                base,
                target=body.get("target"),
                kind="retest",
                scan_mode=body.get("scanMode"),
                instruction=body.get("instruction"),
                references=refs,
            )
        else:
            include = body.get("includeRetests", True) is not False
            refs = []
            if body.get("retestPrevious"):
                refs = retests.open_references(base, str(body.get("target") or "").strip(), include)
            job = launcher.start(
                base,
                target=body.get("target"),
                kind="scan",
                scan_mode=body.get("scanMode"),
                instruction=body.get("instruction"),
                references=refs,
                include_retests=include,
            )
    except ValueError as exc:
        return _err(HTTPStatus.BAD_REQUEST, str(exc))
    except OSError as exc:
        return _err(HTTPStatus.INTERNAL_SERVER_ERROR, f"could not start the scan: {exc}")
    return _ok(job)


def _pdf_reply(
    run_dir: Path,
    options: Any,
    baseline: Path | None,
    password: str | None,
    baselines: list[Path] | None = None,
    ai_match: bool = False,
) -> Reply:
    from stryx.interface.viewer.report_pdf import build_report, normalize_options, report_title

    opts = _report_options(options)
    pdf, filename = build_report(
        run_dir,
        opts,
        baseline_dir=baseline,
        password=password or None,
        baseline_dirs=baselines,
        ai_match=ai_match,
    )
    normalized = normalize_options(opts)
    title = report_title(read_run_summary(run_dir), normalized)
    workspace.audit(
        "report.generated",
        run=run_dir.name,
        report_type=normalized["report_type"],
        title=title,
        encrypted=bool(password) or None,
    )
    integrations.dispatch("report.generated", {"run": run_dir.name, "title": title})
    return _file(pdf, "application/pdf", filename)


def _finding(run_dir: Path, vuln_id: str) -> dict[str, Any] | None:
    for finding in insights.enriched_findings(run_dir):
        if finding["id"] == vuln_id:
            return finding
    return None


def _clean_settings_patch(body: dict[str, Any]) -> dict[str, Any]:
    from stryx.interface.scheduler import clean_schedule

    patch = dict(body)
    if isinstance(patch.get("webhooks"), list):
        patch["webhooks"] = [
            hook
            for hook in (integrations.clean_webhook(h) for h in patch["webhooks"] if isinstance(h, dict))
            if hook
        ]
    if isinstance(patch.get("schedules"), list):
        patch["schedules"] = [
            item
            for item in (clean_schedule(s) for s in patch["schedules"] if isinstance(s, dict))
            if item
        ]
    return patch


def handle_post(path: str, body: dict[str, Any], state: Any) -> Reply:
    if path == "/api/runs/manage":
        action, name = body.get("action"), body.get("run")
        if not isinstance(name, str) or action not in ("trash", "restore", "delete"):
            return _err(HTTPStatus.BAD_REQUEST, "Choose a scan and a valid action.")
        try:
            scan_history.manage_run(state.base_dir, name, action, live_run=state.live_run)
        except FileNotFoundError:
            return _err(HTTPStatus.NOT_FOUND, "Scan is no longer in this list.")
        except ValueError as exc:
            return _err(HTTPStatus.CONFLICT, str(exc))
        except OSError:
            logger.exception("Could not %s scan %r", action, name)
            return _err(HTTPStatus.CONFLICT, "Could not update the scan directory. Check file access and retry.")
        workspace.audit(f"scan.{action}", run=name)
        return _ok({"ok": True})
    if path == "/api/settings":
        saved = workspace.save_settings(_clean_settings_patch(body))
        workspace.audit("settings.updated", keys=sorted(body.keys()))
        return _ok(saved)
    if path == "/api/webhooks/test":
        hook = integrations.clean_webhook(body.get("webhook") or {})
        if hook is None:
            return _err(HTTPStatus.BAD_REQUEST, "invalid_webhook")
        ok, detail = integrations.deliver(
            hook, "finding.pushed", {"run": "test", "finding": {"title": "Stryx webhook test",
                                                                "severity": "low"}}
        )
        workspace.audit("webhook.tested", webhook=hook["name"], ok=ok, detail=detail)
        return _ok({"ok": ok, "detail": detail})
    if path == "/api/shares/revoke":
        return _ok({"ok": workspace.revoke_share(str(body.get("token") or ""))})
    if path in ("/api/scans/start", "/api/retests/start", "/api/scans/stop"):
        return _launch_reply(path, body, state)

    run_dir = _run(state, body.get("run"))
    if run_dir is None:
        return _err(HTTPStatus.NOT_FOUND, "unknown run")
    if path == "/api/report/pdf":
        baseline = None
        if body.get("baselineRun"):
            baseline = _run(state, body.get("baselineRun"))
            if baseline is None:
                return _err(HTTPStatus.NOT_FOUND, "unknown baseline run")
        raw_runs = body.get("baselineRuns")
        baselines: list[Path] = []
        if isinstance(raw_runs, list):
            if len(raw_runs) > history.MAX_BASELINES:
                return _err(HTTPStatus.BAD_REQUEST, f"compare at most {history.MAX_BASELINES} earlier runs")
            for name in raw_runs:
                found = _run(state, str(name)) if name else None
                if found is None:
                    return _err(HTTPStatus.NOT_FOUND, "unknown baseline run")
                baselines.append(found)
        if not baselines and baseline is not None:
            baselines = [baseline]
        password = str(body.get("password") or "")[:128]
        try:
            return _pdf_reply(
                run_dir, body.get("options"), baseline, password, baselines, bool(body.get("aiMatch"))
            )
        except history.HistoryError as exc:
            return _err(HTTPStatus.BAD_REQUEST, str(exc))
    if path == "/api/shares":
        share = workspace.create_share(
            run_dir.name, days=int(body.get("days") or 7), include_poc=bool(body.get("includePoc"))
        )
        return _ok(share)

    vuln_id = str(body.get("id") or "")
    finding = _finding(run_dir, vuln_id)
    if finding is None:
        return _err(HTTPStatus.NOT_FOUND, "unknown finding")
    if path == "/api/triage":
        patch: dict[str, Any] = {k: body[k] for k in ("status", "assignee", "due_date", "tags", "note", "author")
                 if k in body}
        try:
            workspace.update_triage(run_dir, vuln_id, patch)
        except ValueError as exc:
            return _err(HTTPStatus.BAD_REQUEST, str(exc))
        updated = _finding(run_dir, vuln_id) or finding
        if "status" in patch:
            integrations.dispatch("finding.triaged", {"run": run_dir.name, "finding": updated})
        return _ok(updated)
    if path == "/api/findings/push":
        hooks = [
            integrations.clean_webhook(h)
            for h in workspace.get_settings().get("webhooks") or []
            if isinstance(h, dict) and h.get("id") == body.get("webhookId")
        ]
        hook = hooks[0] if hooks else None
        if hook is None:
            return _err(HTTPStatus.NOT_FOUND, "unknown webhook")
        ok, detail = integrations.deliver(
            hook, "finding.pushed", {"run": run_dir.name, "finding": finding}
        )
        workspace.audit("finding.pushed", run=run_dir.name, finding=vuln_id,
                        webhook=hook["name"], ok=ok, detail=detail)
        return _ok({"ok": ok, "detail": detail})
    return _err(HTTPStatus.NOT_FOUND, "unknown endpoint")


def handle_share(token: str, state: Any) -> Reply:
    share = workspace.resolve_share(token.strip("/"))
    run_dir = _run(state, share.get("run")) if share else None
    if share is None or run_dir is None or not share.get("run"):
        page = b"<!doctype html><title>Link expired</title><p>This share link is invalid or expired."
        return Reply(HTTPStatus.NOT_FOUND, body=page, content_type="text/html; charset=utf-8")
    findings = insights.enriched_findings(run_dir)
    if not share.get("include_poc"):
        for finding in findings:
            finding.pop("poc_script_code", None)
            finding.pop("evidence", None)
    html = exports.render_html(read_run_summary(run_dir), findings)
    workspace.audit("share.viewed", run=run_dir.name)
    return Reply(HTTPStatus.OK, body=html.encode("utf-8"), content_type="text/html; charset=utf-8")


__all__ = ["GET_ROUTES", "MAX_BODY", "POST_ROUTES", "Reply", "handle_get", "handle_post",
           "handle_share"]
