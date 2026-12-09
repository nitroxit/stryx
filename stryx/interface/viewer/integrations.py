"""Outbound webhooks for Slack, Discord, Microsoft Teams and generic JSON receivers.

Webhooks are configured locally (``settings.webhooks``) and fire on viewer
events (``finding.triaged``, ``finding.pushed``, ``report.generated``,
``scan.completed``) or on demand from the UI. Payloads are shaped per
receiver so Slack/Discord/Teams render a readable card out of the box.
"""

from __future__ import annotations

import logging
import secrets
import threading
from typing import Any
from urllib.parse import urlsplit

import requests

from stryx.interface.viewer.workspace import audit, get_settings


logger = logging.getLogger(__name__)

WEBHOOK_KINDS = ("generic", "slack", "discord", "teams")
WEBHOOK_EVENTS = ("finding.triaged", "finding.pushed", "report.generated", "scan.completed")
_TIMEOUT = 8

_SEV_HEX = {"critical": "dc2626", "high": "ea580c", "medium": "ca8a04", "low": "2563eb"}


def clean_webhook(raw: dict[str, Any]) -> dict[str, Any] | None:
    url = str(raw.get("url") or "").strip()
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        return None
    kind = raw.get("kind") if raw.get("kind") in WEBHOOK_KINDS else "generic"
    events = [e for e in raw.get("events") or WEBHOOK_EVENTS if e in WEBHOOK_EVENTS]
    return {
        "id": str(raw.get("id") or secrets.token_hex(6))[:32],
        "name": str(raw.get("name") or kind.title())[:80],
        "kind": kind,
        "url": url[:2000],
        "events": events,
        "enabled": raw.get("enabled", True) is not False,
        "min_severity": raw.get("min_severity")
        if raw.get("min_severity") in {"critical", "high", "medium", "low"}
        else "low",
    }


def _summary_text(event: str, data: dict[str, Any]) -> str:
    finding = data.get("finding") or {}
    if finding:
        sev = str(finding.get("severity") or "").upper()
        status = (finding.get("triage") or {}).get("status")
        extra = f" -> {status}" if event == "finding.triaged" and status else ""
        return f"[{sev}] {finding.get('title')}{extra} ({data.get('asset') or finding.get('asset') or ''})"
    if event == "report.generated":
        return f"Report generated for {data.get('run')}: {data.get('title') or ''}"
    return f"{event}: {data.get('run') or ''}"


def build_payload(kind: str, event: str, data: dict[str, Any]) -> dict[str, Any]:
    text = _summary_text(event, data)
    finding = data.get("finding") or {}
    color = _SEV_HEX.get(str(finding.get("severity") or ""), "16a34a")
    detail = str(finding.get("description") or "")[:600]
    if kind == "slack":
        blocks: list[dict[str, Any]] = [
            {"type": "section", "text": {"type": "mrkdwn", "text": f"*Stryx* - {text}"}}
        ]
        if detail:
            blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": detail}})
        return {"text": f"Stryx: {text}", "blocks": blocks}
    if kind == "discord":
        return {
            "username": "Stryx",
            "embeds": [{"title": text[:250], "description": detail, "color": int(color, 16)}],
        }
    if kind == "teams":
        return {
            "@type": "MessageCard",
            "@context": "https://schema.org/extensions",
            "themeColor": color,
            "summary": text[:200],
            "title": f"Stryx - {text}"[:250],
            "text": detail or text,
        }
    return {"source": "stryx", "event": event, "summary": text, "data": data}


def deliver(hook: dict[str, Any], event: str, data: dict[str, Any]) -> tuple[bool, str]:
    try:
        response = requests.post(
            hook["url"],
            json=build_payload(hook.get("kind", "generic"), event, data),
            timeout=_TIMEOUT,
            headers={"User-Agent": "Stryx-Webhook/1.0", "X-Stryx-Event": event},
            allow_redirects=False,
        )
    except requests.RequestException as exc:
        return False, type(exc).__name__
    ok = 200 <= response.status_code < 300
    return ok, f"HTTP {response.status_code}"


_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def dispatch(event: str, data: dict[str, Any], *, background: bool = True) -> int:
    """Send ``event`` to every enabled webhook subscribed to it. Returns the count."""
    severity = str((data.get("finding") or {}).get("severity") or "low")
    hooks = []
    for raw in get_settings().get("webhooks") or []:
        hook = clean_webhook(raw)
        if not hook or not hook["enabled"] or event not in hook["events"]:
            continue
        if _RANK.get(severity, 3) > _RANK[hook["min_severity"]]:
            continue
        hooks.append(hook)

    def run() -> None:
        for hook in hooks:
            ok, detail = deliver(hook, event, data)
            audit("webhook.delivered", webhook=hook["name"], hook_event=event, ok=ok, detail=detail)

    if hooks:
        if background:
            threading.Thread(target=run, name="stryx-webhooks", daemon=True).start()
        else:
            run()
    return len(hooks)
