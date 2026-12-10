"""Tests for the workspace API: triage, settings, analytics, exports, reports, shares."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import TYPE_CHECKING, Any

import pytest

from stryx.interface.scheduler import clean_schedule, is_due
from stryx.interface.viewer import workspace
from stryx.interface.viewer.report_pdf import REPORT_TYPES
from stryx.interface.viewer.server import serve


if TYPE_CHECKING:
    from pathlib import Path


def _run(base: Path, name: str, titles: list[tuple[str, str]]) -> Path:
    run_dir = base / "stryx_runs" / name
    (run_dir / ".state").mkdir(parents=True)
    record = {
        "run_name": name,
        "status": "completed",
        "scan_mode": "deep",
        "targets_info": [{"original": "https://app.example.com"}],
        "start_time": "2026-01-01T00:00:00Z",
        "end_time": "2026-01-01T01:00:00Z",
    }
    (run_dir / "run.json").write_text(json.dumps(record), encoding="utf-8")
    vulns = [
        {
            "id": f"vuln-{i}",
            "title": title,
            "severity": severity,
            "endpoint": f"/api/{i}",
            "cwe": "CWE-89",
            "description": "desc",
            "timestamp": "2026-01-01T00:30:00Z",
        }
        for i, (title, severity) in enumerate(titles)
    ]
    (run_dir / "vulnerabilities.json").write_text(json.dumps(vulns), encoding="utf-8")
    return run_dir


class Client:
    def __init__(self, url: str, cookie: str) -> None:
        self.url = url
        self.cookie = cookie

    def call(self, method: str, path: str, body: Any = None) -> tuple[int, bytes, Any]:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(  # noqa: S310
            self.url + path,
            data=data,
            method=method,
            headers={"Cookie": self.cookie, "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req) as resp:  # noqa: S310  # nosec B310
                return resp.status, resp.read(), resp.headers
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(), exc.headers

    def json(self, method: str, path: str, body: Any = None) -> Any:
        status, raw, _ = self.call(method, path, body)
        assert status == 200, (path, status, raw[:200])
        return json.loads(raw)


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):  # type: ignore[no-untyped-def]
    monkeypatch.setattr(workspace, "WORKSPACE_DIR", tmp_path / "ws")
    assets = tmp_path / "bundle"
    assets.mkdir()
    (assets / "index.html").write_text("<!doctype html>", encoding="utf-8")
    monkeypatch.setattr("stryx.interface.viewer.server.bundle_dir", lambda: assets)
    _run(tmp_path, "old", [("SQL injection", "high")])
    current = _run(tmp_path, "new", [("SQL injection", "high"), ("XSS", "medium")])
    httpd, url, token = serve(current, open_browser=False)
    with urllib.request.urlopen(f"{url}/?token={token}") as resp:  # noqa: S310  # nosec B310
        cookie = str(resp.headers.get("Set-Cookie", "")).split(";", 1)[0]
    try:
        yield Client(url, cookie)
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_routes_require_session(client: Client) -> None:
    anon = Client(client.url, "")
    assert anon.call("GET", "/api/analytics")[0] == 403
    assert anon.call("POST", "/api/triage", {})[0] == 403


def test_settings_branding_roundtrip(client: Client) -> None:
    saved = client.json("POST", "/api/settings", {"branding": {"providerName": "Acme Sec"}})
    assert saved["branding"]["providerName"] == "Acme Sec"
    assert client.json("GET", "/api/settings")["branding"]["providerName"] == "Acme Sec"


def test_triage_updates_finding(client: Client) -> None:
    updated = client.json(
        "POST",
        "/api/triage",
        {"id": "vuln-0", "status": "in_progress", "assignee": "dana", "note": "looking"},
    )
    assert updated["triage"]["status"] == "in_progress"
    findings = client.json("GET", "/api/findings")["findings"]
    assert next(f for f in findings if f["id"] == "vuln-0")["triage"]["assignee"] == "dana"
    assert client.call("POST", "/api/triage", {"id": "nope", "status": "fixed"})[0] == 404


def test_analytics_compare_assets_search(client: Client) -> None:
    assert client.json("GET", "/api/analytics")
    diff = client.json("GET", "/api/compare?baseline=old&current=new")
    assert diff
    assert client.json("GET", "/api/assets")["assets"]
    assert client.json("GET", "/api/search?q=xss")["results"]
    assert client.call("GET", "/api/compare?baseline=old&current=missing")[0] == 404


@pytest.mark.parametrize("fmt", ["csv", "json", "sarif", "markdown", "html", "jira"])
def test_exports(client: Client, fmt: str) -> None:
    status, body, _ = client.call("GET", f"/api/export?format={fmt}")
    assert status == 200
    assert body
    assert client.call("GET", "/api/export?format=bogus")[0] == 400


@pytest.mark.parametrize("report_type", sorted(REPORT_TYPES))
def test_pdf_reports(client: Client, report_type: str) -> None:
    status, body, headers = client.call(
        "POST",
        "/api/report/pdf",
        {
            "run": "new",
            "baselineRun": "old",
            "options": {"reportType": report_type, "reportTitle": "Q1 Test", "clientName": "Acme"},
        },
    )
    assert status == 200
    assert body.startswith(b"%PDF")
    assert headers["Content-Type"] == "application/pdf"


def test_share_link_is_public_and_revocable(client: Client) -> None:
    share = client.json("POST", "/api/shares", {"run": "new", "days": 1})
    path = f"/share/{share['token']}"
    anon = Client(client.url, "")
    status, body, _ = anon.call("GET", path)
    assert status == 200
    assert b"XSS" in body
    client.json("POST", "/api/shares/revoke", {"token": share["token"]})
    assert anon.call("GET", path)[0] == 404
    assert anon.call("GET", "/share/bogus")[0] == 404


def test_audit_log_records_actions(client: Client) -> None:
    client.json("POST", "/api/settings", {"sla": {"critical": 1}})
    entries = client.json("GET", "/api/audit")["entries"]
    assert any(e["action"] == "settings.updated" for e in entries)
    status, body, _ = client.call("GET", "/api/audit?format=csv")
    assert status == 200
    assert b"settings.updated" in body


def test_clean_schedule_and_is_due() -> None:
    assert clean_schedule({"name": ""}) is None
    cleaned = clean_schedule(
        {"id": "a", "name": "nightly", "target": "https://example.com", "everyHours": 24}
    )
    assert cleaned is not None
    assert is_due({**cleaned, "lastRun": None})


def test_history_api_and_condensed_pdf(client: Client) -> None:
    suggested = client.json("GET", "/api/history?current=new")
    assert suggested["max"] == 5
    data = client.json("GET", "/api/history?current=new&baselines=old")
    assert data["order"] == ["old", "new"]
    assert {"previous", "fixed", "remaining", "new", "closure_rate"} <= set(data["summary"])
    assert client.call("GET", "/api/history?current=new&baselines=a,b,c,d,e,f")[0] == 400
    assert client.call("GET", "/api/history?current=new&baselines=ghost")[0] == 400
    body = {"run": "new", "baselineRuns": ["old"], "options": {"reportType": "condensed"}}
    status, pdf, _ = client.call("POST", "/api/report/pdf", body)
    assert status == 200
    assert pdf.startswith(b"%PDF")
    body["baselineRuns"] = ["a", "b", "c", "d", "e", "f"]
    assert client.call("POST", "/api/report/pdf", body)[0] == 400
