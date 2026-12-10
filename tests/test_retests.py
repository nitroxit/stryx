from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from stryx.interface.viewer import launcher, retests, workspace
from tests.test_history import _make
from tests.test_viewer_workspace import Client, client  # noqa: F401


@pytest.fixture
def base(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(workspace, "WORKSPACE_DIR", tmp_path / "ws")
    runs = tmp_path / "stryx_runs"
    _make(runs, "r1", "2026-01-01T00:00:00Z", ["Login XSS", "Search SQLi"])
    _make(runs, "r2", "2026-02-01T00:00:00Z", ["Login XSS", "Orders IDOR"])
    return runs


class FakeProcess:
    pid = 4242

    def __init__(self, command: list[str], **kwargs: Any) -> None:
        self.command = command
        self.kwargs = kwargs
        self.terminated = False

    def poll(self) -> int | None:
        return 0 if self.terminated else None

    def terminate(self) -> None:
        self.terminated = True


@pytest.fixture
def popen(monkeypatch: pytest.MonkeyPatch) -> list[FakeProcess]:
    started: list[FakeProcess] = []

    def fake(command: list[str], **kwargs: Any) -> FakeProcess:
        started.append(FakeProcess(command, **kwargs))
        return started[-1]

    monkeypatch.setattr(launcher.subprocess, "Popen", fake)
    return started


def _retest_run(
    base: Path, name: str, refs: list[dict[str, Any]], report: str, **record: Any
) -> Path:
    _make(base, name, "2026-03-01T00:00:00Z", [])
    run_dir = base / name
    if record:
        data = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
        data.update(record)
        (run_dir / "run.json").write_text(json.dumps(data), encoding="utf-8")
    retests.write_plan(run_dir, retests.new_plan("retest", "https://a.example", refs))
    (run_dir / "penetration_test_report.md").write_text(report, encoding="utf-8")
    return run_dir


def test_select_references_validates_and_labels(base: Path) -> None:
    refs = retests.select_references(
        base, [{"run": "r1", "ids": ["v0", "v1"]}, {"run": "r2", "ids": ["v0"]}]
    )
    assert [r["label"] for r in refs] == ["RT-01", "RT-02"]
    assert {r["title"] for r in refs} == {"Login XSS", "Search SQLi"}
    for bad in (
        [],
        [{"run": "r1", "ids": []}],
        [{"run": "../x", "ids": ["v0"]}],
        [{"run": "r1", "ids": ["v9"]}],
    ):
        with pytest.raises(retests.RetestError):
            retests.select_references(base, bad)


def test_build_instruction_retest_is_strict(base: Path) -> None:
    refs = retests.select_references(base, [{"run": "r1", "ids": ["v1"]}])
    text = retests.build_instruction("retest", refs, "Use the staging login")
    assert "REMEDIATION RETEST ONLY" in text
    assert "Do not hunt for new vulnerabilities" in text
    assert "[RT-01] Search SQLi" in text
    assert "RT-01" in text and "Use the staging login" in text
    scan = retests.build_instruction("scan", refs)
    assert "Run the normal assessment" in scan and "RETEST ONLY" not in scan


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("RT-01: FIXED - input is now escaped", "fixed"),
        ("- RT-01: STILL VULNERABLE, payload fires", "vulnerable"),
        ("RT-01: COULD NOT TEST (login failed)", "untested"),
        ("RT-011: FIXED", None),
        ("nothing here", None),
    ],
)
def test_stated_outcome(line: str, expected: str | None) -> None:
    assert retests.stated_outcome(line, "RT-01") == expected


def test_outcomes(base: Path) -> None:
    refs = retests.select_references(base, [{"run": "r1", "ids": ["v0", "v1"]}])
    run_dir = _retest_run(base, "rt", refs, "RT-01: FIXED\nRT-02: COULD NOT TEST\n")
    got = {o["title"]: o["outcome"] for o in retests.outcomes(run_dir)}
    assert got == {"Login XSS": "not_reproduced", "Search SQLi": "inconclusive"}
    again = _retest_run(base, "rt2", refs, "")
    _make(base, "tmp", "2026-03-01T00:00:00Z", ["Login XSS"])
    (again / "vulnerabilities.json").write_bytes(
        (base / "tmp" / "vulnerabilities.json").read_bytes()
    )
    got = {o["title"]: o["outcome"] for o in retests.outcomes(again)}
    assert got == {"Login XSS": "reproduced", "Search SQLi": "inconclusive"}
    failed = _retest_run(base, "rt3", refs, "RT-01: FIXED", status="failed")
    assert {o["outcome"] for o in retests.outcomes(failed)} == {"inconclusive"}
    running = _retest_run(base, "rt4", refs, "", status="running", end_time=None)
    assert {o["outcome"] for o in retests.outcomes(running)} == {"pending"}
    assert retests.run_kind(run_dir) == "retest"
    assert retests.run_kind(base / "r1") == "scan"


def test_open_references_respects_retests(base: Path) -> None:
    titles = {r["title"] for r in retests.open_references(base, "https://a.example")}
    assert titles == {"Login XSS", "Search SQLi", "Orders IDOR"}
    refs = retests.select_references(base, [{"run": "r1", "ids": ["v1"]}])
    _retest_run(base, "rt", refs, "RT-01: FIXED\n")
    with_retests = {r["title"] for r in retests.open_references(base, "https://a.example", True)}
    assert with_retests == {"Login XSS", "Orders IDOR"}
    without = {r["title"] for r in retests.open_references(base, "https://a.example", False)}
    assert "Search SQLi" in without
    assert retests.open_references(base, "https://nope.example") == []


def test_host_scans(base: Path) -> None:
    assert [h["target"] for h in retests.hosts(base)] == ["https://a.example"]
    scans = retests.host_scans(base, "https://a.example")
    assert [s["run"] for s in scans] == ["r2", "r1"]
    assert scans[0]["kind"] == "scan"
    assert len(scans[1]["findings"]) == 2


def test_launcher_starts_and_stops(base: Path, popen: list[FakeProcess]) -> None:
    refs = retests.select_references(base, [{"run": "r1", "ids": ["v1"]}])
    job = launcher.start(base, target="https://a.example", kind="retest", references=refs)
    command = popen[0].command
    entry = "from stryx.interface.main import main; main()"
    assert command[:4] == [sys.executable, "-c", entry, "-n"]
    assert command[command.index("--run-name") + 1] == job["run"]
    assert command[command.index("--scan-mode") + 1] == "quick"
    instruction = Path(command[command.index("--instruction-file") + 1])
    assert "REMEDIATION RETEST ONLY" in instruction.read_text(encoding="utf-8")
    assert job["run"].startswith("retest-a-example_")
    assert retests.run_kind(base / job["run"]) == "retest"
    assert job["state"] == "running"
    assert job["has_record"] is False
    assert [j["id"] for j in launcher.jobs(base)] == [job["id"]]
    (base / job["run"] / "run.json").write_text('{"status":"running"}', encoding="utf-8")
    assert launcher.jobs(base)[0]["has_record"] is True
    assert launcher.stop(job["id"]) is True
    assert launcher.stop(job["id"]) is False
    for target in ("-x", "", "a\nb"):
        with pytest.raises(launcher.LaunchError):
            launcher.start(base, target=target, kind="scan")
    with pytest.raises(launcher.LaunchError):
        launcher.start(base, target="https://a.example", kind="retest")


def test_launcher_plain_scan_has_no_instruction(base: Path, popen: list[FakeProcess]) -> None:
    job = launcher.start(base, target="https://a.example", kind="scan", scan_mode="deep")
    assert "--instruction-file" not in popen[0].command
    assert job["scan_mode"] == "deep"
    assert retests.run_kind(base / job["run"]) == "scan"


def test_followup_and_launch_routes(client: Client, popen: list[FakeProcess]) -> None:  # noqa: F811
    hosts = client.json("GET", "/api/followup")["hosts"]
    assert [h["target"] for h in hosts] == ["https://app.example.com"]
    scans = client.json("GET", "/api/followup?target=https://app.example.com")["scans"]
    assert {s["run"] for s in scans} == {"old", "new"}
    refs = client.json("GET", "/api/scans/references?target=https://app.example.com")["references"]
    assert refs
    body = {"target": "https://app.example.com", "selections": [{"run": "old", "ids": ["vuln-0"]}]}
    job = client.json("POST", "/api/retests/start", body)
    assert job["kind"] == "retest" and job["references"] == 1
    assert client.call("POST", "/api/retests/start", {**body, "selections": []})[0] == 400
    scan = client.json(
        "POST", "/api/scans/start", {"target": "https://app.example.com", "retestPrevious": True}
    )
    assert scan["kind"] == "scan" and scan["references"] == len(refs)
    assert "--instruction-file" in popen[-1].command
    assert client.call("POST", "/api/scans/start", {"target": "--help"})[0] == 400
    assert len(client.json("GET", "/api/scans/jobs")["jobs"]) == 2
    assert client.json("POST", "/api/scans/stop", {"id": job["id"]})["ok"] is True
    status, pdf, _ = client.call(
        "POST", "/api/report/pdf", {"run": "new", "options": {"reportType": "condensed"}}
    )
    assert status == 200 and pdf.startswith(b"%PDF")


def test_capabilities_web_flag(client: Client) -> None:  # noqa: F811
    caps = client.json("GET", "/api/capabilities")
    assert caps["web"] is False and caps["has_run"] is True
