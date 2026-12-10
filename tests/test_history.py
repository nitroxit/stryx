from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from stryx.interface.viewer import history, workspace


def _make(
    base: Path, name: str, when: str, titles: list[str], target: str = "https://a.example"
) -> None:
    run_dir = base / name
    (run_dir / ".state").mkdir(parents=True)
    record = {
        "run_name": name,
        "status": "completed",
        "targets_info": [{"original": target}],
        "start_time": when,
        "end_time": when,
    }
    (run_dir / "run.json").write_text(json.dumps(record), encoding="utf-8")
    vulns = [
        {
            "id": f"v{i}",
            "title": title,
            "severity": "high",
            "endpoint": f"/{title.split()[0].lower()}",
            "cwe": "CWE-79",
            "description": "d",
            "timestamp": when,
        }
        for i, title in enumerate(titles)
    ]
    (run_dir / "vulnerabilities.json").write_text(json.dumps(vulns), encoding="utf-8")


@pytest.fixture
def base(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(workspace, "WORKSPACE_DIR", tmp_path / "ws")
    runs = tmp_path / "runs"
    _make(runs, "r1", "2026-01-01T00:00:00Z", ["Login XSS", "Search SQLi"])
    _make(runs, "r2", "2026-02-01T00:00:00Z", ["Login XSS", "Search SQLi"])
    _make(runs, "r3", "2026-03-01T00:00:00Z", ["Login XSS", "Orders IDOR"])
    _make(runs, "other", "2026-02-15T00:00:00Z", ["Zzz"], target="https://b.example")
    return runs


def test_previous_runs_same_target_oldest_first(base: Path) -> None:
    assert history.previous_runs(base, "r3") == ["r1", "r2"]
    assert history.previous_runs(base, "r1") == []


def test_compare_statuses_and_summary(base: Path) -> None:
    result = history.compare_history(base, "r3", ["r2", "r1"])
    assert result["order"] == ["r1", "r2", "r3"]
    by_title = {t["title"]: t for t in result["tracks"]}
    assert by_title["Login XSS"]["status"] == "persisting"
    assert by_title["Login XSS"]["times_seen"] == 3
    assert by_title["Search SQLi"]["status"] == "unverified"
    assert by_title["Search SQLi"]["cells"] == ["found", "found", "unchecked"]
    assert by_title["Orders IDOR"]["status"] == "new"
    summary = result["summary"]
    assert (summary["previous"], summary["fixed"], summary["unverified"], summary["new"]) == (
        2,
        0,
        1,
        1,
    )
    assert summary["closure_rate"] == 0


def _retest(base: Path, name: str, when: str, report: str, titles: list[str] | None = None) -> None:
    from stryx.interface.viewer import retests

    _make(base, name, when, titles or [])
    ref = retests.make_reference("r2", _finding(base / "r2", "Search SQLi"))
    retests.write_plan(base / name, retests.new_plan("retest", "https://a.example", [{**ref, "label": "RT-01"}]))
    (base / name / "penetration_test_report.md").write_text(report, encoding="utf-8")


def _finding(run_dir: Path, title: str) -> dict[str, Any]:
    from stryx.interface.viewer.insights import enriched_findings

    return next(f for f in enriched_findings(run_dir) if f["title"] == title)


def test_only_verified_retest_marks_fixed(base: Path) -> None:
    _retest(base, "rt", "2026-02-15T00:00:00Z", "## Retest results\nRT-01: FIXED - payload rejected\n")
    result = history.compare_history(base, "r3", ["r1", "r2", "rt"])
    by_title = {t["title"]: t for t in result["tracks"]}
    sqli = by_title["Search SQLi"]
    assert sqli["status"] == "fixed"
    assert sqli["fixed_in"] == "rt"
    assert sqli["cells"] == ["found", "found", "fixed", "unchecked"]
    assert by_title["Login XSS"]["cells"][2] == "unchecked"
    assert next(r for r in result["runs"] if r["run"] == "rt")["kind"] == "retest"
    assert result["summary"]["fixed"] == 1


def test_regressed_after_verified_fix(base: Path) -> None:
    _retest(base, "rt", "2026-02-15T00:00:00Z", "RT-01: FIXED\n")
    _make(base, "r4", "2026-04-01T00:00:00Z", ["Search SQLi"])
    result = history.compare_history(base, "r4", ["r1", "r2", "rt", "r3"])
    by_title = {t["title"]: t for t in result["tracks"]}
    assert by_title["Search SQLi"]["status"] == "regressed"


def test_missing_without_retest_is_not_regressed(base: Path) -> None:
    _make(base, "r4", "2026-04-01T00:00:00Z", ["Search SQLi"])
    result = history.compare_history(base, "r4", ["r1", "r2", "r3"])
    by_title = {t["title"]: t for t in result["tracks"]}
    assert by_title["Search SQLi"]["status"] == "persisting"


def test_selection_limits(base: Path) -> None:
    with pytest.raises(history.HistoryError):
        history.compare_history(base, "r3", [])
    with pytest.raises(history.HistoryError):
        history.compare_history(base, "r3", ["nope"])
    with pytest.raises(history.HistoryError):
        history.compare_history(base, "r3", ["a", "b", "c", "d", "e", "f"])


def test_ai_links_reworded_finding_and_caches(base: Path) -> None:
    _make(base, "r5", "2026-05-01T00:00:00Z", ["Stored script injection in login form"])
    calls: list[Any] = []

    def judge(candidate: dict[str, Any], existing: list[dict[str, Any]]) -> dict[str, Any]:
        calls.append(candidate["title"])
        hit = next(e for e in existing if "Login" in e["title"])
        return {
            "is_duplicate": True,
            "duplicate_id": hit["id"],
            "confidence": 0.9,
            "reason": "same sink",
        }

    result = history.compare_history(base, "r5", ["r3"], ai=True, judge=judge)
    by_title = {t["title"]: t for t in result["tracks"]}
    track = by_title["Stored script injection in login form"]
    assert track["status"] == "persisting"
    assert track["matches"][0]["method"] == "ai"
    assert result["ai"]["calls"] == 1
    history.compare_history(base, "r5", ["r3"], ai=True, judge=judge)
    assert len(calls) == 1


def test_ai_rejection_keeps_findings_separate(base: Path) -> None:
    _make(base, "r5", "2026-05-01T00:00:00Z", ["Login XSS variant"])

    def judge(candidate: dict[str, Any], existing: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "is_duplicate": False,
            "duplicate_id": None,
            "confidence": 0.8,
            "reason": "different",
        }

    result = history.compare_history(base, "r5", ["r3"], ai=True, judge=judge)
    assert result["ai"]["ai_rejections"] >= 1
    assert result["summary"]["new"] == 1


def test_ai_error_falls_back_to_similarity(base: Path) -> None:
    def judge(candidate: dict[str, Any], existing: list[dict[str, Any]]) -> dict[str, Any]:
        return {"is_duplicate": False, "error": "boom", "reason": "boom"}

    _make(base, "r5", "2026-05-01T00:00:00Z", ["Login XSS now reflected"])
    result = history.compare_history(base, "r5", ["r3"], ai=True, judge=judge)
    assert result["ai"]["fallbacks"] == 1
    assert result["ai"]["errors"] == ["boom"]
    track = next(t for t in result["tracks"] if t["status"] == "persisting")
    assert track["matches"][0]["method"] == "heuristic"


def test_condensed_pdf_has_only_old_fixed_remaining(base: Path) -> None:
    from io import BytesIO

    from pypdf import PdfReader

    from stryx.interface.viewer.report_pdf import generate_report_pdf

    pdf = generate_report_pdf(
        base / "r3",
        {"reportType": "condensed"},
        baseline_dirs=[base / "r1", base / "r2"],
    )
    reader = PdfReader(BytesIO(pdf))
    text = "\n".join(page.extract_text() for page in reader.pages)
    for heading in ("Previous Findings", "Fixed", "Remaining"):
        assert heading in text
    assert "Search SQLi" in text
    assert "Not retested" in text
    assert "Compliance Mapping" not in text
    assert "Contents" not in text
    assert len(reader.pages) <= 5


def test_condensed_pdf_standalone_by_default(base: Path) -> None:
    from io import BytesIO

    from pypdf import PdfReader

    from stryx.interface.viewer.report_pdf import generate_report_pdf

    pdf = generate_report_pdf(base / "r1", {"reportType": "condensed"})
    text = "\n".join(p.extract_text() for p in PdfReader(BytesIO(pdf)).pages)
    assert "Search SQLi" in text
    assert "Previous Findings" not in text


def test_condensed_pdf_compare_defaults_to_previous_runs(base: Path) -> None:
    from stryx.interface.viewer.report_pdf import generate_report_pdf

    opts = {"reportType": "condensed", "compareHistory": True}
    assert generate_report_pdf(base / "r3", opts).startswith(b"%PDF")
    with pytest.raises(history.HistoryError):
        generate_report_pdf(base / "r1", opts)


def test_cli_condensed_report(base: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from stryx.interface.scheduler import run_report

    monkeypatch.chdir(tmp_path)
    (tmp_path / "stryx_runs").mkdir()
    import shutil

    shutil.copytree(base, tmp_path / "stryx_runs", dirs_exist_ok=True)
    out = tmp_path / "c.pdf"
    assert (
        run_report(["r3", "--type", "condensed", "--baselines", "r1", "r2", "--out", str(out)]) == 0
    )
    assert out.read_bytes().startswith(b"%PDF")
    assert run_report(["r1", "--type", "condensed", "--out", str(out)]) == 0
    assert run_report(["r1", "--type", "condensed", "--compare", "--out", str(out)]) == 1
    assert (
        run_report(["r3", "--type", "condensed", "--baselines", *"abcdef", "--out", str(out)]) == 1
    )
