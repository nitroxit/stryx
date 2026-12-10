"""Build a branded, personalizable PDF report for a run, entirely locally.

Four report types share one design system:

- ``technical``   cover, contents, executive dashboard, scope, findings table,
  full per-finding detail (PoC, evidence, remediation) and compliance appendix.
- ``executive``   cover, dashboard, key risks and recommendations; no PoC detail.
- ``retest``      technical report plus a fixed / persisting / new comparison
  against an earlier run of the same scope.
- ``attestation`` a signed letter of attestation with a summary table.
- ``condensed``   only the pages for the findings, what was fixed and what
  remains; optionally followed across up to five earlier runs (AI-matchable).

Every visible label is configurable (report title, client, provider, asset
friendly names, authors, logo, accent color, classification). Rendering uses
reportlab only, so no browser or system dependency is needed and the report
never leaves the machine. ``encrypt_pdf`` adds optional AES-256 protection.
"""

from __future__ import annotations

import base64
import html
import math
import re
import secrets
from datetime import UTC, datetime
from io import BytesIO
from typing import TYPE_CHECKING, Any

from markdown_it import MarkdownIt
from pypdf import PdfReader, PdfWriter
from reportlab.graphics.shapes import Circle, Drawing, Rect, String, Wedge
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.lib.utils import ImageReader
from reportlab.pdfbase.pdfmetrics import stringWidth
from reportlab.pdfgen import canvas as pdfcanvas
from reportlab.platypus import (
    BaseDocTemplate,
    CondPageBreak,
    Flowable,
    Frame,
    KeepTogether,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.tableofcontents import TableOfContents

from stryx.interface.viewer.transcript import (
    primary_target,
    read_run_summary,
)


if TYPE_CHECKING:
    from pathlib import Path

    from markdown_it.token import Token


_INK = colors.HexColor("#0f172a")
_TEXT = colors.HexColor("#1e293b")
_MUTED = colors.HexColor("#64748b")
_FAINT = colors.HexColor("#94a3b8")
_BORDER = colors.HexColor("#e2e8f0")
_LIGHT_BG = colors.HexColor("#f8fafc")
_CODE_BG = colors.HexColor("#f1f5f9")
_COVER_BG = colors.HexColor("#0b1220")

_SEVERITY_ORDER = ("critical", "high", "medium", "low")
_SEVERITY_COLORS = {
    "critical": colors.HexColor("#dc2626"),
    "high": colors.HexColor("#ea580c"),
    "medium": colors.HexColor("#ca8a04"),
    "low": colors.HexColor("#2563eb"),
    "info": colors.HexColor("#64748b"),
}
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

_SANS = "Helvetica"
_SANS_BOLD = "Helvetica-Bold"
_MONO = "Courier"

_PAGE_W, _PAGE_H = A4
_MARGIN = 20 * mm
_CONTENT_W = _PAGE_W - 2 * _MARGIN

REPORT_TYPES = ("technical", "executive", "retest", "attestation", "condensed")
_EYEBROWS = {
    "technical": "PENETRATION TEST REPORT",
    "executive": "EXECUTIVE SECURITY SUMMARY",
    "retest": "REMEDIATION RETEST REPORT",
    "attestation": "LETTER OF ATTESTATION",
    "condensed": "CONDENSED FINDINGS REPORT",
}
DEFAULT_SECTIONS = {
    "toc": True,
    "executive": True,
    "scope": True,
    "findings_table": True,
    "findings": True,
    "poc": True,
    "remediation": True,
    "compliance": True,
    "methodology": True,
    "signoff": True,
}

_INLINE_MD = MarkdownIt("commonmark", {"html": False, "linkify": False}).disable(
    ["autolink", "image", "link"]
)
_UNSAFE_TEXT_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ud800-\udfff\ufffe\uffff]")
_HEX_RE = re.compile(r"^#[0-9a-fA-F]{6}$")


def _normalize_text(value: Any) -> str:
    """Normalize characters that ReportLab cannot safely serialize."""
    text = str(value).replace("\r\n", "\n").replace("\r", "\n")
    return _UNSAFE_TEXT_RE.sub("\ufffd", text)


def _esc(value: Any) -> str:
    """Escape a value for reportlab's Paragraph markup."""
    return html.escape(_normalize_text(value)).replace("\n", "<br/>")


def _clip(value: Any, limit: int) -> str:
    return _normalize_text(value if value is not None else "").strip()[:limit]


# --- options ----------------------------------------------------------------


def normalize_options(raw: dict[str, Any] | None) -> dict[str, Any]:
    """Validate the UI's report options into a complete, safe options dict."""
    raw = raw if isinstance(raw, dict) else {}
    report_type = raw.get("reportType")
    accent = str(raw.get("accentColor") or "")
    sections = dict(DEFAULT_SECTIONS)
    if isinstance(raw.get("sections"), dict):
        sections.update({k: bool(v) for k, v in raw["sections"].items() if k in sections})
    prepared = [
        {
            "name": _clip(m.get("name"), 120),
            "email": _clip(m.get("email"), 200),
            "role": _clip(m.get("role"), 120),
        }
        for m in raw.get("preparedBy") or []
        if isinstance(m, dict) and _clip(m.get("name"), 120)
    ][:12]
    asset_names = {
        _clip(k, 500): _clip(v, 160)
        for k, v in (raw.get("assetNames") or {}).items()
        if _clip(k, 500) and _clip(v, 160)
    } if isinstance(raw.get("assetNames"), dict) else {}
    min_sev = raw.get("minSeverity")
    return {
        "report_type": report_type if report_type in REPORT_TYPES else "technical",
        "title": _clip(raw.get("title"), 160),
        "subtitle": _clip(raw.get("subtitle"), 240),
        "client_name": _clip(raw.get("clientName"), 160),
        "provider_name": _clip(raw.get("providerName"), 160),
        "prepared_by": prepared,
        "asset_names": asset_names,
        "logo": str(raw.get("logo") or "")[:1_500_000],
        "accent": colors.HexColor(accent) if _HEX_RE.match(accent) else colors.HexColor("#16a34a"),
        "classification": _clip(raw.get("classification"), 40) or "CONFIDENTIAL",
        "footer_note": _clip(raw.get("footerNote"), 300),
        "report_date": _clip(raw.get("reportDate"), 40),
        "version": _clip(raw.get("version"), 20) or "1.0",
        "sections": sections,
        "min_severity": min_sev if min_sev in _SEVERITY_RANK else "info",
        "include_resolved": raw.get("includeResolved", True) is not False,
        "statuses": {s: str(v) for s, v in (raw.get("statuses") or {}).items()}
        if isinstance(raw.get("statuses"), dict)
        else {},
        "sla": raw.get("sla") if isinstance(raw.get("sla"), dict) else {},
        "compare_history": raw.get("compareHistory") is True,
    }


def _logo_reader(data_url: str) -> ImageReader | None:
    if not data_url.startswith("data:image/") or ";base64," not in data_url:
        return None
    if data_url.startswith("data:image/svg"):
        return None
    try:
        reader = ImageReader(BytesIO(base64.b64decode(data_url.split(",", 1)[1])))
        reader.getSize()
    except Exception:  # noqa: BLE001 - any undecodable logo is simply skipped
        return None
    return reader


# --- time / severity helpers -------------------------------------------------


def _parse_time(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw:
        return None
    text = raw.strip().replace(" UTC", "Z").replace(" ", "T")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def _fmt_time(raw: Any) -> str:
    parsed = _parse_time(raw)
    return parsed.strftime("%Y-%m-%d %H:%M UTC") if parsed else "n/a"


def _fmt_date(raw: Any) -> str:
    parsed = _parse_time(raw)
    return parsed.strftime("%d %B %Y") if parsed else "n/a"


def _duration(start: Any, end: Any) -> str:
    start_dt = _parse_time(start)
    end_dt = _parse_time(end)
    if not start_dt or not end_dt:
        return "n/a"
    try:
        seconds = int((end_dt - start_dt).total_seconds())
    except (OverflowError, TypeError):
        return "n/a"
    if seconds < 0:
        return "n/a"
    hours, remainder = divmod(seconds, 3600)
    minutes, secs = divmod(remainder, 60)
    if hours:
        return f"{hours}h {minutes}m {secs}s"
    if minutes:
        return f"{minutes}m {secs}s"
    return f"{secs}s"


def _normalize_severity(value: Any) -> str:
    severity = str(value or "").lower().strip()
    if severity == "informational":
        return "info"
    return severity if severity in _SEVERITY_COLORS else "low"


def _risk_score(counts: dict[str, int]) -> int:
    weights = {"critical": 10.0, "high": 6.0, "medium": 3.0, "low": 1.0, "info": 0.2}
    weighted = sum(weights.get(sev, 0) * n for sev, n in counts.items())
    return round(100 * (1 - math.exp(-weighted / 18)))


def _risk_grade(score: int) -> tuple[str, str, colors.Color]:
    bands = (
        (10, "A", "Minimal", "#16a34a"),
        (30, "B", "Low", "#65a30d"),
        (55, "C", "Moderate", "#ca8a04"),
        (75, "D", "High", "#ea580c"),
        (100, "F", "Critical", "#dc2626"),
    )
    for limit, grade, label, color in bands:
        if score <= limit:
            return grade, label, colors.HexColor(color)
    return "F", "Critical", colors.HexColor("#dc2626")


# --- markdown ---------------------------------------------------------------


def _inline_md(text: str) -> str:
    """Render a safe subset of inline Markdown as ReportLab markup."""
    tokens = _INLINE_MD.parseInline(_normalize_text(text))[0].children or []
    return "".join(_inline_token_markup(token) for token in tokens)


def _inline_token_markup(token: Token) -> str:
    fixed_markup = {
        "strong_open": "<b>",
        "strong_close": "</b>",
        "em_open": "<i>",
        "em_close": "</i>",
        "hardbreak": "<br/>",
        "softbreak": " ",
    }.get(token.type)
    if fixed_markup is not None:
        return fixed_markup
    if token.type == "code_inline":
        return f'<font face="{_MONO}" color="#b31d28">{html.escape(token.content)}</font>'
    # Unsupported token content remains escaped so parser extensions cannot
    # expose ReportLab tags.
    return html.escape(token.content)


def _markdown_paragraph(text: str, style: ParagraphStyle) -> Paragraph:
    """Build a Markdown paragraph, falling back to escaped source text."""
    source = _normalize_text(text)
    try:
        return Paragraph(_inline_md(source), style)
    except ValueError:
        return Paragraph(_esc(source), style)


def _strip_leading_heading(md: str) -> str:
    """Drop a single leading markdown heading (each section adds its own title)."""
    lines = md.lstrip("\n").split("\n")
    if lines and re.match(r"^#{1,6}\s+", lines[0].strip()):
        return "\n".join(lines[1:]).lstrip("\n")
    return md


def _markdown_flowables(
    md: str, styles: dict[str, ParagraphStyle]
) -> list[Flowable]:
    """Render a markdown block (headings, lists, fenced code, prose) to flowables."""
    flow: list[Flowable] = []
    para: list[str] = []
    bullets: list[tuple[str, str]] = []

    def flush_para() -> None:
        if para:
            flow.append(_markdown_paragraph(" ".join(para), styles["body"]))
            para.clear()

    def flush_bullets() -> None:
        for marker, item in bullets:
            flow.append(_markdown_paragraph(f"{marker}\u00a0{item}", styles["bullet"]))
        bullets.clear()

    lines = md.replace("\r\n", "\n").split("\n")
    i = 0
    while i < len(lines):
        stripped = lines[i].strip()
        if stripped.startswith("```"):
            flush_para()
            flush_bullets()
            i += 1
            code: list[str] = []
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code.append(lines[i])
                i += 1
            i += 1  # closing fence
            flow.append(Paragraph(_esc("\n".join(code)) or "&nbsp;", styles["code"]))
            continue
        if not stripped:
            flush_para()
            flush_bullets()
            i += 1
            continue
        heading = re.match(r"^(#{1,6})\s+(.*)$", stripped)
        if heading:
            flush_para()
            flush_bullets()
            flow.append(_markdown_paragraph(heading.group(2), styles["md_heading"]))
            i += 1
            continue
        ordered = re.match(r"^(\d+)\.\s+(.*)$", stripped)
        unordered = re.match(r"^[-*+]\s+(.*)$", stripped)
        if ordered:
            flush_para()
            bullets.append((f"{ordered.group(1)}.", ordered.group(2)))
            i += 1
            continue
        if unordered:
            flush_para()
            bullets.append(("•", unordered.group(1)))
            i += 1
            continue
        flush_bullets()
        para.append(stripped)
        i += 1

    flush_para()
    flush_bullets()
    return flow


_FENCE_RE = re.compile(r"^```([^\n`]*)\n(.*?)\n?```$", re.DOTALL)


def _strip_code_fence(value: Any) -> Any:
    """Drop a wrapping markdown code fence so raw-code fields don't show the
    ``` ```lang ``` marker lines literally in the PDF."""
    if not isinstance(value, str):
        return value
    match = _FENCE_RE.match(value.strip())
    return match.group(2) if match else value


# --- styles -----------------------------------------------------------------


def _styles(accent: colors.Color) -> dict[str, ParagraphStyle]:
    def ps(name: str, **kw: Any) -> ParagraphStyle:
        base = {"fontName": _SANS, "fontSize": 10, "leading": 15, "textColor": _TEXT}
        base.update(kw)
        return ParagraphStyle(name, **base)

    return {
        "cover_eyebrow": ps("CoverEyebrow", fontName=_SANS_BOLD, fontSize=10, leading=14,
                            textColor=accent),
        "cover_title": ps("CoverTitle", fontName=_SANS_BOLD, fontSize=36, leading=41,
                          textColor=colors.white),
        "cover_sub": ps("CoverSub", fontSize=14, leading=19,
                        textColor=colors.HexColor("#cbd5e1")),
        "cover_label": ps("CoverLabel", fontName=_SANS_BOLD, fontSize=7.5, leading=10,
                          textColor=colors.HexColor("#94a3b8")),
        "cover_value": ps("CoverValue", fontSize=10, leading=13, textColor=colors.white),
        "cover_brand": ps("CoverBrand", fontName=_SANS_BOLD, fontSize=15, leading=18,
                          textColor=colors.white),
        "section_num": ps("SectionNum", fontName=_SANS_BOLD, fontSize=11, leading=14,
                          textColor=accent),
        "section": ps("Section", fontName=_SANS_BOLD, fontSize=21, leading=26,
                      textColor=_INK),
        "subsection": ps("Subsection", fontName=_SANS_BOLD, fontSize=12.5, leading=17,
                         textColor=_INK, spaceBefore=14, spaceAfter=6),
        "finding": ps("Finding", fontName=_SANS_BOLD, fontSize=14, leading=18, textColor=_INK),
        "finding_id": ps("FindingId", fontName=_SANS_BOLD, fontSize=8, leading=11,
                         textColor=_MUTED),
        "field_label": ps("FieldLabel", fontName=_SANS_BOLD, fontSize=8.5, leading=12,
                          textColor=accent, spaceBefore=12, spaceAfter=3),
        "body": ps("Body", spaceAfter=8),
        "lead": ps("Lead", fontSize=11.5, leading=17.5, textColor=_TEXT, spaceAfter=10),
        "small": ps("Small", fontSize=8.5, leading=12, textColor=_MUTED),
        "md_heading": ps("MdHeading", fontName=_SANS_BOLD, fontSize=11, leading=15,
                         textColor=_INK, spaceBefore=10, spaceAfter=4),
        "bullet": ps("Bullet", leftIndent=16, firstLineIndent=-11, spaceAfter=3),
        "meta_inline": ps("MetaInline", fontSize=9, leading=13, textColor=_MUTED, spaceBefore=4),
        "code": ps("Code", fontName=_MONO, fontSize=7.8, leading=10.5, textColor=_INK,
                   backColor=_CODE_BG, borderColor=_BORDER, borderWidth=0.5, borderPadding=8,
                   spaceBefore=12, spaceAfter=12),
        "cell": ps("Cell", fontSize=8.8, leading=12),
        "cell_bold": ps("CellBold", fontName=_SANS_BOLD, fontSize=8.8, leading=12),
        "cell_head": ps("CellHead", fontName=_SANS_BOLD, fontSize=7.5, leading=10,
                        textColor=_MUTED),
        "cell_right": ps("CellRight", fontSize=8.8, leading=12, alignment=TA_RIGHT),
        "kpi_value": ps("KpiValue", fontName=_SANS_BOLD, fontSize=24, leading=27,
                        textColor=_INK),
        "kpi_label": ps("KpiLabel", fontName=_SANS_BOLD, fontSize=7.5, leading=10,
                        textColor=_MUTED),
        "kpi_hint": ps("KpiHint", fontSize=8, leading=10, textColor=_FAINT),
        "count": ps("Count", fontName=_SANS_BOLD, fontSize=26, leading=28, alignment=TA_CENTER),
        "count_label": ps("CountLabel", fontName=_SANS_BOLD, fontSize=7.5, leading=10,
                          textColor=_MUTED, alignment=TA_CENTER, spaceBefore=3),
        "badge": ps("Badge", fontName=_SANS_BOLD, fontSize=7.5, leading=9,
                    textColor=colors.white, alignment=TA_CENTER),
        "chip": ps("Chip", fontName=_SANS_BOLD, fontSize=7.5, leading=9, textColor=_TEXT),
        "toc0": ps("TOC0", fontName=_SANS_BOLD, fontSize=11, leading=20, textColor=_INK),
        "toc1": ps("TOC1", fontSize=9.5, leading=15, leftIndent=16, textColor=_MUTED),
        "letter": ps("Letter", fontSize=10.5, leading=16.5, spaceAfter=10),
    }


# --- page chrome ------------------------------------------------------------


def _canvas_class(opts: dict[str, Any], title: str) -> type[pdfcanvas.Canvas]:
    accent = opts["accent"]
    left = _normalize_text(title)[:70]
    right = _normalize_text(opts["client_name"] or "")[:50]
    footer_left = _normalize_text(
        " · ".join(p for p in (opts["provider_name"], opts["classification"]) if p)
    )[:90]

    class _ReportCanvas(pdfcanvas.Canvas):  # type: ignore[misc]  # untyped base
        """Defers page output so every page after the cover gets 'Page X of Y'."""

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self._saved_states: list[dict[str, Any]] = []

        def showPage(self) -> None:  # noqa: N802 - reportlab API
            self._saved_states.append(dict(self.__dict__))
            self._startPage()

        def save(self) -> None:
            total = len(self._saved_states)
            for index, state in enumerate(self._saved_states):
                self.__dict__.update(state)
                if index > 0:
                    self._chrome(index + 1, total)
                super().showPage()
            super().save()

        def _chrome(self, page: int, total: int) -> None:
            self.saveState()
            self.setFillColor(accent)
            self.rect(0, _PAGE_H - 4, _PAGE_W, 4, fill=1, stroke=0)
            self.setFont(_SANS_BOLD, 7.5)
            self.setFillColor(_MUTED)
            self.drawString(_MARGIN, _PAGE_H - 13 * mm, left.upper())
            if right:
                self.drawRightString(_PAGE_W - _MARGIN, _PAGE_H - 13 * mm, right.upper())
            self.setStrokeColor(_BORDER)
            self.setLineWidth(0.5)
            self.line(_MARGIN, _PAGE_H - 15 * mm, _PAGE_W - _MARGIN, _PAGE_H - 15 * mm)
            self.line(_MARGIN, 15 * mm, _PAGE_W - _MARGIN, 15 * mm)
            self.setFont(_SANS, 7.5)
            self.setFillColor(_FAINT)
            self.drawString(_MARGIN, 10 * mm, footer_left)
            self.drawRightString(_PAGE_W - _MARGIN, 10 * mm, f"Page {page} of {total}")
            self.restoreState()

    return _ReportCanvas


def _draw_mark(c: pdfcanvas.Canvas, x: float, y: float, size: float, accent: colors.Color) -> None:
    c.setFillColor(accent)
    c.roundRect(x, y, size, size, size * 0.26, fill=1, stroke=0)
    c.setFillColor(colors.white)
    c.setFont(_SANS_BOLD, size * 0.58)
    c.drawCentredString(x + size / 2, y + size * 0.28, "S")


def _cover_painter(
    opts: dict[str, Any], styles: dict[str, ParagraphStyle], cover: dict[str, Any]
) -> Any:
    accent = opts["accent"]
    logo = _logo_reader(opts["logo"])

    def paint(c: pdfcanvas.Canvas, _doc: Any) -> None:
        c.saveState()
        c.setFillColor(_COVER_BG)
        c.rect(0, 0, _PAGE_W, _PAGE_H, fill=1, stroke=0)
        c.setFillColor(accent)
        for alpha, pts in (
            (0.22, [(_PAGE_W * 0.52, _PAGE_H), (_PAGE_W, _PAGE_H), (_PAGE_W, _PAGE_H * 0.46)]),
            (0.10, [(_PAGE_W * 0.30, _PAGE_H), (_PAGE_W * 0.62, _PAGE_H),
                    (_PAGE_W, _PAGE_H * 0.66), (_PAGE_W, _PAGE_H * 0.30)]),
            (0.06, [(0, 0), (_PAGE_W * 0.55, 0), (0, _PAGE_H * 0.22)]),
        ):
            c.setFillAlpha(alpha)
            path = c.beginPath()
            path.moveTo(*pts[0])
            for pt in pts[1:]:
                path.lineTo(*pt)
            path.close()
            c.drawPath(path, fill=1, stroke=0)
        c.setFillAlpha(0.35)
        c.setFillColor(colors.white)
        for gx in range(8):
            for gy in range(6):
                c.circle(_PAGE_W - 28 * mm - gx * 9, _PAGE_H - 70 * mm - gy * 9, 0.9, fill=1,
                         stroke=0)
        c.setFillAlpha(1)

        top = _PAGE_H - 22 * mm
        if logo is not None:
            iw, ih = logo.getSize()
            h = 34.0
            w = min(150.0, h * iw / max(ih, 1))
            c.setFillColor(colors.white)
            c.roundRect(_MARGIN - 6, top - h - 6, w + 12, h + 12, 6, fill=1, stroke=0)
            c.drawImage(logo, _MARGIN, top - h, w, h, mask="auto", preserveAspectRatio=True)
        else:
            _draw_mark(c, _MARGIN, top - 30, 30, accent)
            brand = Paragraph(_esc(opts["provider_name"] or "Stryx"), styles["cover_brand"])
            brand.wrapOn(c, 300, 30)
            brand.drawOn(c, _MARGIN + 40, top - 23)

        pill = _normalize_text(opts["classification"]).upper()
        c.setFont(_SANS_BOLD, 8)
        pw = c.stringWidth(pill, _SANS_BOLD, 8) + 22
        c.setStrokeColor(accent)
        c.setLineWidth(1)
        c.roundRect(_PAGE_W - _MARGIN - pw, top - 22, pw, 18, 9, fill=0, stroke=1)
        c.setFillColor(colors.white)
        c.drawCentredString(_PAGE_W - _MARGIN - pw / 2, top - 16, pill)

        width = _CONTENT_W - 30 * mm
        y = _PAGE_H * 0.60
        eyebrow = Paragraph(
            f'<font name="{_SANS_BOLD}">{_esc(cover["eyebrow"])}</font>', styles["cover_eyebrow"]
        )
        _, eh = eyebrow.wrapOn(c, width, 40)
        eyebrow.drawOn(c, _MARGIN, y)
        title = Paragraph(_esc(cover["title"]), styles["cover_title"])
        _, th = title.wrapOn(c, width, 300)
        y -= th + 10
        title.drawOn(c, _MARGIN, y)
        c.setFillColor(accent)
        c.rect(_MARGIN, y - 16, 56, 3.5, fill=1, stroke=0)
        if cover["subtitle"]:
            sub = Paragraph(_esc(cover["subtitle"]), styles["cover_sub"])
            _, sh = sub.wrapOn(c, width, 120)
            sub.drawOn(c, _MARGIN, y - 28 - sh)

        cells = cover["meta"]
        col_w = _CONTENT_W / 3
        base_y = 52 * mm
        c.setStrokeColor(colors.HexColor("#1e293b"))
        c.setLineWidth(0.7)
        c.line(_MARGIN, base_y + 44 * mm, _PAGE_W - _MARGIN, base_y + 44 * mm)
        for i, (label, value) in enumerate(cells[:6]):
            cx = _MARGIN + (i % 3) * col_w
            cy = base_y + (20 * mm if i < 3 else 0)
            lab = Paragraph(_esc(label.upper()), styles["cover_label"])
            lab.wrapOn(c, col_w - 10, 20)
            lab.drawOn(c, cx, cy + 12 * mm)
            val = Paragraph(_esc(value), styles["cover_value"])
            _, vh = val.wrapOn(c, col_w - 10, 40)
            val.drawOn(c, cx, cy + 12 * mm - vh - 3)
        note = _normalize_text(opts["footer_note"] or "Generated locally with Stryx")[:140]
        c.setFont(_SANS, 7.5)
        c.setFillColor(colors.HexColor("#64748b"))
        c.drawString(_MARGIN, 16 * mm, note)
        c.drawRightString(_PAGE_W - _MARGIN, 16 * mm, f"Version {opts['version']}")
        c.restoreState()

    return paint


# --- document + building blocks ---------------------------------------------


class _ReportDoc(BaseDocTemplate):  # type: ignore[misc]  # untyped base
    """Registers headings in the table of contents and the PDF outline."""

    def beforeDocument(self) -> None:  # noqa: N802 - reportlab API
        self._toc_seq = 0

    def afterFlowable(self, flowable: Flowable) -> None:  # noqa: N802 - reportlab API
        level = getattr(flowable, "toc_level", None)
        if level is None:
            return
        self._toc_seq += 1
        key = f"toc-{self._toc_seq}"
        text = flowable.toc_text
        self.canv.bookmarkPage(key)
        self.canv.addOutlineEntry(text, key, level=level, closed=level > 0)
        self.notify("TOCEntry", (level, html.escape(text), self.page, key))


def _plain(style: dict[str, Any], **kw: Any) -> TableStyle:
    base = [
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]
    return TableStyle(base + list(style.get("extra", [])) + list(kw.get("extra", [])))


class _Builder:
    """Accumulates flowables with numbered, TOC-registered section headings."""

    def __init__(self, styles: dict[str, ParagraphStyle], opts: dict[str, Any]) -> None:
        self.styles = styles
        self.opts = opts
        self.story: list[Flowable] = []
        self.number = 0

    def section(self, title: str, *, new_page: bool = True) -> None:
        self.number += 1
        if new_page and not (self.story and isinstance(self.story[-1], PageBreak)):
            self.story.append(PageBreak())
        num = Paragraph(f"{self.number:02d}", self.styles["section_num"])
        head = Table(
            [[num], [Paragraph(_esc(title), self.styles["section"])]],
            colWidths=[_CONTENT_W],
        )
        head.setStyle(
            _plain({}, extra=[("LINEBELOW", (0, 1), (-1, 1), 1, _BORDER),
                              ("BOTTOMPADDING", (0, 1), (-1, 1), 10)])
        )
        head.toc_level = 0
        head.toc_text = f"{self.number:02d}  {title}"
        self.story += [head, Spacer(1, 14)]

    def sub(self, title: str, *, toc: bool = False) -> None:
        para = Paragraph(_esc(title), self.styles["subsection"])
        if toc:
            para.toc_level = 1
            para.toc_text = title
        self.story.append(para)

    def add(self, *items: Flowable) -> None:
        self.story.extend(items)


def _badge(styles: dict[str, ParagraphStyle], severity: str, width: float = 58) -> Table:
    color = _SEVERITY_COLORS.get(severity, _MUTED)
    table = Table([[Paragraph(_esc(severity.upper()), styles["badge"])]], colWidths=[width])
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), color),
                ("ROUNDEDCORNERS", [4, 4, 4, 4]),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    table.hAlign = "LEFT"
    return table


def _chips(styles: dict[str, ParagraphStyle], labels: list[str]) -> Table | None:
    labels = [_clip(label, 60) for label in labels if label]
    if not labels:
        return None
    widths = [min(220.0, stringWidth(label, _SANS_BOLD, 7.5) + 14) for label in labels]
    rows: list[list[Any]] = [[]]
    row_widths: list[list[float]] = [[]]
    for label, w in zip(labels, widths, strict=True):
        if sum(row_widths[-1]) + w > _CONTENT_W - 20:
            rows.append([])
            row_widths.append([])
        rows[-1].append(Paragraph(_esc(label), styles["chip"]))
        row_widths[-1].append(w)
    tables = []
    for cells, ws in zip(rows, row_widths, strict=True):
        t = Table([cells], colWidths=ws)
        cmds = [
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 2),
        ]
        cmds += [("BACKGROUND", (i, 0), (i, 0), _CODE_BG) for i in range(len(cells))]
        cmds += [("LINEAFTER", (i, 0), (i, 0), 3, colors.white) for i in range(len(cells))]
        t.setStyle(TableStyle(cmds))
        t.hAlign = "LEFT"
        tables.append([t])
    outer = Table(tables, colWidths=[_CONTENT_W])
    outer.setStyle(_plain({}, extra=[("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))
    return outer


def _kpi_row(styles: dict[str, ParagraphStyle], tiles: list[tuple[str, str, str, Any]]) -> Table:
    cells = []
    for label, value, hint, color in tiles:
        value_style = ParagraphStyle("KpiV", parent=styles["kpi_value"], textColor=color or _INK)
        cells.append(
            [
                Paragraph(_esc(label.upper()), styles["kpi_label"]),
                Spacer(1, 4),
                Paragraph(_esc(value), value_style),
                Paragraph(_esc(hint), styles["kpi_hint"]),
            ]
        )
    gap = 8
    w = (_CONTENT_W - gap * (len(tiles) - 1)) / len(tiles)
    row: list[Any] = []
    widths: list[float] = []
    for i, cell in enumerate(cells):
        if i:
            row.append("")
            widths.append(gap)
        row.append(cell)
        widths.append(w)
    table = Table([row], colWidths=widths)
    cmds: list[Any] = [("VALIGN", (0, 0), (-1, -1), "TOP")]
    for i in range(0, len(row), 2):
        cmds += [
            ("BACKGROUND", (i, 0), (i, 0), _LIGHT_BG),
            ("BOX", (i, 0), (i, 0), 0.5, _BORDER),
            ("LINEABOVE", (i, 0), (i, 0), 2.5, tiles[i // 2][3] or _INK),
            ("TOPPADDING", (i, 0), (i, 0), 10),
            ("BOTTOMPADDING", (i, 0), (i, 0), 10),
            ("LEFTPADDING", (i, 0), (i, 0), 10),
        ]
    table.setStyle(TableStyle(cmds))
    return table


def _gauge(score: int) -> Drawing:
    d = Drawing(220, 128)
    cx, cy, r = 110, 26, 92
    bands = ((0, 10, "#16a34a"), (10, 30, "#65a30d"), (30, 55, "#ca8a04"),
             (55, 75, "#ea580c"), (75, 100, "#dc2626"))
    for lo, hi, col in bands:
        active = score >= lo
        d.add(Wedge(cx, cy, r, 180 - hi * 1.8, 180 - lo * 1.8, radius1=r - 16,
                    fillColor=colors.HexColor(col) if active else colors.HexColor("#e2e8f0"),
                    strokeColor=colors.white, strokeWidth=2))
    angle = math.radians(180 - max(0, min(score, 100)) * 1.8)
    mx, my = cx + (r - 8) * math.cos(angle), cy + (r - 8) * math.sin(angle)
    d.add(Circle(mx, my, 7, fillColor=colors.white, strokeColor=_INK, strokeWidth=2))
    grade, label, color = _risk_grade(score)
    d.add(String(cx, cy + 22, str(score), fontName=_SANS_BOLD, fontSize=34, fillColor=_INK,
                 textAnchor="middle"))
    d.add(String(cx, cy + 6, f"{label.upper()} RISK  ·  GRADE {grade}", fontName=_SANS_BOLD,
                 fontSize=7.5, fillColor=color, textAnchor="middle"))
    d.add(String(cx - r + 8, cy - 14, "0", fontName=_SANS, fontSize=7, fillColor=_FAINT,
                 textAnchor="middle"))
    d.add(String(cx + r - 8, cy - 14, "100", fontName=_SANS, fontSize=7, fillColor=_FAINT,
                 textAnchor="middle"))
    return d


def _donut(counts: dict[str, int]) -> Drawing:
    d = Drawing(240, 128)
    cx, cy, r = 62, 64, 56
    total = sum(counts.values())
    if total == 0:
        d.add(Wedge(cx, cy, r, 0, 359.99, radius1=r - 18, fillColor=_BORDER, strokeColor=None))
    else:
        start = 90.0
        for sev in (*_SEVERITY_ORDER, "info"):
            n = counts.get(sev, 0)
            if not n:
                continue
            sweep = 360.0 * n / total
            d.add(Wedge(cx, cy, r, start - sweep, start, radius1=r - 18,
                        fillColor=_SEVERITY_COLORS[sev], strokeColor=colors.white,
                        strokeWidth=1.5))
            start -= sweep
    d.add(String(cx, cy - 2, str(total), fontName=_SANS_BOLD, fontSize=24, fillColor=_INK,
                 textAnchor="middle"))
    d.add(String(cx, cy - 15, "FINDINGS", fontName=_SANS_BOLD, fontSize=6.5, fillColor=_MUTED,
                 textAnchor="middle"))
    y = cy + 36
    for sev in (*_SEVERITY_ORDER, "info"):
        d.add(Rect(140, y, 9, 9, rx=2, ry=2, fillColor=_SEVERITY_COLORS[sev], strokeColor=None))
        d.add(String(156, y + 1.5, sev.title(), fontName=_SANS, fontSize=9, fillColor=_TEXT))
        d.add(String(232, y + 1.5, str(counts.get(sev, 0)), fontName=_SANS_BOLD, fontSize=9,
                     fillColor=_INK, textAnchor="end"))
        y -= 17
    return d


def _bars(rows: list[tuple[str, int]], accent: colors.Color) -> Drawing:
    height = 20 * len(rows) + 6
    d = Drawing(_CONTENT_W, height)
    top = max((n for _, n in rows), default=1) or 1
    label_w, bar_w = 230, _CONTENT_W - 270
    y = height - 18
    for label, n in rows:
        d.add(String(0, y + 4, _normalize_text(label)[:48], fontName=_SANS, fontSize=8.5,
                     fillColor=_TEXT))
        d.add(Rect(label_w, y + 1, bar_w, 11, rx=3, ry=3, fillColor=_CODE_BG, strokeColor=None))
        d.add(Rect(label_w, y + 1, max(4, bar_w * n / top), 11, rx=3, ry=3, fillColor=accent,
                   strokeColor=None))
        d.add(String(_CONTENT_W, y + 4, str(n), fontName=_SANS_BOLD, fontSize=8.5,
                     fillColor=_INK, textAnchor="end"))
        y -= 20
    return d


def _data_table(
    styles: dict[str, ParagraphStyle], head: list[str], rows: list[list[Any]], widths: list[float]
) -> Table:
    data = [[Paragraph(_esc(h.upper()), styles["cell_head"]) for h in head]]
    for row in rows:
        data.append(
            [c if isinstance(c, Flowable) else Paragraph(_esc(c), styles["cell"]) for c in row]
        )
    table = Table(data, colWidths=widths, repeatRows=1)
    cmds: list[Any] = [
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LINEBELOW", (0, 0), (-1, 0), 1, _INK),
        ("LINEBELOW", (0, 1), (-1, -1), 0.4, _BORDER),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
    ]
    cmds += [("BACKGROUND", (0, i), (-1, i), _LIGHT_BG) for i in range(2, len(data), 2)]
    table.setStyle(TableStyle(cmds))
    return table


def _kv_table(styles: dict[str, ParagraphStyle], rows: list[tuple[str, Any]]) -> Table:
    data = [
        [Paragraph(_esc(k.upper()), styles["cell_head"]), Paragraph(_esc(v), styles["cell"])]
        for k, v in rows
        if v not in (None, "")
    ] or [[Paragraph("&nbsp;", styles["cell"]), Paragraph("&nbsp;", styles["cell"])]]
    table = Table(data, colWidths=[42 * mm, _CONTENT_W - 42 * mm])
    table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LINEBELOW", (0, 0), (-1, -2), 0.4, _BORDER),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ]
        )
    )
    return table


# --- content ----------------------------------------------------------------

_RESOLVED = {"fixed", "ignored", "accepted_risk"}
_STATUS_LABELS = {
    "open": "Open",
    "in_progress": "In progress",
    "snoozed": "Snoozed",
    "fixed": "Fixed",
    "ignored": "Ignored",
    "accepted_risk": "Risk accepted",
}


def _findings(run_dir: Path, opts: dict[str, Any]) -> list[dict[str, Any]]:
    from stryx.interface.viewer.insights import enriched_findings

    settings = {"assetNames": opts["asset_names"], "sla": opts["sla"]}
    items = enriched_findings(run_dir, settings)
    for item in items:
        override = opts["statuses"].get(item["id"])
        if override in _STATUS_LABELS:
            item["triage"]["status"] = override
    limit = _SEVERITY_RANK[opts["min_severity"]]
    items = [f for f in items if _SEVERITY_RANK.get(f["severity"], 3) <= limit]
    if not opts["include_resolved"]:
        items = [f for f in items if f["triage"].get("status") not in _RESOLVED]

    def cvss(f: dict[str, Any]) -> float:
        try:
            return float(f.get("cvss") or 0)
        except (TypeError, ValueError):
            return 0.0

    items.sort(key=lambda f: (_SEVERITY_RANK.get(f["severity"], 3), -cvss(f)))
    for n, item in enumerate(items, 1):
        item["ref"] = f"F-{n:02d}"
    return items


def _all_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = dict.fromkeys((*_SEVERITY_ORDER, "info"), 0)
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return counts


def _targets(record: dict[str, Any]) -> list[str]:
    return [
        str(t.get("original"))
        for t in record.get("targets_info") or []
        if isinstance(t, dict) and t.get("original")
    ] or ([primary_target(record)] if primary_target(record) else [])


def _scope_label(record: dict[str, Any], opts: dict[str, Any]) -> str:
    targets = _targets(record)
    if not targets:
        return "n/a"
    names = [opts["asset_names"].get(t) or t for t in targets]
    return names[0] if len(names) == 1 else f"{names[0]} +{len(names) - 1} more"


def _executive(b: _Builder, record: dict[str, Any], findings: list[dict[str, Any]]) -> None:
    s, opts = b.styles, b.opts
    counts = _all_counts(findings)
    open_counts = _all_counts([f for f in findings if f["triage"].get("status") not in _RESOLVED])
    score = _risk_score(open_counts)
    grade, label, gcolor = _risk_grade(score)
    targets = _targets(record)
    b.section("Executive Summary", new_page=True)
    who = opts["provider_name"] or "Stryx"
    client = f"{opts['client_name']}'s " if opts["client_name"] else "the "
    scope = f"{len(targets)} asset{'s' if len(targets) != 1 else ''}"
    window = f"{_fmt_date(record.get('start_time'))} and {_fmt_date(record.get('end_time'))}"
    crit_high = counts["critical"] + counts["high"]
    b.add(
        Paragraph(
            f"{_esc(who)} conducted a {_esc(record.get('scan_mode') or 'standard')} security "
            f"assessment of {_esc(client)}{scope} between {_esc(window)}. The assessment "
            f"identified <b>{len(findings)}</b> finding{'s' if len(findings) != 1 else ''}, "
            f"including <b>{counts['critical']}</b> critical and <b>{counts['high']}</b> high "
            f"severity issues. The current risk posture is rated "
            f'<font color="#{gcolor.hexval()[2:]}"><b>{label}</b></font> '
            f"(grade {grade}).",
            s["lead"],
        ),
        Spacer(1, 6),
        _kpi_row(
            s,
            [
                ("Risk score", f"{score}/100", f"Grade {grade} · {label}", gcolor),
                ("Findings", str(len(findings)), f"{sum(open_counts.values())} open", None),
                ("Critical + High", str(crit_high), "Prioritize first",
                 _SEVERITY_COLORS["critical"] if crit_high else None),
                ("Assets in scope", str(len(targets)),
                 _duration(record.get("start_time"), record.get("end_time")), opts["accent"]),
            ],
        ),
        Spacer(1, 14),
    )
    charts = Table([[_gauge(score), _donut(counts)]], colWidths=[_CONTENT_W / 2, _CONTENT_W / 2])
    charts.setStyle(
        TableStyle([("BOX", (0, 0), (-1, -1), 0.5, _BORDER),
                    ("LINEAFTER", (0, 0), (0, 0), 0.5, _BORDER),
                    ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("TOPPADDING", (0, 0), (-1, -1), 12),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 10)])
    )
    b.add(charts, Spacer(1, 6))
    results = record.get("scan_results") if isinstance(record.get("scan_results"), dict) else {}
    summary = results.get("executive_summary")
    if isinstance(summary, str) and summary.strip():
        b.sub("Assessment overview")
        b.add(*_markdown_flowables(_strip_leading_heading(summary), s))
    top = [f for f in findings if f["severity"] in {"critical", "high", "medium"}][:6]
    if top:
        b.add(CondPageBreak(60 * mm))
        b.sub("Key risks")
        b.add(
            _data_table(
                s,
                ["Ref", "Severity", "Finding", "Asset"],
                [[f["ref"], _badge(s, f["severity"]), f.get("title") or "Untitled", f["asset"]]
                 for f in top],
                [16 * mm, 24 * mm, _CONTENT_W - 100 * mm, 60 * mm],
            )
        )
    owasp: dict[str, int] = {}
    for f in findings:
        comp = f.get("compliance") or {}
        if comp:
            key = f"{comp['owasp']}  {comp['owasp_name']}"
            owasp[key] = owasp.get(key, 0) + 1
    if owasp:
        b.add(CondPageBreak(50 * mm))
        b.sub("Findings by OWASP Top 10 (2021) category")
        b.add(_bars(sorted(owasp.items(), key=lambda kv: -kv[1])[:10], opts["accent"]))
    recs = results.get("recommendations")
    b.add(CondPageBreak(40 * mm))
    b.sub("Strategic recommendations")
    if isinstance(recs, str) and recs.strip():
        b.add(*_markdown_flowables(_strip_leading_heading(recs), s))
    elif top:
        b.add(*[_markdown_paragraph(f"•\u00a0Remediate **{f['ref']}**: {f.get('title')}",
                                    s["bullet"]) for f in top[:5]])
    else:
        b.add(Paragraph("No material risks were identified that require strategic action.",
                        s["body"]))


def _scope(b: _Builder, record: dict[str, Any], findings: list[dict[str, Any]]) -> None:
    s, opts = b.styles, b.opts
    b.section("Scope & Engagement")
    rows = []
    for target in _targets(record):
        mine = [f for f in findings if (f.get("target") or target) == target]
        kind = "Web application" if target.startswith(("http://", "https://")) else (
            "Repository" if "github.com" in target or target.endswith(".git") else "Asset")
        rows.append([opts["asset_names"].get(target) or "-", target, kind, str(len(mine))])
    if rows:
        b.sub("Assets in scope")
        b.add(_data_table(s, ["Asset name", "Target", "Type", "Findings"], rows,
                          [44 * mm, _CONTENT_W - 104 * mm, 36 * mm, 24 * mm]))
    b.sub("Engagement details")
    b.add(
        _kv_table(
            s,
            [
                ("Assessment", b.opts["title"] or record.get("run_name")),
                ("Client", opts["client_name"]),
                ("Testing provider", opts["provider_name"]),
                ("Run identifier", record.get("run_name")),
                ("Scan mode", record.get("scan_mode")),
                ("Status", record.get("status")),
                ("Started", _fmt_time(record.get("start_time"))),
                ("Completed", _fmt_time(record.get("end_time"))),
                ("Duration", _duration(record.get("start_time"), record.get("end_time"))),
                ("Approach", "Autonomous AI-driven penetration testing with validated "
                             "proof-of-concept exploitation (Stryx)"),
            ],
        )
    )
    results = record.get("scan_results") if isinstance(record.get("scan_results"), dict) else {}
    if opts["sections"]["methodology"]:
        for label, key in (("Methodology", "methodology"),
                           ("Technical analysis", "technical_analysis")):
            value = results.get(key)
            if isinstance(value, str) and value.strip():
                b.sub(label)
                b.add(*_markdown_flowables(_strip_leading_heading(value), s))
    b.add(CondPageBreak(62 * mm))
    b.sub("Severity rating scale")
    scale = [
        ("critical", "Direct, reliable compromise of data or systems. Fix immediately."),
        ("high", "Significant impact with limited preconditions. Fix urgently."),
        ("medium", "Meaningful impact that needs specific conditions. Plan a fix."),
        ("low", "Limited impact or defense-in-depth gap. Fix as capacity allows."),
        ("info", "Observation without direct security impact."),
    ]
    b.add(_data_table(s, ["Severity", "Definition"],
                      [[_badge(s, sev), text] for sev, text in scale],
                      [28 * mm, _CONTENT_W - 28 * mm]))


def _findings_table(b: _Builder, findings: list[dict[str, Any]]) -> None:
    s = b.styles
    b.section("Findings Overview")
    if not findings:
        b.add(Paragraph("No findings matched the selected report filters.", s["body"]))
        return
    rows = [
        [f["ref"], _badge(s, f["severity"]), f.get("title") or "Untitled", f["asset"],
         str(f.get("cvss") if f.get("cvss") is not None else "-"),
         _STATUS_LABELS.get(f["triage"].get("status"), "Open")]
        for f in findings
    ]
    b.add(_data_table(s, ["Ref", "Severity", "Title", "Asset", "CVSS", "Status"], rows,
                      [14 * mm, 22 * mm, _CONTENT_W - 120 * mm, 46 * mm, 14 * mm, 24 * mm]))


def _field(s: dict[str, ParagraphStyle], label: str, value: Any, *, code: bool = False) -> list[Flowable]:
    if value is None or (isinstance(value, str) and not value.strip()):
        return []
    flow: list[Flowable] = [Paragraph(_esc(label.upper()), s["field_label"])]
    if code:
        flow.append(Paragraph(_esc(value), s["code"]))
    else:
        flow.extend(_markdown_flowables(str(value), s))
    return flow


def _finding_detail(b: _Builder, f: dict[str, Any]) -> None:
    s, opts = b.styles, b.opts
    sev = f["severity"]
    color = _SEVERITY_COLORS.get(sev, _MUTED)
    title = Paragraph(_esc(f.get("title") or "Untitled finding"), s["finding"])
    comp = f.get("compliance") or {}
    chips = _chips(
        s,
        [
            f"CVSS {f['cvss']}" if f.get("cvss") is not None else "",
            str(f.get("cwe") or ""),
            str(f.get("cve") or ""),
            f"OWASP {comp['owasp']}" if comp else "",
            f"Fix effort: {f['fix_effort']}" if f.get("fix_effort") else "",
            f"Confidence: {f['confidence']}" if f.get("confidence") else "",
        ],
    )
    inner: list[Any] = [
        [Paragraph(_esc(f"{f['ref']}  ·  {sev.upper()}"), s["finding_id"])],
        [title],
        [Spacer(1, 4)],
        [_badge(s, sev)],
    ]
    if chips is not None:
        inner += [[Spacer(1, 4)], [chips]]
    card_inner = Table(inner, colWidths=[_CONTENT_W - 18])
    card_inner.setStyle(_plain({}))
    card = Table([["", card_inner]], colWidths=[5, _CONTENT_W - 5])
    card.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, 0), color),
                ("BACKGROUND", (1, 0), (1, 0), _LIGHT_BG),
                ("LEFTPADDING", (1, 0), (1, 0), 12),
                ("TOPPADDING", (1, 0), (1, 0), 10),
                ("BOTTOMPADDING", (1, 0), (1, 0), 10),
                ("LEFTPADDING", (0, 0), (0, 0), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
            ]
        )
    )
    card.toc_level = 1
    card.toc_text = f"{f['ref']}  {_normalize_text(f.get('title') or 'Untitled')[:80]}"
    meta = _kv_table(
        s,
        [
            ("Asset", f["asset"]),
            ("Endpoint", " ".join(p for p in (str(f.get("method") or ""),
                                              str(f.get("endpoint") or "")) if p)),
            ("Status", _STATUS_LABELS.get(f["triage"].get("status"), "Open")),
            ("Remediation due", f.get("sla_due")),
            ("Owner", f["triage"].get("assignee")),
            ("Compliance", ", ".join(f"{k} {v}" for k, v in (comp.get("controls") or {}).items())),
        ],
    )
    b.add(CondPageBreak(70 * mm), KeepTogether([card, Spacer(1, 8), meta]))
    b.add(*_field(s, "Description", f.get("description")))
    b.add(*_field(s, "Business impact", f.get("impact")))
    b.add(*_field(s, "Technical analysis", f.get("technical_analysis")))
    if opts["sections"]["poc"]:
        b.add(*_field(s, "Proof of concept", f.get("poc_description")))
        b.add(*_field(s, "PoC script", _strip_code_fence(f.get("poc_script_code")), code=True))
        b.add(*_field(s, "Evidence", f.get("evidence"), code=True))
    if opts["sections"]["remediation"]:
        remediation = f.get("remediation_steps")
        if isinstance(remediation, list):
            remediation = "\n".join(f"- {step}" for step in remediation)
        b.add(*_field(s, "Remediation", remediation))
        for loc in (f.get("code_locations") or [])[:5]:
            if isinstance(loc, dict) and loc.get("file"):
                where = f"{loc.get('file')}:{loc.get('start_line') or ''}"
                b.add(*_field(s, f"Code location {where}", loc.get("snippet") or loc.get("fix_after"),
                              code=True))
    notes = f["triage"].get("notes") or []
    if notes:
        b.add(*_field(s, "Analyst notes", "\n".join(f"- {n.get('text')}" for n in notes[-5:])))
    b.add(Spacer(1, 20))


def _retest(b: _Builder, findings: list[dict[str, Any]], baseline: list[dict[str, Any]],
            baseline_name: str) -> None:
    s = b.styles
    b.section("Retest Results")
    current = {f["fingerprint"]: f for f in findings}
    before = {f["fingerprint"]: f for f in baseline}
    fixed = [f for fp, f in before.items() if fp not in current]
    persisting = [f for fp, f in current.items() if fp in before]
    new = [f for fp, f in current.items() if fp not in before]
    b.add(
        Paragraph(
            f"Findings from the baseline assessment <b>{_esc(baseline_name)}</b> were retested. "
            f"<b>{len(fixed)}</b> of {len(before)} original findings are remediated "
            f"({round(100 * len(fixed) / len(before)) if before else 100}% closure rate).",
            s["lead"],
        ),
        _kpi_row(s, [
            ("Remediated", str(len(fixed)), "No longer reproducible", colors.HexColor("#16a34a")),
            ("Persisting", str(len(persisting)), "Still exploitable", _SEVERITY_COLORS["high"]),
            ("New", str(len(new)), "Introduced since baseline", _SEVERITY_COLORS["critical"]),
        ]),
        Spacer(1, 12),
    )
    rows = (
        [[_badge(s, f["severity"]), f.get("title") or "Untitled", f["asset"], "Remediated"]
         for f in fixed]
        + [[_badge(s, f["severity"]), f.get("title") or "Untitled", f["asset"], "Persisting"]
           for f in persisting]
        + [[_badge(s, f["severity"]), f.get("title") or "Untitled", f["asset"], "New"]
           for f in new]
    )
    if rows:
        b.add(_data_table(s, ["Severity", "Finding", "Asset", "Retest status"], rows,
                          [24 * mm, _CONTENT_W - 106 * mm, 52 * mm, 30 * mm]))


_TRACK_LABELS = {
    "persisting": "Persisting",
    "regressed": "Re-opened",
    "unverified": "Not retested",
    "fixed": "Remediated",
    "new": "New",
}
_CELL_MARKS = {"found": "x", "fixed": "ok", "unchecked": "-"}


def _condensed(b: _Builder, data: dict[str, Any]) -> None:
    s = b.styles
    tracks = [t for t in data["tracks"] if t["was_previous"]]
    fixed = [t for t in tracks if t["status"] == "fixed"]
    remaining = [t for t in tracks if t["status"] != "fixed"]
    summary = data["summary"]
    labels = [f"S{i + 1}" for i in range(len(data["order"]))]
    green = colors.HexColor("#16a34a")

    def title(t: dict[str, Any]) -> Paragraph:
        return Paragraph(_esc(t.get("title") or "Untitled"), s["cell"])

    b.section("Previous Findings")
    b.add(
        _kpi_row(s, [
            ("Previously found", str(summary["previous"]), "Seen in earlier scans", _SEVERITY_COLORS["medium"]),
            ("Fixed", str(summary["fixed"]), f"{summary['closure_rate']}% verified closure", green),
            ("Remaining", str(summary["remaining"]),
             f"{summary['unverified']} not retested yet", _SEVERITY_COLORS["high"]),
        ]),
        Spacer(1, 10),
    )
    runs = [
        [label, _esc(r["run"]), "Retest" if r.get("kind") == "retest" else "Scan",
         _fmt_date(r["start_time"]), str(r["total"])]
        for label, r in zip(labels, data["runs"], strict=True)
    ]
    b.add(_data_table(s, ["", "Scan", "Type", "Date", "Findings"], runs,
                      [12 * mm, _CONTENT_W - 80 * mm, 18 * mm, 30 * mm, 20 * mm]), Spacer(1, 10))
    if not tracks:
        b.add(Paragraph("No findings were reported in the earlier scans.", s["body"]))
    else:
        mark_w = 8 * mm
        rows = [
            [_badge(s, t["severity"]), title(t), *[_CELL_MARKS[c] for c in t["cells"]],
             _TRACK_LABELS[t["status"]]]
            for t in tracks
        ]
        b.add(_data_table(
            s, ["Severity", "Finding", *labels, "Now"], rows,
            [24 * mm, _CONTENT_W - 24 * mm - 26 * mm - mark_w * len(labels), *[mark_w] * len(labels), 26 * mm],
        ))
        b.add(Spacer(1, 4), Paragraph(
            "x = found, ok = retested and no longer reproducible, - = not retested in that scan. "
            "A finding is only marked remediated after a scan explicitly retested it.",
            s["meta_inline"]))
    ai = data["ai"]
    if ai["requested"]:
        note = f"Matches validated by AI ({ai['ai_matches']} linked, {ai['ai_rejections']} rejected"
        if ai["fallbacks"]:
            note += f", {ai['fallbacks']} fell back to similarity matching"
        b.add(Spacer(1, 6), Paragraph(note + ").", s["meta_inline"]))

    b.section("Fixed")
    if fixed:
        rows = [[_badge(s, t["severity"]), title(t), t["first_seen"], t.get("fixed_in") or "-", "Remediated"]
                for t in fixed]
        b.add(_data_table(s, ["Severity", "Finding", "First seen", "Verified in", "Status"], rows,
                          [24 * mm, _CONTENT_W - 102 * mm, 28 * mm, 28 * mm, 22 * mm]))
    else:
        b.add(Paragraph("None of the earlier findings has been verified as fixed yet.", s["body"]))

    b.section("Remaining")
    if remaining:
        rows = [[_badge(s, t["severity"]), title(t), t["first_seen"], str(t["times_seen"]),
                 _TRACK_LABELS[t["status"]]] for t in remaining]
        b.add(_data_table(s, ["Severity", "Finding", "First seen", "Seen", "Status"], rows,
                          [24 * mm, _CONTENT_W - 96 * mm, 28 * mm, 14 * mm, 30 * mm]))
    else:
        b.add(Paragraph("Every earlier finding has been verified as fixed.", s["body"]))


def _condensed_single(b: _Builder, findings: list[dict[str, Any]]) -> None:
    s = b.styles
    fixed = [f for f in findings if f["triage"].get("status") == "fixed"]
    accepted = [f for f in findings if f["triage"].get("status") in {"ignored", "accepted_risk"}]
    remaining = [f for f in findings if f["triage"].get("status") not in _RESOLVED]

    def title(f: dict[str, Any]) -> Paragraph:
        return Paragraph(_esc(f.get("title") or "Untitled"), s["cell"])

    b.section("Findings")
    b.add(
        _kpi_row(s, [
            ("Findings", str(len(findings)), "Reported in this scan", _SEVERITY_COLORS["medium"]),
            ("Fixed", str(len(fixed)), "Marked fixed in triage", colors.HexColor("#16a34a")),
            ("Remaining", str(len(remaining)), "Still open", _SEVERITY_COLORS["high"]),
        ]),
        Spacer(1, 10),
    )
    if findings:
        rows = [[_badge(s, f["severity"]), title(f), f["asset"],
                 _STATUS_LABELS.get(f["triage"].get("status"), "Open")] for f in findings]
        b.add(_data_table(s, ["Severity", "Finding", "Asset", "Status"], rows,
                          [24 * mm, _CONTENT_W - 106 * mm, 52 * mm, 30 * mm]))
    else:
        b.add(Paragraph("No findings were reported in this scan.", s["body"]))

    b.section("Fixed")
    if fixed:
        rows = [[_badge(s, f["severity"]), title(f), f["asset"]] for f in fixed]
        b.add(_data_table(s, ["Severity", "Finding", "Asset"], rows,
                          [24 * mm, _CONTENT_W - 76 * mm, 52 * mm]))
    else:
        b.add(Paragraph("No findings have been marked fixed.", s["body"]))
    if accepted:
        b.add(Spacer(1, 8), Paragraph(
            "Also closed without a fix: " + ", ".join(
                f"{_esc(f.get('title') or 'Untitled')} ({_STATUS_LABELS[f['triage']['status']]})" for f in accepted),
            s["meta_inline"]))

    b.section("Remaining")
    if remaining:
        rows = [[_badge(s, f["severity"]), title(f), f["asset"]] for f in remaining]
        b.add(_data_table(s, ["Severity", "Finding", "Asset"], rows,
                          [24 * mm, _CONTENT_W - 76 * mm, 52 * mm]))
    else:
        b.add(Paragraph("No open findings remain.", s["body"]))


def _compliance(b: _Builder, findings: list[dict[str, Any]]) -> None:
    s = b.styles
    grouped: dict[str, list[dict[str, Any]]] = {}
    for f in findings:
        comp = f.get("compliance") or {}
        if comp:
            grouped.setdefault(comp["owasp"], []).append(f)
    b.section("Compliance Mapping")
    b.add(Paragraph(
        "Findings are mapped from their CWE classification to the OWASP Top 10 (2021) and "
        "the related controls of common frameworks. Mapping is indicative and should be "
        "confirmed by your compliance team.", s["body"]))
    if not grouped:
        b.add(Paragraph("No findings could be mapped to a framework category.", s["body"]))
        return
    rows = []
    for code in sorted(grouped):
        items = grouped[code]
        controls = items[0]["compliance"]["controls"]
        rows.append([
            Paragraph(f"<b>{_esc(code)}</b><br/>{_esc(items[0]['compliance']['owasp_name'])}",
                      s["cell"]),
            ", ".join(f["ref"] for f in items),
            controls.get("PCI DSS 4.0", ""), controls.get("SOC 2", ""),
            controls.get("ISO 27001", ""), controls.get("NIST 800-53", ""),
        ])
    b.add(_data_table(s, ["OWASP 2021", "Findings", "PCI DSS 4.0", "SOC 2", "ISO 27001",
                          "NIST 800-53"], rows,
                      [46 * mm, 26 * mm] + [(_CONTENT_W - 72 * mm) / 4] * 4))


def _signatures(b: _Builder) -> None:
    s, people = b.styles, b.opts["prepared_by"]
    if not people:
        return
    cells = []
    for p in people:
        cells.append([
            Spacer(1, 26),
            Table([[""]], colWidths=[70 * mm], style=[("LINEABOVE", (0, 0), (-1, -1), 0.8, _INK)]),
            Paragraph(f"<b>{_esc(p['name'])}</b>", s["cell"]),
            Paragraph(_esc(" · ".join(x for x in (p["role"], p["email"]) if x)), s["small"]),
        ])
    rows = [cells[i:i + 2] for i in range(0, len(cells), 2)]
    if len(rows[-1]) == 1:
        rows[-1].append("")
    table = Table(rows, colWidths=[_CONTENT_W / 2] * 2)
    table.setStyle(_plain({}, extra=[("VALIGN", (0, 0), (-1, -1), "TOP"),
                                     ("BOTTOMPADDING", (0, 0), (-1, -1), 14)]))
    b.add(KeepTogether([table]))


def _attestation(b: _Builder, record: dict[str, Any], findings: list[dict[str, Any]]) -> None:
    s, opts = b.styles, b.opts
    counts = _all_counts(findings)
    open_counts = _all_counts([f for f in findings if f["triage"].get("status") not in _RESOLVED])
    date = opts["report_date"] or datetime.now(UTC).strftime("%d %B %Y")
    b.section("Letter of Attestation")
    provider = opts["provider_name"] or "The assessment team"
    client = opts["client_name"] or "the organization"
    assets = ", ".join(opts["asset_names"].get(t) or t for t in _targets(record)) or "the agreed scope"
    for text in (
        f"<b>Date:</b> {_esc(date)}",
        "To whom it may concern,",
        f"{_esc(provider)} performed a security assessment of {_esc(client)} covering "
        f"<b>{_esc(assets)}</b> between {_esc(_fmt_date(record.get('start_time')))} and "
        f"{_esc(_fmt_date(record.get('end_time')))}. Testing combined automated discovery with "
        "AI-driven manual-style exploitation, and every reported issue was validated with a "
        "proof of concept.",
        f"The assessment identified {len(findings)} finding(s). At the time of this letter "
        f"{sum(open_counts.values())} remain open. The table below summarizes the results by "
        "severity. Detailed technical findings are available to authorized parties on request.",
    ):
        b.add(Paragraph(text, s["letter"]))
    b.add(
        _data_table(
            s,
            ["Severity", "Identified", "Open"],
            [[_badge(s, sev), str(counts[sev]), str(open_counts[sev])]
             for sev in (*_SEVERITY_ORDER, "info")],
            [40 * mm, (_CONTENT_W - 40 * mm) / 2, (_CONTENT_W - 40 * mm) / 2],
        ),
        Spacer(1, 16),
        Paragraph("This letter reflects the security posture of the assets at the time of "
                  "testing and does not guarantee the absence of other vulnerabilities.",
                  s["small"]),
        Spacer(1, 10),
        Paragraph("Sincerely,", s["letter"]),
    )
    _signatures(b)


# --- entry points -----------------------------------------------------------


def report_title(record: dict[str, Any], opts: dict[str, Any]) -> str:
    if opts["title"]:
        return opts["title"]
    return {
        "executive": "Executive Security Summary",
        "retest": "Remediation Retest",
        "attestation": "Security Attestation",
        "condensed": "Condensed Findings",
    }.get(opts["report_type"], "Security Assessment")


def report_filename(record: dict[str, Any], opts: dict[str, Any], run_name: str) -> str:
    base = opts["title"] or run_name
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", base).strip("-")[:80] or "report"
    suffix = "" if opts["report_type"] == "technical" else f"-{opts['report_type']}"
    return f"stryx-report-{slug}{suffix}.pdf"


def _condensed_data(
    run_dir: Path, baseline_dirs: list[Path] | None, ai_match: bool, auto: bool
) -> dict[str, Any] | None:
    from stryx.interface.viewer import history

    base = run_dir.parent
    names = [d.name for d in baseline_dirs or []]
    if not names and auto:
        names = history.previous_runs(base, run_dir.name)
        if not names:
            msg = "no earlier runs of this target were found to compare against"
            raise history.HistoryError(msg)
    if not names:
        return None
    return history.compare_history(base, run_dir.name, names, ai=ai_match)


def generate_report_pdf(
    run_dir: Path,
    options: dict[str, Any] | None = None,
    *,
    baseline_dir: Path | None = None,
    baseline_dirs: list[Path] | None = None,
    ai_match: bool = False,
) -> bytes:
    """Render a branded PDF for the run at ``run_dir``.

    ``options`` is the raw report-builder payload (see ``normalize_options``).
    ``baseline_dir`` is an earlier run used by the ``retest`` report type.
    ``baseline_dirs`` (at most five) and ``ai_match`` drive the ``condensed`` type.
    Without baselines it is a standalone report of this run, unless the
    ``compareHistory`` option asks for the latest earlier runs of the target.
    """
    opts = normalize_options(options)
    record = read_run_summary(run_dir)
    run_name = str(record.get("run_name") or run_dir.name)
    findings = _findings(run_dir, opts)
    counts = _all_counts(findings)
    score = _risk_score(_all_counts(
        [f for f in findings if f["triage"].get("status") not in _RESOLVED]))
    grade, label, _ = _risk_grade(score)
    title = report_title(record, opts)
    styles = _styles(opts["accent"])
    report_type = opts["report_type"]
    sections = opts["sections"]

    subtitle = opts["subtitle"] or " · ".join(
        p for p in (opts["client_name"], _scope_label(record, opts)) if p and p != "n/a"
    )
    authors = ", ".join(p["name"] for p in opts["prepared_by"]) or opts["provider_name"] or "Stryx"
    cover = {
        "eyebrow": _EYEBROWS[report_type],
        "title": title,
        "subtitle": subtitle,
        "meta": [
            ("Prepared for", opts["client_name"] or "-"),
            ("Prepared by", authors),
            ("Report date", opts["report_date"] or datetime.now(UTC).strftime("%d %B %Y")),
            ("Assessment window", f"{_fmt_date(record.get('start_time'))} – "
                                  f"{_fmt_date(record.get('end_time'))}"),
            ("Scope", _scope_label(record, opts)),
            ("Risk rating", f"{label} · Grade {grade} ({score}/100) · {sum(counts.values())} "
                            "findings"),
        ],
    }

    buffer = BytesIO()
    doc = _ReportDoc(
        buffer,
        pagesize=A4,
        title=_normalize_text(title),
        author=_normalize_text(authors),
        subject=_normalize_text(_EYEBROWS[report_type].title()),
        creator="Stryx",
        leftMargin=_MARGIN,
        rightMargin=_MARGIN,
        topMargin=24 * mm,
        bottomMargin=22 * mm,
    )
    cover_frame = Frame(0, 0, _PAGE_W, _PAGE_H, id="cover")
    body_frame = Frame(_MARGIN, 22 * mm, _CONTENT_W, _PAGE_H - 46 * mm, id="body")
    doc.addPageTemplates(
        [
            PageTemplate(id="cover", frames=[cover_frame],
                         onPage=_cover_painter(opts, styles, cover)),
            PageTemplate(id="body", frames=[body_frame]),
        ]
    )

    b = _Builder(styles, opts)
    b.add(NextPageTemplate("body"), PageBreak())
    if report_type == "attestation":
        _attestation(b, record, findings)
        doc.build(b.story, canvasmaker=_canvas_class(opts, title))
        return buffer.getvalue()

    if report_type == "condensed":
        data = _condensed_data(run_dir, baseline_dirs, ai_match, opts["compare_history"])
        if data is None:
            _condensed_single(b, findings)
        else:
            _condensed(b, data)
        doc.build(b.story, canvasmaker=_canvas_class(opts, title))
        return buffer.getvalue()

    if sections["toc"]:
        toc = TableOfContents()
        toc.levelStyles = [styles["toc0"], styles["toc1"]]
        toc.dotsMinLevel = 0
        b.add(Paragraph("Contents", styles["section"]), Spacer(1, 16), toc)
    if sections["executive"]:
        _executive(b, record, findings)
    if report_type == "retest" and baseline_dir is not None:
        baseline = _findings(baseline_dir, {**opts, "include_resolved": True})
        base_record = read_run_summary(baseline_dir)
        _retest(b, findings, baseline, str(base_record.get("run_name") or baseline_dir.name))
    if sections["scope"]:
        _scope(b, record, findings)
    if sections["findings_table"]:
        _findings_table(b, findings)
    if sections["findings"] and report_type != "executive" and findings:
        b.section("Detailed Findings")
        for f in findings:
            _finding_detail(b, f)
    if sections["compliance"]:
        _compliance(b, findings)
    if sections["signoff"] and opts["prepared_by"]:
        b.section("Sign-off")
        b.add(Paragraph("This report was reviewed and approved by:", styles["body"]),
              Spacer(1, 6))
        _signatures(b)
    if len(b.story) <= 2:
        b.add(Paragraph("No sections were selected for this report.", styles["body"]))

    doc.multiBuild(b.story, canvasmaker=_canvas_class(opts, title))
    return buffer.getvalue()


def generate_password() -> str:
    """Return a >=20 character URL-safe password from a CSPRNG."""
    return secrets.token_urlsafe(16)


def encrypt_pdf(pdf_bytes: bytes, password: str) -> bytes:
    """Encrypt a PDF with AES-256 using ``password`` as the user password."""
    reader = PdfReader(BytesIO(pdf_bytes))
    writer = PdfWriter()
    writer.append(reader)
    writer.encrypt(user_password=password, algorithm="AES-256")
    out = BytesIO()
    writer.write(out)
    return out.getvalue()


def build_report(
    run_dir: Path,
    options: dict[str, Any] | None = None,
    *,
    baseline_dir: Path | None = None,
    password: str | None = None,
    baseline_dirs: list[Path] | None = None,
    ai_match: bool = False,
) -> tuple[bytes, str]:
    """Render (and optionally encrypt) a report. Returns ``(pdf_bytes, filename)``."""
    opts = normalize_options(options)
    record = read_run_summary(run_dir)
    pdf = generate_report_pdf(
        run_dir, options, baseline_dir=baseline_dir, baseline_dirs=baseline_dirs, ai_match=ai_match
    )
    if password:
        pdf = encrypt_pdf(pdf, password)
    return pdf, report_filename(record, opts, str(record.get("run_name") or run_dir.name))


def build_encrypted_report(run_dir: Path) -> tuple[bytes, str, str]:
    """Build, encrypt, and name the report. Returns (pdf_bytes, password, filename)."""
    record = read_run_summary(run_dir)
    run_name = str(record.get("run_name") or run_dir.name)
    pdf_bytes = generate_report_pdf(run_dir)
    password = generate_password()
    encrypted = encrypt_pdf(pdf_bytes, password)
    filename = f"stryx-report-{run_name}.pdf"
    return encrypted, password, filename


__all__ = [
    "REPORT_TYPES",
    "build_encrypted_report",
    "build_report",
    "encrypt_pdf",
    "generate_password",
    "generate_report_pdf",
    "normalize_options",
]
