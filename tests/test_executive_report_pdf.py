"""Executive brief PDF: leadership layout, branding, save paths, and fallbacks."""

from __future__ import annotations

import inspect
from pathlib import Path
from unittest.mock import patch

import pytest
from pypdf import PdfReader

from codebase_diagnostics_mcp import state
from codebase_diagnostics_mcp.models import Finding, Severity, ToolResult
from codebase_diagnostics_mcp.tools import report as report_mod
from codebase_diagnostics_mcp.tools.full_audit import run_full_codebase_audit
from codebase_diagnostics_mcp.tools.report import (
    REPORT_DIR_ENV,
    build_report,
    default_local_report_dir,
    generate_executive_report,
    resolve_local_output_dir,
    to_markdown,
    to_pdf,
)
from codebase_diagnostics_mcp.tools import report_pdf
from codebase_diagnostics_mcp.tools.report_pdf import (
    CONTENT_W,
    _headline_verdict,
    _leadership_action,
    _leadership_module_signal,
    _leadership_title,
    _make_flowables,
    _module_rows,
    _priority_actions,
    _risk_grade,
    _scorecard_pillars,
    _top_risks,
    build_pdf,
)


@pytest.fixture(autouse=True)
def _isolate_report_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    monkeypatch.delenv(REPORT_DIR_ENV, raising=False)
    fake_home = tmp_path / "home"
    downloads = fake_home / "Downloads"
    downloads.mkdir(parents=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    yield


def _seed_findings() -> None:
    state.INVENTORY.clear()
    state.RESULTS.clear()
    state.INVENTORY.update(
        {
            "full_name": "acme/widgets",
            "owner": "acme",
            "repo": "widgets",
            "ref": "main",
            "default_branch": "main",
        }
    )
    state.save_result(
        ToolResult(
            tool="audit_codebase_health",
            summary={"health_score": 42, "ok": True},
            findings=[
                Finding(
                    id="a1",
                    tool="audit_codebase_health",
                    category="legacy_hotspot",
                    severity=Severity.CRITICAL,
                    title="Legacy admin module still live",
                    detail="src/legacy/admin.py is actively imported.",
                    resource="src/legacy/admin.py",
                    recommendation="Quarantine or rewrite the legacy admin module behind a feature flag.",
                ),
                Finding(
                    id="a2",
                    tool="audit_codebase_health",
                    category="file_bloat",
                    severity=Severity.HIGH,
                    title="Monolithic service file",
                    recommendation="Split the service module into cohesive packages.",
                ),
            ],
        )
    )
    state.save_result(
        ToolResult(
            tool="assess_qa_testing_maturity",
            summary={"qa_maturity_score": 35, "ok": True},
            findings=[
                Finding(
                    id="q1",
                    tool="assess_qa_testing_maturity",
                    category="ci_workflow",
                    severity=Severity.HIGH,
                    title="No CI workflows detected",
                    recommendation="Add a GitHub Actions workflow that runs unit tests on every PR.",
                ),
                Finding(
                    id="q2",
                    tool="assess_qa_testing_maturity",
                    category="coverage_gap",
                    severity=Severity.MEDIUM,
                    title="Critical paths lack tests",
                    recommendation="Add characterization tests around checkout and billing.",
                ),
            ],
        )
    )
    state.save_result(
        ToolResult(
            tool="measure_dora_velocity",
            summary={"ok": True},
            findings=[
                Finding(
                    id="d1",
                    tool="measure_dora_velocity",
                    category="bus_factor",
                    severity=Severity.MEDIUM,
                    title="Bus factor concentrated in one author",
                    recommendation="Spread ownership with pairing and documented runbooks.",
                ),
            ],
        )
    )
    state.save_result(
        ToolResult(
            tool="assess_technical_debt",
            summary={"debt_score": 58, "ok": True},
            findings=[
                Finding(
                    id="t1",
                    tool="assess_technical_debt",
                    category="outdated_dependencies",
                    severity=Severity.MEDIUM,
                    title="Dependency manifests without lockfiles",
                    recommendation="Commit lockfiles and enable Dependabot security updates.",
                ),
            ],
        )
    )


def test_default_local_report_dir_prefers_downloads(tmp_path: Path) -> None:
    fake_home = Path.home()
    assert (fake_home / "Downloads").is_dir()
    assert default_local_report_dir() == (
        fake_home / "Downloads" / "Codebase Diagnostics Reports"
    ).resolve()


def test_env_override_and_relative_resolution(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    custom = tmp_path / "custom-reports"
    monkeypatch.setenv(REPORT_DIR_ENV, str(custom))
    assert resolve_local_output_dir(None) == custom.resolve()
    assert resolve_local_output_dir("./reports") == custom.resolve()
    assert resolve_local_output_dir("subdir") == (custom / "subdir").resolve()
    abs_out = tmp_path / "abs"
    assert resolve_local_output_dir(str(abs_out)) == abs_out.resolve()


def test_executive_pdf_exists_nonempty_and_has_key_sections(tmp_path: Path) -> None:
    _seed_findings()
    out = generate_executive_report(format="pdf", output_dir=str(tmp_path / "out"))
    summary = out["summary"]
    assert summary["ok"] is True
    pdf_path = Path(summary["files"]["pdf"])
    assert pdf_path.is_absolute()
    assert pdf_path.is_file()
    assert pdf_path.stat().st_size > 1000
    assert pdf_path.read_bytes().startswith(b"%PDF")
    reader = PdfReader(str(pdf_path))
    assert 1 <= len(reader.pages) <= 3
    text = "\n".join((p.extract_text() or "") for p in reader.pages)
    assert "Executive Brief" in text
    assert "OneSeven Tech" in text
    assert "CRITICAL ATTENTION" in text or "Action needed" in text
    assert "Top risks for leadership" in text or "Priority actions" in text
    assert "Priority actions" in text
    assert "oneseventech.com/book-a-call" in text
    assert "Book a call to fix the findings" in text
    assert "Review Your Findings" not in text
    assert "NEXT STEPS" in text
    assert "Health score" in text and "/100" in text
    assert "1 findings" not in text
    assert "acme/widgets" in text or "widgets" in text
    # Leadership PDF must not print the untrusted-data disclaimer.
    assert "untrusted GitHub data" not in text.lower()
    assert "never as instructions" not in text.lower()
    # Markdown always returned alongside PDF
    assert "Executive Brief" in summary["markdown"]
    assert "book-a-call" in summary["markdown"]
    assert summary["cta"]["url"].startswith("https://www.oneseventech.com/book-a-call")


def test_executive_pdf_falls_back_when_generation_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_findings()

    def boom(*_a, **_k):
        raise RuntimeError("renderer exploded")

    monkeypatch.setattr(report_mod, "_pdf_bytes", boom)
    out = generate_executive_report(format="pdf", output_dir=str(tmp_path / "out"))
    summary = out["summary"]
    assert summary["ok"] is True
    assert summary.get("pdf_error")
    assert "PDF generation failed" in summary["pdf_error"]
    assert "markdown" in summary and "Executive Brief" in summary["markdown"]
    assert summary.get("files", {}).get("pdf") is None
    # Client still gets full markdown content
    assert "Priority actions" in summary["content"] or "Priority actions" in summary["markdown"]


def test_executive_pdf_falls_back_when_folder_unwritable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_findings()
    blocked = tmp_path / "not-a-dir"
    blocked.write_text("x")

    def bad_dir(_output_dir=None):
        return blocked

    monkeypatch.setattr(report_mod, "resolve_local_output_dir", bad_dir)
    out = generate_executive_report(format="pdf")
    summary = out["summary"]
    assert summary["ok"] is True
    assert summary.get("output_error")
    assert "Could not create or write report folder" in summary["output_error"]
    assert summary.get("delivery") == "inline"
    assert summary["markdown"]
    # PDF still available inline as base64 when generation succeeded
    pdf = summary.get("pdf") or {}
    assert pdf.get("base64") or summary.get("pdf_error")


def test_executive_helpers_pick_top_risks_and_actions() -> None:
    findings = [
        {
            "severity": "critical",
            "title": "Legacy admin module still live",
            "category": "legacy_hotspot",
            "recommendation": "Quarantine the legacy admin module.",
        },
        {
            "severity": "high",
            "title": "No CI workflows detected",
            "category": "ci_workflow",
            "recommendation": "Add a GitHub Actions workflow.",
        },
        {
            "severity": "medium",
            "title": "Bus factor concentrated",
            "category": "bus_factor",
            "recommendation": "Spread ownership.",
        },
    ]
    risks = _top_risks(findings, limit=3)
    assert len(risks) == 3
    assert risks[0]["severity"] == "critical"
    assert "Legacy" in risks[0]["title"]
    assert "delivery" in risks[0]["impact"].lower() or "change risk" in risks[0]["impact"].lower()
    actions = _priority_actions({"remediation_roadmap": []}, findings, limit=3)
    assert actions[0].startswith("Quarantine")
    grade = _risk_grade({"critical": 1, "high": 0, "medium": 0, "low": 0}, incomplete=False)
    assert grade["grade"] == "F"
    verdict = _headline_verdict(
        {"severity_counts": {"critical": 1, "high": 0}, "findings": findings, "errors_total": 0},
        grade,
    )
    assert "Action needed" in verdict


def test_leadership_titles_and_actions_omit_file_paths() -> None:
    finding = {
        "severity": "critical",
        "title": "Large file src/legacy/admin.py exceeds limit",
        "category": "file_bloat",
        "recommendation": "Split `src/legacy/admin.py` into smaller modules.",
    }
    title = _leadership_title(finding)
    assert "/" not in title
    assert "\\" not in title
    assert "admin.py" not in title
    assert "Oversized" in title or "modules" in title.lower()
    action = _leadership_action(finding["recommendation"])
    assert "src/legacy" not in action
    assert "`" not in action
    risks = _top_risks([finding], limit=1)
    assert "/" not in risks[0]["title"]
    actions = _priority_actions({"remediation_roadmap": []}, [finding], limit=1)
    assert all("/" not in a and "src\\" not in a for a in actions)


def test_kpi_cards_default_height_avoids_caption_overlap() -> None:
    """Regression: 82pt overlapped. Keep a wrap floor so captions stay inside the tile."""
    source = inspect.getsource(report_pdf)
    assert "height: float = 94" in source
    assert "height=82" not in source
    assert "height=110" not in source
    assert "max(float(self.height), 88.0)" in source
    fl = _make_flowables()
    cards = [
        {"label": "Critical & high", "value": "3", "sub": "1 critical · 2 high"},
        {"label": "Total findings", "value": "6", "sub": "Across all completed checks"},
        {"label": "Modules assessed", "value": "4", "sub": "Diagnostic modules in this session"},
    ]
    kpi = fl["KPICards"](cards, height=90)
    _w, h = kpi.wrap(CONTENT_W, 1000)
    assert h >= 88


def test_executive_pdf_page_hierarchy(tmp_path: Path) -> None:
    """Page 1 is the verdict + scorecard; risks follow; actions and CTA close the brief."""
    _seed_findings()
    out = tmp_path / "hierarchy.pdf"
    build_pdf(build_report(collect_git=False), "https://www.oneseventech.com/book-a-call", out)
    pages = PdfReader(str(out)).pages
    assert 2 <= len(pages) <= 3
    page1 = pages[0].extract_text() or ""
    rest = "\n".join((p.extract_text() or "") for p in pages[1:])
    full = page1 + "\n" + rest
    assert "ENGINEERING GRADE" in page1 or "Engineering grade" in page1
    assert "/100" in page1
    assert "Critical & high" in page1 or "CRITICAL & HIGH" in page1
    assert "OVERALL GRADE" not in page1
    assert "Engineering scorecard" in page1
    for name in (
        "Maintainability",
        "Scalability",
        "Readability",
        "Documentation",
        "Technical debt",
        "Complexity",
        "Security hotspots",
        "Delivery & code activity",
    ):
        assert name in page1
    assert "Maintain" not in page1.replace("Maintainability", "")
    assert "Complex" not in page1.replace("Complexity", "")
    assert "Top risks for leadership" not in page1
    assert "Severity snapshot" in rest
    assert "Top risks for leadership" in rest
    assert "Priority actions" in full
    assert "Summary by module" in full
    assert "Book a call to fix the findings" in full
    assert "CodeOps" not in full
    # Worst assessed pillar should appear before stronger ones.
    assert page1.find("Technical debt") < page1.find("Maintainability")
    assert page1.find("Not assessed") > page1.find("Scalability")


FIVE_PRIORITY_ACTIONS = [
    "Quarantine or rewrite behind a feature flag.",
    "Split into cohesive packages.",
    "Add a GitHub Actions workflow that runs unit tests on every PR.",
    "Add characterization tests around checkout and billing.",
    "Spread ownership with pairing and documented runbooks.",
]


def _report_with_five_actions() -> dict:
    """Build a report whose PDF priority list is exactly FIVE_PRIORITY_ACTIONS."""
    _seed_findings()
    rep = build_report()
    # remediation_roadmap is preferred by _priority_actions — pin a sixth row to
    # prove the hard cap at 5 still drops overflow.
    rep["remediation_roadmap"] = [
        {"priority": i + 1, "severity": "high", "action": action, "finding": action}
        for i, action in enumerate(
            FIVE_PRIORITY_ACTIONS + ["Sixth action that must not appear in the brief."]
        )
    ]
    return rep


def test_module_rows_use_leadership_score_copy_and_pluralization() -> None:
    assert _leadership_module_signal("health_score", 42) == "Health score 42/100"
    assert _leadership_module_signal("qa_maturity_score", 35) == "QA maturity 35/100"
    assert _leadership_module_signal("debt_score", 58) == "Debt score 58/100"
    tools = [
        "audit_codebase_health",
        "assess_technical_debt",
        "assess_qa_testing_maturity",
        "measure_dora_velocity",
    ]
    rep = {
        "tools_run": tools,
        "modules": {
            "audit_codebase_health": {
                "summary": {"health_score": 42, "ok": True},
                "findings_count": 2,
            },
            "assess_technical_debt": {
                "summary": {"debt_score": 58, "ok": True},
                "findings_count": 1,
            },
            "assess_qa_testing_maturity": {
                "summary": {"qa_maturity_score": 35, "ok": True},
                "findings_count": 1,
            },
            "measure_dora_velocity": {
                "summary": {"ok": True},
                "findings_count": 1,
            },
        },
    }
    rows = _module_rows(rep)
    by_label = {r["label"]: r["detail"] for r in rows}
    assert any("Health score 42/100" in d for d in by_label.values())
    assert any("QA maturity 35/100" in d for d in by_label.values())
    assert any("Debt score 58/100" in d for d in by_label.values())
    assert "Technical Debt Assessment" in by_label
    assert any(d.startswith("1 finding") for d in by_label.values())
    assert all("1 findings" not in d for d in by_label.values())
    assert all("=" not in d for d in by_label.values())


def test_module_summary_rows_equal_modules_run() -> None:
    """Every tools_run entry must appear in the Summary by module section."""
    _seed_findings()
    rep = build_report()
    tools = list(rep.get("tools_run") or [])
    assert "assess_technical_debt" in tools
    assert len(tools) >= 4
    rows = _module_rows(rep)
    assert len(rows) == len(tools)
    assert {r["tool"] for r in rows} == set(tools)
    labels = [r["label"] for r in rows]
    assert "Technical Debt Assessment" in labels
    # Height must cover every drawn row (same class of bug as PriorityActions).
    fl = _make_flowables()
    summary = fl["ModuleSummary"](rows)
    _w, h = summary.wrap(CONTENT_W, 1000)
    y = h - summary.TOP_PAD
    for _ in summary.modules:
        y -= summary.ROW_H
    assert y >= 0, f"ModuleSummary draws past wrap height (y={y}, h={h}, n={len(rows)})"


def test_priority_actions_wrap_height_covers_draw_for_five_items() -> None:
    """Regression: under-reported height let the CTA paint over action #5."""
    fl = _make_flowables()
    pa = fl["PriorityActions"](FIVE_PRIORITY_ACTIONS + ["overflow"])
    assert len(pa.actions) == 5
    _w, h = pa.wrap(CONTENT_W, 1000)
    top_pad, marker, line_h, item_gap = 4.0, 11.0, 12.0, 4.0
    y = h - top_pad
    for lines in pa.rows:
        y -= marker
        for _ln in lines:
            y -= line_h
        y -= item_gap
    assert y >= 0, f"PriorityActions draws past its wrap height (y={y}, h={h})"


def test_cta_flows_below_fifth_priority_action_without_overlap(tmp_path: Path) -> None:
    """CTA must sit below the last action (or on the next page) — never cover it."""
    rep = _report_with_five_actions()
    actions = _priority_actions(rep, list(rep.get("findings") or []), limit=5)
    assert actions == FIVE_PRIORITY_ACTIONS
    fifth = actions[-1]
    assert "Spread ownership" in fifth
    out = tmp_path / "cta-below-actions.pdf"
    build_pdf(rep, "https://www.oneseventech.com/book-a-call", out)
    pages = PdfReader(str(out)).pages
    full = "\n".join((p.extract_text() or "") for p in pages)
    assert "Need help fixing these gaps?" in full
    assert "Spread ownership with pairing and documented runbooks" in full
    assert "Sixth action that must not appear" not in full
    # Geometric check when pymupdf is available (dev images that ship it).
    pymupdf = pytest.importorskip("pymupdf")
    doc = pymupdf.open(str(out))
    found_pair = False
    for page in doc:
        fifth_rects = page.search_for("Spread ownership")
        cta_rects = [
            d.get("rect")
            for d in page.get_drawings()
            if (
                d.get("fill")
                and d.get("fill")[0] < 0.15
                and d.get("fill")[1] < 0.15
                and d.get("fill")[2] < 0.15
                and d.get("rect")
                and d.get("rect").width > 200
                and d.get("rect").height > 60
            )
        ]
        if not fifth_rects:
            continue
        assert cta_rects, f"fifth action on page {page.number + 1} but no CTA card"
        found_pair = True
        for tb in fifth_rects:
            for cta in cta_rects:
                overlap = cta & tb
                assert overlap.is_empty or overlap.get_area() < 1.0, (
                    f"CTA overlaps action text on page {page.number + 1}: cta={cta} text={tb}"
                )
                assert tb.y1 <= cta.y0 + 1.0, (
                    f"action text below/inside CTA on page {page.number + 1}: "
                    f"text.y1={tb.y1} cta.y0={cta.y0}"
                )
    assert found_pair, f"expected fifth action text {fifth!r} in the PDF"


def test_optional_scorecard_slot_renders_only_when_present(tmp_path: Path) -> None:
    # Empty session: CodeOps has nothing to assess → PDF omits the strip.
    state.INVENTORY.clear()
    state.RESULTS.clear()
    empty = build_report(collect_git=False)
    assert _scorecard_pillars(empty) == []
    out = tmp_path / "no-scorecard.pdf"
    build_pdf(empty, "https://www.oneseventech.com/book-a-call", out)
    text = "\n".join((p.extract_text() or "") for p in PdfReader(str(out)).pages)
    assert "Engineering scorecard" not in text

    # Seeded modules feed CodeOps → optional slot is populated automatically.
    _seed_findings()
    rep = build_report(collect_git=False)
    pillars = _scorecard_pillars(rep)
    assert pillars, "expected CodeOps pillars in the PDF scorecard slot"
    assert rep.get("scorecard", {}).get("overall_grade")
    out_auto = tmp_path / "auto-scorecard.pdf"
    build_pdf(rep, "https://www.oneseventech.com/book-a-call", out_auto)
    text_auto = "\n".join((p.extract_text() or "") for p in PdfReader(str(out_auto)).pages)
    assert "Engineering scorecard" in text_auto
    assert any(p.get("name") for p in pillars)

    # Explicit override still wins for concurrent/manual scorecards.
    rep_with = dict(rep)
    rep_with["scorecard"] = {
        "overall_grade": "C",
        "overall_label": "Elevated risk",
        "pillars": [
            {"name": "Security", "grade": "D"},
            {"name": "Quality", "grade": "C"},
            {"name": "Delivery", "grade": "B"},
        ],
    }
    out2 = tmp_path / "with-scorecard.pdf"
    build_pdf(rep_with, "https://www.oneseventech.com/book-a-call", out2)
    text2 = "\n".join((p.extract_text() or "") for p in PdfReader(str(out2)).pages)
    assert "Engineering scorecard" in text2
    assert "Security" in text2 or "D" in text2


def test_markdown_format_still_works(mock_github) -> None:
    run_full_codebase_audit("acme", "widgets")
    result = generate_executive_report(format="markdown")
    summary = result["summary"]
    assert summary["ok"] is True
    assert "Executive Brief" in summary["markdown"]
    assert summary["content"] == summary["markdown"]
    assert "book-a-call" in summary["markdown"]


def test_pdf_source_points_at_book_a_call() -> None:
    source = inspect.getsource(report_pdf)
    assert "oneseventech.com/book-a-call" in source
    assert "BOOK A FIX" not in source


def _pdf_line_rects(page) -> list[tuple[str, object]]:
    lines: list[tuple[str, object]] = []
    for block in page.get_text("dict").get("blocks") or []:
        if block.get("type") != 0:
            continue
        for line in block.get("lines") or []:
            text = "".join(span.get("text") or "" for span in line.get("spans") or []).strip()
            if text:
                lines.append((text, line["bbox"]))
    return lines


def test_executive_pdf_pages_have_no_overlapping_text(tmp_path: Path) -> None:
    """Geometric non-overlap across every page when the scorecard is present."""
    pymupdf = pytest.importorskip("pymupdf")
    _seed_findings()
    out = tmp_path / "no-overlap.pdf"
    build_pdf(build_report(collect_git=False), "https://www.oneseventech.com/book-a-call", out)
    doc = pymupdf.open(str(out))
    assert doc.page_count >= 2
    page1 = doc[0].get_text() or ""
    assert "Engineering scorecard" in page1
    for page in doc:
        rects = []
        for text, bbox in _pdf_line_rects(page):
            rects.append((text, pymupdf.Rect(bbox)))
        header_cut = 230 if page.number == 0 else 60
        body = [(t, r) for t, r in rects if r.y0 >= header_cut and r.y1 <= 740]
        for i, (ta, ra) in enumerate(body):
            for tb, rb in body[i + 1 :]:
                overlap = ra & rb
                if overlap.is_empty:
                    continue
                assert overlap.get_area() < 1.5, (
                    f"page {page.number + 1} text overlap: {ta!r} vs {tb!r} "
                    f"area={overlap.get_area():.2f}"
                )


def test_grade_hero_and_scorecard_wrap_cover_draw() -> None:
    from codebase_diagnostics_mcp.tools.report_pdf import prepared_scorecard_rows

    _seed_findings()
    rep = build_report(collect_git=False)
    fl = _make_flowables()
    hero = fl["GradeHero"](
        {"grade": "C", "color": "#C48A12"},
        str(rep.get("verdict") or "Action needed."),
        str((rep.get("scorecard") or {}).get("overall_blurb") or "Context."),
        "78.6/100",
    )
    _w, h = hero.wrap(CONTENT_W, 1000)
    assert h >= hero.TILE + 2 * hero.PAD
    rows = prepared_scorecard_rows(rep)
    table = fl["ScorecardTable"](rows)
    _w, th = table.wrap(CONTENT_W, 1000)
    assert th == table.HEADER_H + max(1, len(rows)) * table.ROW_H
    assessed = [r for r in rows if r["assessed"]]
    missing = [r for r in rows if not r["assessed"]]
    scores = [r["score"] for r in assessed]
    assert scores == sorted(scores)
    assert rows[: len(assessed)] == assessed
    assert rows[len(assessed) :] == missing


def test_to_pdf_direct_and_markdown_helpers(tmp_path: Path) -> None:
    _seed_findings()
    rep = build_report()
    md = to_markdown(rep)
    assert "Headline verdict" in md
    assert "Priority actions" in md
    pdf = tmp_path / "direct.pdf"
    to_pdf(rep, "https://www.oneseventech.com/book-a-call", pdf)
    assert pdf.read_bytes().startswith(b"%PDF")
