"""Remediation fields on every finding type, plus presentation/report surfacing."""

from __future__ import annotations

import re
from pathlib import Path

from codebase_diagnostics_mcp.models import Severity
from codebase_diagnostics_mcp.present import present_tool_result
from codebase_diagnostics_mcp.remediation import (
    BOOK_A_CALL_URL,
    KNOWN_FINDING_CATEGORIES,
    REMEDIATION_SECTION_CTA,
    build_remediation,
)
from codebase_diagnostics_mcp.tools._common import finding
from codebase_diagnostics_mcp.tools.audit import audit_codebase_health
from codebase_diagnostics_mcp.tools.debt import assess_technical_debt
from codebase_diagnostics_mcp.tools.diligence import run_tech_due_diligence
from codebase_diagnostics_mcp.tools.dora import measure_dora_velocity
from codebase_diagnostics_mcp.tools.full_audit import run_full_codebase_audit
from codebase_diagnostics_mcp.tools.qa import assess_qa_testing_maturity
from codebase_diagnostics_mcp.tools.refactor import assess_refactor_vs_rebuild
from codebase_diagnostics_mcp.tools.report import build_report, generate_executive_report, to_html, to_markdown, to_pdf
from codebase_diagnostics_mcp.tools.stack import inventory_tech_stack

# Categories each diagnostic module is expected to be able to emit.
MODULE_CATEGORIES = {
    "audit_codebase_health": {"legacy_hotspot", "file_bloat", "repo_structure"},
    "assess_technical_debt": {"todo_density", "outdated_dependencies", "complexity_hotspot"},
    "run_tech_due_diligence": {
        "license_risk",
        "wrapper_indicator",
        "ai_generated_indicator",
        "architecture_context",
    },
    "assess_refactor_vs_rebuild": {"keep_vs_rewrite", "risk_factor"},
    "assess_qa_testing_maturity": {
        "coverage_gap",
        "ci_workflow",
        "brittle_flaky_signal",
        "untested_critical_path",
    },
    "measure_dora_velocity": {"bus_factor", "cycle_time", "deployment_frequency"},
    "inventory_tech_stack": {"languages", "dependencies", "cloud_infra"},
}


def _structured(presented):
    if hasattr(presented, "structuredContent"):
        return presented.structuredContent
    return presented["structuredContent"]


def _text(presented) -> str:
    if hasattr(presented, "content"):
        parts = presented.content or []
        return "\n".join(getattr(p, "text", "") or "" for p in parts)
    content = presented.get("content") or []
    return "\n".join((c.get("text") or "") for c in content)


def test_catalog_covers_every_module_category():
    declared = set().union(*MODULE_CATEGORIES.values())
    assert declared == set(KNOWN_FINDING_CATEGORIES)
    for category in sorted(KNOWN_FINDING_CATEGORIES):
        guide = build_remediation(category, resource="src/example.py")
        assert guide.why_it_matters.strip()
        assert guide.fix_steps and all(str(s).strip() for s in guide.fix_steps)
        assert guide.effort.strip()
        assert guide.get_help.strip()
        assert "OneSeven Tech" in guide.get_help
        assert BOOK_A_CALL_URL in guide.get_help
        assert "/book-a-call" in guide.get_help
        assert "/call" not in guide.get_help.replace("/book-a-call", "")
        # Soft option mentions a specialty without naming other companies.
        assert "another" in guide.get_help.lower()
        assert "agency" in guide.get_help.lower() or "firm" in guide.get_help.lower() or "shop" in guide.get_help.lower() or "team" in guide.get_help.lower() or "partner" in guide.get_help.lower()
        assert not re.search(r"\b(Accenture|Deloitte|Thoughtworks|PwC|IBM)\b", guide.get_help)


def test_get_help_wording_varies_across_categories():
    helps = {build_remediation(c).get_help for c in KNOWN_FINDING_CATEGORIES}
    # Not every category must be unique, but we require real variety (not one canned line).
    assert len(helps) >= 10


def test_finding_helper_populates_remediation_fields():
    f = finding(
        tool="audit_codebase_health",
        fid="legacy:src/old_utils.py",
        category="legacy_hotspot",
        severity=Severity.MEDIUM,
        title="Legacy / stale path naming",
        resource="src/old_utils.py",
        recommendation="Confirm ownership.",
    )
    assert f.why_it_matters
    assert len(f.fix_steps) >= 2
    assert f.effort
    assert f.get_help
    assert "legacy modernization" in f.get_help
    # Finding.resource is cleaned (no [untrusted] markers) for readable output.
    assert f.resource == "src/old_utils.py"
    assert "[untrusted]" not in f.resource
    assert any("old_utils" in step for step in f.fix_steps)
    assert f.fix_commands and all("[untrusted]" not in cmd for cmd in f.fix_commands)


def test_every_live_finding_from_full_audit_has_remediation(mock_github):
    result = run_full_codebase_audit("acme", "widgets")
    findings = result["findings"]
    assert findings, "expected mock fixtures to produce findings"
    categories_seen = {f["category"] for f in findings}
    assert categories_seen, "expected at least one category"
    for f in findings:
        assert (f.get("why_it_matters") or "").strip(), f["category"]
        assert f.get("fix_steps"), f["category"]
        assert all(str(s).strip() for s in f["fix_steps"]), f["category"]
        assert (f.get("effort") or "").strip(), f["category"]
        assert (f.get("get_help") or "").strip(), f["category"]
        assert "OneSeven Tech" in f["get_help"]
        assert BOOK_A_CALL_URL in f["get_help"]


def test_module_runners_emit_remediation_on_their_findings(mock_github):
    runners = [
        audit_codebase_health,
        assess_technical_debt,
        run_tech_due_diligence,
        assess_refactor_vs_rebuild,
        assess_qa_testing_maturity,
        measure_dora_velocity,
        inventory_tech_stack,
    ]
    for runner in runners:
        out = runner("acme", "widgets")
        for f in out.get("findings") or []:
            assert f.get("why_it_matters"), (runner.__name__, f.get("category"))
            assert f.get("fix_steps"), (runner.__name__, f.get("category"))
            assert f.get("get_help"), (runner.__name__, f.get("category"))


def test_presentation_includes_remediation_and_cta(mock_github):
    raw = audit_codebase_health("acme", "widgets")
    presented = present_tool_result("audit", raw)
    structured = _structured(presented)
    text = _text(presented)

    assert structured["cta"]["url"] == BOOK_A_CALL_URL
    assert structured["remediation_cta"] == REMEDIATION_SECTION_CTA
    assert "How to fix" in text
    assert "Why it matters" in text
    assert "Steps to fix" in text
    assert "Commands to run yourself" in text
    assert "Get help" in text
    assert REMEDIATION_SECTION_CTA in text
    assert BOOK_A_CALL_URL in text
    assert "read-only" in text.lower()

    sample = next(f for f in structured["findings"] if f.get("why_it_matters"))
    assert sample["fix_steps"]
    assert sample["get_help"]
    assert sample["effort"]


def test_executive_report_markdown_and_html_include_remediation(mock_github):
    run_full_codebase_audit("acme", "widgets")
    md_result = generate_executive_report(format="markdown")
    md = md_result["summary"]["markdown"]
    html_result = generate_executive_report(format="html")
    html = html_result["summary"]["html"] or html_result["summary"]["content"]

    assert "Why it matters" in md
    assert "Steps to fix" in md
    assert "Commands to run yourself" in md
    assert "Get help" in md
    assert REMEDIATION_SECTION_CTA in md
    assert BOOK_A_CALL_URL in md
    assert "read-only" in md.lower()

    assert "Why it matters" in html
    assert "Steps to fix" in html
    assert "Commands to run yourself" in html
    assert "Get help" in html
    assert REMEDIATION_SECTION_CTA in html
    assert BOOK_A_CALL_URL in html

    rep = build_report()
    # Sample three different finding categories for human review in CI logs / PR notes.
    by_cat = {}
    for f in rep["findings"]:
        by_cat.setdefault(f["category"], f)
    samples = list(by_cat.values())[:3]
    assert len(samples) >= 1
    sample_md = to_markdown({"findings": samples, "severity_counts": {}, "modules": {}, "cta": rep["cta"],
                             "repository": rep["repository"], "ref": rep["ref"], "generated_at": rep["generated_at"]})
    assert "Why it matters" in sample_md
    assert to_html({**rep, "findings": samples})


def test_dashboard_html_surfaces_remediation_fields():
    html = Path("src/codebase_diagnostics_mcp/ui/dashboard.html").read_text(encoding="utf-8")
    assert "why_it_matters" in html
    assert "fix_steps" in html
    assert "fix_commands" in html
    assert "get_help" in html
    assert "book-a-call" in html
    assert "Book a call to fix the findings" in html
    assert "Commands to run yourself" in html
    assert "renderDiagnostics" in html
    assert "scorecardTable" in html
    assert 'case "audit"' in html
    assert 'case "full_audit"' in html


def test_executive_pdf_stays_leadership_level_without_fix_commands(mock_github, tmp_path):
    """PDF brief should not dump shell fix commands; Markdown still has them."""
    from pypdf import PdfReader

    run_full_codebase_audit("acme", "widgets")
    rep = build_report()
    md = to_markdown(rep)
    assert "Commands to run yourself" in md
    assert any((f.get("fix_commands") or []) for f in rep.get("findings") or [])

    pdf_path = tmp_path / "brief.pdf"
    to_pdf(rep, BOOK_A_CALL_URL, pdf_path)
    text = "\n".join((p.extract_text() or "") for p in PdfReader(str(pdf_path)).pages)
    assert "Book a call to fix the findings" in text
    assert "oneseventech.com/book-a-call" in text
    assert "npm i --package-lock-only" not in text
    assert "pytest --cov=" not in text
    assert "cat > .github/workflows/ci.yml" not in text
    assert "Commands to run yourself" not in text
