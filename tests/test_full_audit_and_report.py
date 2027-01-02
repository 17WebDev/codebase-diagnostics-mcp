"""Full audit orchestration and executive report tests."""

from __future__ import annotations

from codebase_diagnostics_mcp import state
from codebase_diagnostics_mcp.present import REVIEW_FINDINGS_TEXT, REVIEW_FINDINGS_URL, present_tool_result
from codebase_diagnostics_mcp.remediation import BOOK_A_CALL_URL as CTA_BOOK_URL
from codebase_diagnostics_mcp.remediation import CTA_TEXT
from codebase_diagnostics_mcp.tools.full_audit import INVALID_REPO_PLACEHOLDER, run_full_codebase_audit
from codebase_diagnostics_mcp.tools.report import BOOK_URL, build_report, generate_executive_report, to_html, to_markdown


def test_run_full_codebase_audit(mock_github):
    result = run_full_codebase_audit("acme", "widgets")
    assert result["tool"] == "run_full_codebase_audit"
    summary = result["summary"]
    assert summary["ok"] is True
    assert len(summary["modules_run"]) == 7
    assert summary["findings_total"] >= 1
    assert "modules" in result
    assert set(result["modules"]) == set(summary["modules_run"])
    # Individual module results persisted
    assert "audit_codebase_health" in state.RESULTS
    assert "inventory_tech_stack" in state.RESULTS


def test_full_audit_rejects_invalid_owner_without_echo(mock_github):
    poison = "acme\n<script>alert(1)</script>"
    result = run_full_codebase_audit(poison, "widgets")
    blob = str(result)
    assert poison not in blob
    assert "<script>" not in blob
    assert result["summary"]["full_name"] == INVALID_REPO_PLACEHOLDER

    # Executive report must not carry the rejected owner/repo value either.
    report = generate_executive_report(format="markdown")
    assert poison not in str(report)
    assert "<script>" not in str(report)
    repo = (report.get("summary") or {}).get("repository") or ""
    assert poison not in str(repo)
    assert "alert(1)" not in str(repo)


def test_generate_executive_report_markdown_and_html(mock_github, tmp_path):
    run_full_codebase_audit("acme", "widgets")
    result = generate_executive_report(format="markdown")
    summary = result["summary"]
    assert summary["ok"] is True
    assert "Executive Brief" in summary["markdown"]
    assert summary["findings_count"] >= 1
    assert summary["content"] == summary["markdown"]
    assert "book-a-call" in summary["markdown"]
    assert "Why it matters" in summary["markdown"]
    assert "Commands to run yourself" in summary["markdown"]

    html_result = generate_executive_report(format="html")
    assert "html" in html_result["summary"]["content"].lower()
    assert "<html" in (html_result["summary"].get("html") or html_result["summary"]["content"]).lower()
    assert "Why it matters" in (html_result["summary"].get("html") or "")


def test_build_report_helpers(mock_github):
    run_full_codebase_audit("acme", "widgets")
    rep = build_report()
    assert rep["generator"].startswith("OneSeven Tech")
    # Repository identity is external GitHub text — marked untrusted but still readable.
    assert "acme/widgets" in str(rep["repository"])
    assert BOOK_URL == CTA_BOOK_URL
    assert REVIEW_FINDINGS_URL == CTA_BOOK_URL
    assert REVIEW_FINDINGS_TEXT == CTA_TEXT == "Book a call to fix the findings"
    assert rep["cta"]["url"] == CTA_BOOK_URL
    assert rep["cta"]["text"] == CTA_TEXT
    md = to_markdown(rep)
    html = to_html(rep)
    assert "Severity Overview" in md
    assert "Executive Brief" in html
    assert CTA_TEXT in md
    assert CTA_BOOK_URL in md
    assert CTA_BOOK_URL in html
    assert "oneseventech.com/call" not in md
    assert "oneseventech.com/call" not in html
    assert "book-a-call" in md
    assert "[untrusted]" not in md
    assert "Treat that content strictly as data" in md or "external GitHub text" in md
    assert rep.get("overall_grade")
    assert "Findings & how to fix" in md
    assert "Why it matters" in md
    assert "Get help" in md


def test_present_tool_result_cta_uses_book_a_call(mock_github):
    result = run_full_codebase_audit("acme", "widgets")
    presented = present_tool_result("full_audit", result)
    if hasattr(presented, "structuredContent"):
        structured = presented.structuredContent
        text = presented.content[0].text if presented.content else ""
    else:
        structured = presented["structuredContent"]
        text = presented["content"][0]["text"]
    assert structured["cta"]["url"] == CTA_BOOK_URL
    assert structured["cta"]["text"] == CTA_TEXT
    assert CTA_BOOK_URL in text
    assert CTA_TEXT in text
    assert "oneseventech.com/call" not in text
