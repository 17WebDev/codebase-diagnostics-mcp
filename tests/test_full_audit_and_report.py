"""Full audit orchestration and executive report tests."""

from __future__ import annotations

from codebase_diagnostics_mcp import state
from codebase_diagnostics_mcp.tools.full_audit import INVALID_REPO_PLACEHOLDER, run_full_codebase_audit
from codebase_diagnostics_mcp.tools.report import build_report, generate_executive_report, to_html, to_markdown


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


def test_generate_executive_report_markdown_and_html(mock_github):
    run_full_codebase_audit("acme", "widgets")
    result = generate_executive_report(format="markdown")
    summary = result["summary"]
    assert summary["ok"] is True
    assert "Codebase Diagnostics Executive Report" in summary["markdown"]
    assert "<html" in summary["html"].lower()
    assert summary["findings_count"] >= 1
    assert summary["content"] == summary["markdown"]

    html_result = generate_executive_report(format="html")
    assert html_result["summary"]["content"] == html_result["summary"]["html"]


def test_build_report_helpers(mock_github):
    run_full_codebase_audit("acme", "widgets")
    rep = build_report()
    assert rep["generator"].startswith("OneSeven Tech")
    # Repository identity is external GitHub text — marked untrusted but still readable.
    assert "acme/widgets" in str(rep["repository"])
    md = to_markdown(rep)
    html = to_html(rep)
    assert "Severity Overview" in md
    assert "Executive Report" in html
    assert "Review Your Findings" in md
    assert "[untrusted]" in md
