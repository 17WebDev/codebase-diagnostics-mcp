"""Tests covering all seven diagnostic modules with mocked GitHub responses."""

from __future__ import annotations

from codebase_diagnostics_mcp import state
from codebase_diagnostics_mcp.tools.audit import audit_codebase_health
from codebase_diagnostics_mcp.tools.debt import assess_technical_debt
from codebase_diagnostics_mcp.tools.diligence import run_tech_due_diligence
from codebase_diagnostics_mcp.tools.dora import measure_dora_velocity
from codebase_diagnostics_mcp.tools.qa import assess_qa_testing_maturity
from codebase_diagnostics_mcp.tools.refactor import assess_refactor_vs_rebuild
from codebase_diagnostics_mcp.tools.stack import inventory_tech_stack


def test_audit_codebase_health(mock_github):
    result = audit_codebase_health("acme", "widgets")
    assert result["tool"] == "audit_codebase_health"
    summary = result["summary"]
    assert summary["ok"] is True
    assert summary["file_count"] > 0
    assert summary["health_score"] >= 0
    assert summary["bloated_file_count"] >= 1
    assert summary["legacy_path_count"] >= 1
    assert "audit_codebase_health" in state.RESULTS
    assert any(f["category"] == "file_bloat" for f in result["findings"])


def test_assess_technical_debt(mock_github):
    result = assess_technical_debt("acme", "widgets")
    summary = result["summary"]
    assert summary["ok"] is True
    assert summary["todo_fix_count"] >= 1
    assert summary["debt_score"] >= 0
    assert summary["maintenance_drag_score"] >= 0
    assert any(f["category"] in {"todo_density", "complexity_hotspot"} for f in result["findings"])


def test_run_tech_due_diligence(mock_github):
    result = run_tech_due_diligence("acme", "widgets")
    summary = result["summary"]
    assert summary["ok"] is True
    assert summary["framing"] == "Plug-In Readiness & Inheritance Liability"
    assert "MIT" in str(summary["license_spdx"])
    assert "plugin_readiness_score" in summary
    assert "inheritance_liability_score" in summary


def test_assess_refactor_vs_rebuild(mock_github):
    result = assess_refactor_vs_rebuild("acme", "widgets")
    summary = result["summary"]
    assert summary["ok"] is True
    assert summary["decision"]
    assert "stabilization_90_day" in summary
    assert summary["stabilization_90_day"]["person_weeks"] >= 6
    assert "keep_score" in summary and "rewrite_score" in summary


def test_assess_qa_testing_maturity(mock_github):
    result = assess_qa_testing_maturity("acme", "widgets")
    summary = result["summary"]
    assert summary["ok"] is True
    assert summary["test_file_count"] >= 2
    assert summary["qa_maturity_score"] > 0
    assert summary["workflow_count"] >= 1
    # brittle signals from sleep / flake markers
    assert summary["brittle_signal_count"] >= 1


def test_measure_dora_velocity(mock_github):
    result = measure_dora_velocity("acme", "widgets")
    summary = result["summary"]
    assert summary["ok"] is True
    assert summary["prs_merged"] >= 1
    assert summary["avg_cycle_time_hours"] is not None
    assert summary["bus_factor_half_contributions"] >= 1
    assert summary["top_contributor_share"] >= 0.5
    assert any(f["category"] == "bus_factor" for f in result["findings"])


def test_inventory_tech_stack(mock_github):
    result = inventory_tech_stack("acme", "widgets")
    summary = result["summary"]
    assert summary["ok"] is True
    # Language names are GitHub-derived keys — marked untrusted but readable.
    lang_hits = [v for k, v in summary["languages"].items() if "Python" in k]
    assert lang_hits == [1000]
    assert "docker" in summary["cloud_infra"] or "github_actions" in summary["cloud_infra"]
    assert summary["manifests"]
    assert isinstance(summary["key_dependencies"], list)
