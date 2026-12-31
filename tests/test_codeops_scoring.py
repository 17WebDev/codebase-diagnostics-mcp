"""Unit + fixture tests for CodeOps eight-pillar scoring."""

from __future__ import annotations

from pathlib import Path

import pytest

from codebase_diagnostics_mcp.models import Finding, Severity, ToolResult
from codebase_diagnostics_mcp.scoring.config import GRADE_THRESHOLDS, PILLAR_WEIGHTS, PILLARS
from codebase_diagnostics_mcp.scoring.engine import compute_codeops_scorecard, letter_grade
from codebase_diagnostics_mcp.scoring.metrics import (
    collect_local_git_churn,
    complexity_for_file,
    path_flags,
    python_cyclomatic,
    summarize_complexity,
)
from codebase_diagnostics_mcp.tools.full_audit import run_full_codebase_audit
from codebase_diagnostics_mcp.tools.report import build_report, generate_executive_report, to_html, to_markdown


def test_pillar_weights_sum_to_one():
    assert abs(sum(PILLAR_WEIGHTS.values()) - 1.0) < 1e-9
    assert len(PILLARS) == 8


@pytest.mark.parametrize(
    "score,expected",
    [
        (100, "A"),
        (90, "A"),
        (89.9, "B"),
        (80, "B"),
        (79.9, "C"),
        (70, "C"),
        (69.9, "D"),
        (60, "D"),
        (59.9, "F"),
        (38, "F"),
        (31, "F"),
        (47, "F"),
        (71, "C"),
        (0, "F"),
        (None, None),
    ],
)
def test_letter_grade_boundaries_match_historical_bands(score, expected):
    assert letter_grade(score) == expected
    # Historical calibration anchors stay in the documented bands.
    assert letter_grade(38) == "F"
    assert letter_grade(71) == "C"
    assert GRADE_THRESHOLDS["C"] == (70, 79)
    assert GRADE_THRESHOLDS["F"] == (0, 59)


def test_not_assessed_never_scored_as_zero():
    card = compute_codeops_scorecard({}, collect_git=False)
    assert card.overall_score is None
    assert card.overall_grade is None
    assert card.assessed_pillar_count == 0
    for pillar in card.pillars:
        assert pillar.assessed is False
        assert pillar.score is None
        assert pillar.grade is None
        assert pillar.reason or pillar.why
        # Critical invariant: missing data is not a zero.
        assert pillar.score != 0


def test_partial_modules_renormalize_weights():
    results = {
        "audit_codebase_health": ToolResult(
            tool="audit_codebase_health",
            summary={
                "ok": True,
                "health_score": 80,
                "bloated_file_count": 0,
                "legacy_path_count": 0,
            },
            findings=[],
        ),
        "assess_technical_debt": ToolResult(
            tool="assess_technical_debt",
            summary={
                "ok": True,
                "debt_score": 20,
                "todo_density_per_file": 0.5,
                "complexity_hotspot_count": 0,
                "complexity_mean": 4.0,
                "security_hotspot_hits": 0,
                "files_sampled": 5,
                "manifest_count": 1,
                "lockfile_count": 1,
            },
            findings=[],
        ),
    }
    card = compute_codeops_scorecard(results, collect_git=False)
    assert card.overall_score is not None
    assert card.weights_renormalized is True
    assessed = [p for p in card.pillars if p.assessed]
    assert len(assessed) >= 3
    delivery = next(p for p in card.pillars if p.id == "delivery_code_activity")
    assert delivery.assessed is False
    assert delivery.score is None
    assert "unavailable" in delivery.why.lower() or "not" in delivery.reason.lower() or delivery.reason


def test_finding_penalty_math_and_todo_density():
    results = {
        "assess_technical_debt": ToolResult(
            tool="assess_technical_debt",
            summary={
                "ok": True,
                "debt_score": 40,
                "todo_density_per_file": 0.0,
                "complexity_hotspot_count": 0,
                "complexity_mean": 3.0,
                "security_hotspot_hits": 0,
                "files_sampled": 3,
                "manifest_count": 2,
                "lockfile_count": 0,
            },
            findings=[
                Finding(
                    id="t1",
                    tool="assess_technical_debt",
                    category="todo_density",
                    severity=Severity.LOW,
                    title="todo",
                )
            ],
        )
    }
    card = compute_codeops_scorecard(results, collect_git=False)
    debt = next(p for p in card.pillars if p.id == "technical_debt")
    assert debt.assessed is True
    assert debt.score is not None
    # Zero TODO density should pull the todo check toward 100.
    todo_check = next(c for c in debt.checks if c.id == "todo_density")
    assert todo_check.assessed is True
    assert todo_check.score == 100.0
    lock = next(c for c in debt.checks if c.id == "lockfile_debt")
    assert lock.score == 30.0


def test_python_ast_complexity_and_path_flags():
    src = (
        "def f(x):\n"
        "    if x:\n"
        "        for i in x:\n"
        "            if i and i > 1:\n"
        "                return i\n"
        "    return 0\n"
    )
    score = python_cyclomatic(src)
    assert score is not None and score >= 3
    sample = complexity_for_file("mod.py", src)
    assert sample is not None
    stats = summarize_complexity([sample])
    assert stats.assessed is True
    flags = path_flags(["README.md", "docs/guide.md", "SECURITY.md", "src/app.py"])
    assert flags["has_readme"] is True
    assert flags["has_docs_dir"] is True
    assert flags["has_security_md"] is True


def test_local_git_churn_missing_is_not_zero(tmp_path: Path):
    stats = collect_local_git_churn(tmp_path)
    assert stats.assessed is False
    assert stats.hot_share is None
    assert stats.reason_if_missing


def test_fixture_repo_end_to_end_scorecard(mock_github):
    audit = run_full_codebase_audit("acme", "widgets")
    assert audit["summary"]["ok"] is True
    # Avoid depending on this checkout's git history for determinism.
    rep = build_report(collect_git=False)
    scorecard = rep["codeops_scorecard"]
    assert scorecard["assessed_pillar_count"] >= 6
    assert scorecard["overall_score"] is not None
    assert scorecard["overall_grade"] in {"A", "B", "C", "D", "F"}
    assert len(scorecard["pillars"]) == 8

    md = to_markdown(rep)
    html = to_html(rep)
    assert "## Engineering scorecard" in md
    assert "Maintainability" in md
    assert rep.get("scorecard", {}).get("overall_grade") == scorecard["overall_grade"]
    assert "codeops-scorecard" in html
    assert "Engineering scorecard" in html

    result = generate_executive_report(format="markdown")
    summary = result["summary"]
    assert summary["codeops_scorecard"]["overall_grade"] in {"A", "B", "C", "D", "F"}
    assert "Engineering scorecard" in summary["markdown"]
    assert summary.get("scorecard", {}).get("pillars")


def test_historical_calibration_metadata_present():
    card = compute_codeops_scorecard({}, collect_git=False)
    names = {row["name"] for row in card.calibration["historical_manual_audits"]}
    assert names == {"EDvera", "Maqui", "Rella", "Puberry", "Groove"}
