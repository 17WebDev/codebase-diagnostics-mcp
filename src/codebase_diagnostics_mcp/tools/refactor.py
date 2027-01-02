"""Module 4: Refactor vs Rebuild Assessment."""

from __future__ import annotations

from typing import Annotated

from pydantic import Field

from ..models import Severity
from ._common import (
    OWNER_DESC,
    REF_DESC,
    REPO_DESC,
    TOKEN_DESC,
    blob_paths,
    connect_repo,
    file_size_map,
    finish_result,
    finding,
    is_source_file,
    is_test_path,
    safe_tool_error,
    LEGACY_HINTS,
)

TOOL = "assess_refactor_vs_rebuild"


def assess_refactor_vs_rebuild(
    owner: Annotated[str, Field(description=OWNER_DESC)],
    repo: Annotated[str, Field(description=REPO_DESC)],
    ref: Annotated[str | None, Field(description=REF_DESC)] = None,
    token: Annotated[str | None, Field(description=TOKEN_DESC)] = None,
) -> dict:
    """Recommend keep-and-refactor vs rewrite with a scored rubric and 90-day stabilization estimate.

    Use when deciding whether to invest in the current codebase or rebuild.
    Prefer ``assess_technical_debt`` or ``assess_qa_testing_maturity`` when you
    only need debt or test signals; use ``run_full_codebase_audit`` for the full
    pack before ``generate_executive_report``.

    Reads tree metadata, test ratios, and Actions workflows via the read-only
    GitHub API. Auth: optional read-only ``token``, or hosted GitHub sign-in for
    private repos.

    Returns a keep/hybrid/rebuild leaning decision, factor scores, and findings.
    Typical cost: light–medium (tree + workflows); usually a few seconds.
    """
    try:
        client, meta, tree = connect_repo(owner, repo, ref=ref, token=token)
        paths = blob_paths(tree)
        sizes = file_size_map(tree)
        source = [p for p in paths if is_source_file(p)]
        tests = [p for p in paths if is_test_path(p)]
        findings = []

        legacy = [p for p in paths if any(h in p.lower() for h in LEGACY_HINTS)]
        large = [p for p, s in sizes.items() if is_source_file(p) and s >= 100_000]
        test_ratio = round(len(tests) / max(1, len(source)), 3)
        workflows = []
        try:
            workflows = client.list_workflows(owner, repo)
        except Exception:
            workflows = []

        # Rubric factors (higher = prefer rewrite)
        factors = {
            "legacy_density": min(25, len(legacy)),
            "oversized_modules": min(20, len(large) * 2),
            "weak_tests": 20 if test_ratio < 0.15 else (10 if test_ratio < 0.35 else 0),
            "missing_ci": 15 if not workflows else 0,
            "archive_or_stale": 10 if meta.get("archived") else 0,
            "scale": 10 if len(source) > 800 else (5 if len(source) > 300 else 0),
        }
        rewrite_score = min(100, sum(factors.values()))
        keep_score = max(0, 100 - rewrite_score)

        if rewrite_score >= 65:
            decision = "Rebuild / Rewrite leaning"
            severity = Severity.HIGH
        elif rewrite_score >= 40:
            decision = "Hybrid: stabilize then strangler-refactor"
            severity = Severity.MEDIUM
        else:
            decision = "Keep & Refactor"
            severity = Severity.LOW

        findings.append(
            finding(
                tool=TOOL,
                fid="decision:primary",
                category="keep_vs_rewrite",
                severity=severity,
                title=decision,
                detail=f"Rewrite pressure score={rewrite_score}; keep score={keep_score}",
                recommendation="Validate with product roadmap and bus-factor before committing to a rewrite.",
            )
        )
        if test_ratio < 0.2:
            findings.append(
                finding(
                    tool=TOOL,
                    fid="risk:tests",
                    category="risk_factor",
                    severity=Severity.HIGH,
                    title="Low test-to-source ratio increases rewrite/refactor risk",
                    detail=f"test_ratio={test_ratio}",
                    recommendation="Budget characterization tests in the first 30 days of stabilization.",
                )
            )
        if not workflows:
            findings.append(
                finding(
                    tool=TOOL,
                    fid="risk:ci",
                    category="risk_factor",
                    severity=Severity.MEDIUM,
                    title="No GitHub Actions workflows detected",
                    recommendation="Stand up CI before large refactors.",
                )
            )

        # 90-day stabilization estimate (person-weeks heuristic)
        base_weeks = 4 + len(source) // 150 + len(large) + (2 if test_ratio < 0.2 else 0)
        person_weeks = min(48, max(6, base_weeks))
        estimate = {
            "person_weeks": person_weeks,
            "calendar_days_3_engineers": round(person_weeks / 3 * 7),
            "phases": [
                {"days": "0-30", "focus": "Characterization tests, CI, dependency freeze, critical hotspot triage"},
                {"days": "31-60", "focus": "Strangler extractions / modular boundaries around high-churn paths"},
                {"days": "61-90", "focus": "Debt burn-down, docs, plug-in seams, release hardening"},
            ],
        }

        summary = {
            "ok": True,
            "full_name": meta.get("full_name") or f"{owner}/{repo}",
            "decision": decision,
            "keep_score": keep_score,
            "rewrite_score": rewrite_score,
            "rubric_factors": factors,
            "source_file_count": len(source),
            "test_file_count": len(tests),
            "test_to_source_ratio": test_ratio,
            "legacy_path_count": len(legacy),
            "large_module_count": len(large),
            "workflow_count": len(workflows),
            "stabilization_90_day": estimate,
        }
        return finish_result(TOOL, summary, findings)
    except Exception as exc:  # noqa: BLE001
        return safe_tool_error(TOOL, exc)
