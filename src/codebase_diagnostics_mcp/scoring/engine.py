"""Compute CodeOps eight-pillar scores from module results + optional metrics.

Unavailable signals are marked ``not_assessed`` with a reason and excluded from
weighting. They are never coerced to zero.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Iterable, Mapping

from ..models import Finding, Severity, ToolResult
from .config import (
    BUS_FACTOR_GOOD,
    CHURN_HOT_SHARE_GOOD,
    CHURN_HOT_SHARE_ZERO,
    COMPLEXITY_GOOD_AT,
    COMPLEXITY_ZERO_AT,
    CYCLE_GOOD_HOURS,
    CYCLE_ZERO_HOURS,
    DEPLOY_GOOD_PER_MONTH,
    DEPLOY_ZERO_PER_MONTH,
    FINDING_PENALTY_CAP,
    GRADE_THRESHOLDS,
    PILLARS,
    REVIEW_GOOD_HOURS,
    REVIEW_ZERO_HOURS,
    SEVERITY_PENALTY,
    TODO_DENSITY_ZERO_AT,
    PillarDef,
)
from .metrics import (
    ComplexityStats,
    GitChurnStats,
    SecurityScanStats,
    collect_local_git_churn,
)


@dataclass
class CheckScore:
    id: str
    weight: float
    score: float | None
    assessed: bool
    reason: str
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PillarScore:
    id: str
    name: str
    weight: float
    score: float | None
    grade: str | None
    assessed: bool
    reason: str
    why: str
    checks: list[CheckScore] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "weight": self.weight,
            "score": self.score,
            "grade": self.grade,
            "assessed": self.assessed,
            "reason": self.reason,
            "why": self.why,
            "checks": [c.to_dict() for c in self.checks],
        }


@dataclass
class CodeOpsScorecard:
    overall_score: float | None
    overall_grade: str | None
    assessed_pillar_count: int
    total_pillar_count: int
    pillars: list[PillarScore]
    weights_renormalized: bool
    notes: list[str] = field(default_factory=list)
    calibration: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "overall_score": self.overall_score,
            "overall_grade": self.overall_grade,
            "assessed_pillar_count": self.assessed_pillar_count,
            "total_pillar_count": self.total_pillar_count,
            "weights_renormalized": self.weights_renormalized,
            "pillars": [p.to_dict() for p in self.pillars],
            "notes": list(self.notes),
            "calibration": dict(self.calibration),
        }


def letter_grade(score: float | None) -> str | None:
    """Map a 0–100 score to A–F using GRADE_THRESHOLDS. None stays not assessed."""
    if score is None:
        return None
    value = float(score)
    # Clamp for safety; thresholds are inclusive on both ends for A–D.
    if value >= GRADE_THRESHOLDS["A"][0]:
        return "A"
    if value >= GRADE_THRESHOLDS["B"][0]:
        return "B"
    if value >= GRADE_THRESHOLDS["C"][0]:
        return "C"
    if value >= GRADE_THRESHOLDS["D"][0]:
        return "D"
    return "F"


def _clamp(score: float) -> float:
    return round(max(0.0, min(100.0, float(score))), 1)


def _linear_good_to_zero(value: float, good_at: float, zero_at: float) -> float:
    """Map a metric where lower-or-equal-to good_at → 100 and zero_at → 0."""
    if zero_at == good_at:
        return 100.0 if value <= good_at else 0.0
    if value <= good_at:
        return 100.0
    if value >= zero_at:
        return 0.0
    return _clamp(100.0 * (zero_at - value) / (zero_at - good_at))


def _linear_higher_better(value: float, zero_at: float, good_at: float) -> float:
    if good_at == zero_at:
        return 100.0 if value >= good_at else 0.0
    if value <= zero_at:
        return 0.0
    if value >= good_at:
        return 100.0
    return _clamp(100.0 * (value - zero_at) / (good_at - zero_at))


def _module_map(results: Mapping[str, ToolResult | dict[str, Any]]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for name, result in results.items():
        if isinstance(result, ToolResult):
            out[name] = {
                "summary": dict(result.summary or {}),
                "findings": list(result.findings or []),
                "errors": list(result.errors or []),
            }
        elif isinstance(result, dict):
            summary = result.get("summary") if isinstance(result.get("summary"), dict) else {}
            findings = result.get("findings") or []
            out[name] = {
                "summary": dict(summary),
                "findings": findings,
                "errors": list(result.get("errors") or []),
            }
    return out


def _findings(modules: Mapping[str, dict[str, Any]], *tools: str) -> list[Any]:
    items: list[Any] = []
    for tool in tools:
        mod = modules.get(tool) or {}
        items.extend(mod.get("findings") or [])
    return items


def _finding_dicts(findings: Iterable[Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for f in findings:
        if isinstance(f, Finding):
            out.append(f.model_dump(mode="json"))
        elif isinstance(f, dict):
            out.append(f)
    return out


def _penalty_from_categories(findings: Iterable[Any], categories: set[str]) -> float:
    penalty = 0
    for f in _finding_dicts(findings):
        if f.get("category") not in categories:
            continue
        sev = str(f.get("severity") or Severity.INFO.value).lower()
        penalty += SEVERITY_PENALTY.get(sev, 1)
    return float(min(FINDING_PENALTY_CAP, penalty))


def _ok_summary(modules: Mapping[str, dict[str, Any]], tool: str) -> dict[str, Any] | None:
    mod = modules.get(tool)
    if not mod:
        return None
    summary = mod.get("summary") or {}
    if summary.get("ok") is False:
        return None
    # Treat empty error-only payloads as unavailable.
    if not summary and mod.get("errors"):
        return None
    return summary


def _weighted_checks(checks: list[CheckScore]) -> tuple[float | None, bool, str]:
    assessed = [c for c in checks if c.assessed and c.score is not None]
    if not assessed:
        reasons = [c.reason for c in checks if c.reason]
        return None, False, (reasons[0] if reasons else "no checks assessed")
    total_w = sum(c.weight for c in assessed)
    if total_w <= 0:
        return None, False, "check weights sum to zero"
    score = sum(float(c.score) * c.weight for c in assessed) / total_w
    return _clamp(score), True, ""


def _check(
    check_id: str,
    weight: float,
    score: float | None,
    *,
    assessed: bool,
    reason: str,
    detail: str = "",
) -> CheckScore:
    return CheckScore(
        id=check_id,
        weight=weight,
        score=_clamp(score) if (assessed and score is not None) else None,
        assessed=assessed and score is not None,
        reason=reason if not (assessed and score is not None) else "",
        detail=detail,
    )


def _pillar_result(pillar: PillarDef, checks: list[CheckScore], why: str) -> PillarScore:
    score, assessed, reason = _weighted_checks(checks)
    return PillarScore(
        id=pillar.id,
        name=pillar.name,
        weight=pillar.weight,
        score=score,
        grade=letter_grade(score) if assessed else None,
        assessed=assessed,
        reason="" if assessed else reason,
        why=why if assessed else (reason or why),
        checks=checks,
    )


def _score_maintainability(modules: Mapping[str, dict[str, Any]], pillar: PillarDef) -> PillarScore:
    weights = {c.id: c.weight for c in pillar.checks}
    checks: list[CheckScore] = []

    audit = _ok_summary(modules, "audit_codebase_health")
    if audit and "health_score" in audit:
        checks.append(
            _check(
                "health_score",
                weights["health_score"],
                float(audit["health_score"]),
                assessed=True,
                reason="",
                detail=f"health_score={audit['health_score']}",
            )
        )
    else:
        checks.append(
            _check(
                "health_score",
                weights["health_score"],
                None,
                assessed=False,
                reason="audit_codebase_health not run or health_score missing",
            )
        )

    if audit is not None or "audit_codebase_health" in modules:
        findings = _findings(modules, "audit_codebase_health")
        penalty = _penalty_from_categories(findings, {"legacy_hotspot", "repo_structure"})
        checks.append(
            _check(
                "legacy_drag",
                weights["legacy_drag"],
                100.0 - penalty,
                assessed=True,
                reason="",
                detail=f"finding_penalty={penalty}",
            )
        )
    else:
        checks.append(
            _check(
                "legacy_drag",
                weights["legacy_drag"],
                None,
                assessed=False,
                reason="audit_codebase_health not run",
            )
        )

    debt = _ok_summary(modules, "assess_technical_debt")
    if debt is not None:
        manifests = int(debt.get("manifest_count") or 0)
        locks = int(debt.get("lockfile_count") or 0)
        if manifests <= 0:
            score = 85.0  # no manifests → mild uncertainty, not a hard fail
            detail = "no dependency manifests"
        elif locks > 0:
            score = 100.0
            detail = f"lockfiles={locks}"
        else:
            score = 35.0
            detail = "manifests without lockfiles"
        checks.append(
            _check("dependency_hygiene", weights["dependency_hygiene"], score, assessed=True, reason="", detail=detail)
        )
    else:
        checks.append(
            _check(
                "dependency_hygiene",
                weights["dependency_hygiene"],
                None,
                assessed=False,
                reason="assess_technical_debt not run",
            )
        )

    refactor = _ok_summary(modules, "assess_refactor_vs_rebuild")
    if refactor and "keep_score" in refactor:
        checks.append(
            _check(
                "keep_pressure",
                weights["keep_pressure"],
                float(refactor["keep_score"]),
                assessed=True,
                reason="",
                detail=f"keep_score={refactor['keep_score']}",
            )
        )
    else:
        checks.append(
            _check(
                "keep_pressure",
                weights["keep_pressure"],
                None,
                assessed=False,
                reason="assess_refactor_vs_rebuild not run or keep_score missing",
            )
        )

    score, assessed, _ = _weighted_checks(checks)
    why = "Structure, legacy drag, dependency pins, and keep-vs-rewrite pressure."
    if assessed and score is not None:
        why = f"Maintainability {score:.0f}/100 from health, legacy, deps, and keep score."
    return _pillar_result(pillar, checks, why)


def _score_scalability(modules: Mapping[str, dict[str, Any]], pillar: PillarDef) -> PillarScore:
    weights = {c.id: c.weight for c in pillar.checks}
    checks: list[CheckScore] = []

    audit = _ok_summary(modules, "audit_codebase_health")
    debt = _ok_summary(modules, "assess_technical_debt")
    if audit is not None or debt is not None:
        bloat = int((audit or {}).get("bloated_file_count") or 0)
        hot = int((debt or {}).get("complexity_hotspot_count") or 0)
        penalty = min(FINDING_PENALTY_CAP, bloat * 8 + hot * 6)
        checks.append(
            _check(
                "bloat_pressure",
                weights["bloat_pressure"],
                100.0 - penalty,
                assessed=True,
                reason="",
                detail=f"bloated={bloat}, large_modules={hot}",
            )
        )
    else:
        checks.append(
            _check(
                "bloat_pressure",
                weights["bloat_pressure"],
                None,
                assessed=False,
                reason="audit/debt modules not run",
            )
        )

    stack = _ok_summary(modules, "inventory_tech_stack")
    if stack is not None:
        infra = stack.get("cloud_infra") or []
        if isinstance(infra, dict):
            infra_n = len(infra)
        else:
            infra_n = len(infra)
        # Some infra is good; none is neutral-low; many is fine.
        score = 55.0 + min(45.0, infra_n * 12.0)
        checks.append(
            _check(
                "infra_packaging",
                weights["infra_packaging"],
                score,
                assessed=True,
                reason="",
                detail=f"cloud_infra_count={infra_n}",
            )
        )
    else:
        checks.append(
            _check(
                "infra_packaging",
                weights["infra_packaging"],
                None,
                assessed=False,
                reason="inventory_tech_stack not run",
            )
        )

    refactor = _ok_summary(modules, "assess_refactor_vs_rebuild")
    if refactor and isinstance(refactor.get("rubric_factors"), dict):
        factors = refactor["rubric_factors"]
        scale = float(factors.get("scale") or 0) + float(factors.get("oversized_modules") or 0)
        # Rubric points are already capped; invert to quality.
        checks.append(
            _check(
                "scale_factor",
                weights["scale_factor"],
                100.0 - min(80.0, scale * 2.5),
                assessed=True,
                reason="",
                detail=f"scale_rubric={scale}",
            )
        )
    elif refactor is not None:
        rewrite = float(refactor.get("rewrite_score") or 0)
        checks.append(
            _check(
                "scale_factor",
                weights["scale_factor"],
                100.0 - min(80.0, rewrite * 0.5),
                assessed=True,
                reason="",
                detail=f"rewrite_score={rewrite}",
            )
        )
    else:
        checks.append(
            _check(
                "scale_factor",
                weights["scale_factor"],
                None,
                assessed=False,
                reason="assess_refactor_vs_rebuild not run",
            )
        )

    score, assessed, _ = _weighted_checks(checks)
    why = "File size headroom, infra packaging, and scale rubric."
    if assessed and score is not None:
        why = f"Scalability {score:.0f}/100 from bloat, infra, and scale pressure."
    return _pillar_result(pillar, checks, why)


def _score_readability(modules: Mapping[str, dict[str, Any]], pillar: PillarDef) -> PillarScore:
    weights = {c.id: c.weight for c in pillar.checks}
    checks: list[CheckScore] = []

    audit = _ok_summary(modules, "audit_codebase_health")
    if audit is not None:
        struct_pen = _penalty_from_categories(
            _findings(modules, "audit_codebase_health"), {"repo_structure"}
        )
        checks.append(
            _check(
                "structure_clarity",
                weights["structure_clarity"],
                100.0 - struct_pen,
                assessed=True,
                reason="",
                detail=f"structure_penalty={struct_pen}",
            )
        )
        legacy_pen = _penalty_from_categories(
            _findings(modules, "audit_codebase_health"), {"legacy_hotspot"}
        )
        checks.append(
            _check(
                "naming_clarity",
                weights["naming_clarity"],
                100.0 - legacy_pen,
                assessed=True,
                reason="",
                detail=f"legacy_penalty={legacy_pen}",
            )
        )
    else:
        checks.append(
            _check(
                "structure_clarity",
                weights["structure_clarity"],
                None,
                assessed=False,
                reason="audit_codebase_health not run",
            )
        )
        checks.append(
            _check(
                "naming_clarity",
                weights["naming_clarity"],
                None,
                assessed=False,
                reason="audit_codebase_health not run",
            )
        )

    debt = _ok_summary(modules, "assess_technical_debt")
    if debt is not None or audit is not None:
        hot = int((debt or {}).get("complexity_hotspot_count") or 0)
        bloat = int((audit or {}).get("bloated_file_count") or 0)
        penalty = min(FINDING_PENALTY_CAP, hot * 7 + bloat * 5)
        checks.append(
            _check(
                "module_size_clarity",
                weights["module_size_clarity"],
                100.0 - penalty,
                assessed=True,
                reason="",
                detail=f"hotspots={hot}, bloated={bloat}",
            )
        )
    else:
        checks.append(
            _check(
                "module_size_clarity",
                weights["module_size_clarity"],
                None,
                assessed=False,
                reason="audit/debt modules not run",
            )
        )

    score, assessed, _ = _weighted_checks(checks)
    why = "Tree clarity, naming, and module size."
    if assessed and score is not None:
        why = f"Readability {score:.0f}/100 from structure, naming, and module size."
    return _pillar_result(pillar, checks, why)


def _score_documentation(
    modules: Mapping[str, dict[str, Any]],
    pillar: PillarDef,
    extras: Mapping[str, Any],
) -> PillarScore:
    weights = {c.id: c.weight for c in pillar.checks}
    checks: list[CheckScore] = []
    diligence = _ok_summary(modules, "run_tech_due_diligence")

    has_readme = None
    has_docs = None
    has_security = extras.get("has_security_md")
    if diligence is not None:
        has_readme = bool(diligence.get("has_readme"))
        has_docs = bool(diligence.get("has_docs_dir"))
        if diligence.get("has_security_md") is not None and has_security is None:
            has_security = bool(diligence.get("has_security_md"))
    if extras.get("has_readme") is not None and has_readme is None:
        has_readme = bool(extras.get("has_readme"))
    if extras.get("has_docs_dir") is not None and has_docs is None:
        has_docs = bool(extras.get("has_docs_dir"))

    if has_readme is None:
        checks.append(
            _check("readme", weights["readme"], None, assessed=False, reason="documentation signals unavailable")
        )
    else:
        checks.append(
            _check(
                "readme",
                weights["readme"],
                100.0 if has_readme else 20.0,
                assessed=True,
                reason="",
                detail=f"has_readme={has_readme}",
            )
        )

    if has_docs is None:
        checks.append(
            _check("docs_dir", weights["docs_dir"], None, assessed=False, reason="docs/ signal unavailable")
        )
    else:
        checks.append(
            _check(
                "docs_dir",
                weights["docs_dir"],
                100.0 if has_docs else 35.0,
                assessed=True,
                reason="",
                detail=f"has_docs_dir={has_docs}",
            )
        )

    if has_security is None:
        checks.append(
            _check(
                "security_policy",
                weights["security_policy"],
                None,
                assessed=False,
                reason="SECURITY.md path not scanned",
            )
        )
    else:
        checks.append(
            _check(
                "security_policy",
                weights["security_policy"],
                100.0 if has_security else 40.0,
                assessed=True,
                reason="",
                detail=f"has_security_md={has_security}",
            )
        )

    score, assessed, _ = _weighted_checks(checks)
    why = "README, docs/, and security policy."
    if assessed and score is not None:
        why = f"Documentation {score:.0f}/100 from README/docs/security policy signals."
    return _pillar_result(pillar, checks, why)


def _score_technical_debt(modules: Mapping[str, dict[str, Any]], pillar: PillarDef) -> PillarScore:
    weights = {c.id: c.weight for c in pillar.checks}
    checks: list[CheckScore] = []
    debt = _ok_summary(modules, "assess_technical_debt")

    if debt and "debt_score" in debt:
        checks.append(
            _check(
                "debt_score_inverse",
                weights["debt_score_inverse"],
                100.0 - float(debt["debt_score"]),
                assessed=True,
                reason="",
                detail=f"debt_score={debt['debt_score']}",
            )
        )
    else:
        checks.append(
            _check(
                "debt_score_inverse",
                weights["debt_score_inverse"],
                None,
                assessed=False,
                reason="assess_technical_debt not run or debt_score missing",
            )
        )

    if debt and "todo_density_per_file" in debt:
        density = float(debt["todo_density_per_file"] or 0)
        checks.append(
            _check(
                "todo_density",
                weights["todo_density"],
                _linear_good_to_zero(density, 0.0, TODO_DENSITY_ZERO_AT),
                assessed=True,
                reason="",
                detail=f"todo_density_per_file={density}",
            )
        )
    else:
        checks.append(
            _check(
                "todo_density",
                weights["todo_density"],
                None,
                assessed=False,
                reason="TODO density not measured",
            )
        )

    if debt is not None:
        manifests = int(debt.get("manifest_count") or 0)
        locks = int(debt.get("lockfile_count") or 0)
        if manifests <= 0:
            score = 80.0
        elif locks > 0:
            score = 100.0
        else:
            score = 30.0
        checks.append(
            _check("lockfile_debt", weights["lockfile_debt"], score, assessed=True, reason="", detail=f"locks={locks}/{manifests}")
        )
    else:
        checks.append(
            _check(
                "lockfile_debt",
                weights["lockfile_debt"],
                None,
                assessed=False,
                reason="assess_technical_debt not run",
            )
        )

    score, assessed, _ = _weighted_checks(checks)
    why = "Debt score, TODO density, and lockfile gaps."
    if assessed and score is not None:
        why = f"Technical debt {score:.0f}/100 (TODO density + maintenance drag)."
    return _pillar_result(pillar, checks, why)


def _score_complexity(
    modules: Mapping[str, dict[str, Any]],
    pillar: PillarDef,
    complexity: ComplexityStats | None,
) -> PillarScore:
    weights = {c.id: c.weight for c in pillar.checks}
    checks: list[CheckScore] = []
    debt = _ok_summary(modules, "assess_technical_debt")
    audit = _ok_summary(modules, "audit_codebase_health")

    if debt is not None:
        hot = int(debt.get("complexity_hotspot_count") or 0)
        checks.append(
            _check(
                "hotspot_count",
                weights["hotspot_count"],
                100.0 - min(80.0, hot * 10.0),
                assessed=True,
                reason="",
                detail=f"complexity_hotspot_count={hot}",
            )
        )
    else:
        checks.append(
            _check(
                "hotspot_count",
                weights["hotspot_count"],
                None,
                assessed=False,
                reason="assess_technical_debt not run",
            )
        )

    # Prefer supplemental AST stats; fall back to debt summary field if present.
    mean = None
    detail = ""
    if complexity is not None and complexity.assessed:
        mean = float(complexity.mean or 0)
        detail = f"mean={mean}, method={complexity.method_summary}"
    elif debt and debt.get("complexity_mean") is not None:
        mean = float(debt["complexity_mean"])
        detail = f"mean={mean} (debt summary)"

    if mean is None:
        checks.append(
            _check(
                "ast_complexity",
                weights["ast_complexity"],
                None,
                assessed=False,
                reason="no complexity samples (AST/heuristic not run)",
            )
        )
    else:
        checks.append(
            _check(
                "ast_complexity",
                weights["ast_complexity"],
                _linear_good_to_zero(mean, COMPLEXITY_GOOD_AT, COMPLEXITY_ZERO_AT),
                assessed=True,
                reason="",
                detail=detail,
            )
        )

    if audit is not None:
        bloat = int(audit.get("bloated_file_count") or 0)
        checks.append(
            _check(
                "file_bloat_complexity",
                weights["file_bloat_complexity"],
                100.0 - min(80.0, bloat * 12.0),
                assessed=True,
                reason="",
                detail=f"bloated_file_count={bloat}",
            )
        )
    else:
        checks.append(
            _check(
                "file_bloat_complexity",
                weights["file_bloat_complexity"],
                None,
                assessed=False,
                reason="audit_codebase_health not run",
            )
        )

    score, assessed, _ = _weighted_checks(checks)
    why = "Hotspots, cyclomatic proxy, and file bloat."
    if assessed and score is not None:
        why = f"Complexity {score:.0f}/100 from hotspots and cyclomatic proxies."
    return _pillar_result(pillar, checks, why)


def _score_security(
    modules: Mapping[str, dict[str, Any]],
    pillar: PillarDef,
    extras: Mapping[str, Any],
    security: SecurityScanStats | None,
) -> PillarScore:
    weights = {c.id: c.weight for c in pillar.checks}
    checks: list[CheckScore] = []
    diligence = _ok_summary(modules, "run_tech_due_diligence")
    debt = _ok_summary(modules, "assess_technical_debt")

    if diligence is not None:
        liability = float(diligence.get("inheritance_liability_score") or 0)
        license_findings = _penalty_from_categories(
            _findings(modules, "run_tech_due_diligence"), {"license_risk"}
        )
        score = 100.0 - min(80.0, liability * 0.5 + license_findings)
        checks.append(
            _check(
                "license_risk",
                weights["license_risk"],
                score,
                assessed=True,
                reason="",
                detail=f"liability={liability}, license_penalty={license_findings}",
            )
        )
    else:
        checks.append(
            _check(
                "license_risk",
                weights["license_risk"],
                None,
                assessed=False,
                reason="run_tech_due_diligence not run",
            )
        )

    if security is not None and security.assessed:
        hits = security.total_hits
        checks.append(
            _check(
                "secret_hotspots",
                weights["secret_hotspots"],
                100.0 - min(90.0, hits * 18.0),
                assessed=True,
                reason="",
                detail=f"hits={hits} across {security.files_scanned} files",
            )
        )
    elif debt and debt.get("security_hotspot_hits") is not None:
        hits = int(debt.get("security_hotspot_hits") or 0)
        scanned = int(debt.get("files_sampled") or 0)
        if scanned <= 0:
            checks.append(
                _check(
                    "secret_hotspots",
                    weights["secret_hotspots"],
                    None,
                    assessed=False,
                    reason="security hotspot scan not run",
                )
            )
        else:
            checks.append(
                _check(
                    "secret_hotspots",
                    weights["secret_hotspots"],
                    100.0 - min(90.0, hits * 18.0),
                    assessed=True,
                    reason="",
                    detail=f"hits={hits}",
                )
            )
    else:
        checks.append(
            _check(
                "secret_hotspots",
                weights["secret_hotspots"],
                None,
                assessed=False,
                reason="security hotspot scan not run",
            )
        )

    if debt is not None:
        manifests = int(debt.get("manifest_count") or 0)
        locks = int(debt.get("lockfile_count") or 0)
        if manifests <= 0:
            score = 70.0
        elif locks > 0:
            score = 100.0
        else:
            score = 25.0
        checks.append(
            _check("dependency_pins", weights["dependency_pins"], score, assessed=True, reason="", detail=f"locks={locks}/{manifests}")
        )
    else:
        checks.append(
            _check(
                "dependency_pins",
                weights["dependency_pins"],
                None,
                assessed=False,
                reason="assess_technical_debt not run",
            )
        )

    has_security_md = extras.get("has_security_md")
    if has_security_md is None and diligence is not None and diligence.get("has_security_md") is not None:
        has_security_md = bool(diligence.get("has_security_md"))
    if has_security_md is None:
        checks.append(
            _check(
                "security_md",
                weights["security_md"],
                None,
                assessed=False,
                reason="SECURITY.md path not scanned",
            )
        )
    else:
        checks.append(
            _check(
                "security_md",
                weights["security_md"],
                100.0 if has_security_md else 45.0,
                assessed=True,
                reason="",
                detail=f"has_security_md={has_security_md}",
            )
        )

    score, assessed, _ = _weighted_checks(checks)
    why = "License, secrets, pins, and security policy."
    if assessed and score is not None:
        why = f"Security hotspots {score:.0f}/100 from license, secrets, and pins."
    return _pillar_result(pillar, checks, why)


def _score_delivery(
    modules: Mapping[str, dict[str, Any]],
    pillar: PillarDef,
    churn: GitChurnStats | None,
) -> PillarScore:
    weights = {c.id: c.weight for c in pillar.checks}
    checks: list[CheckScore] = []
    dora = _ok_summary(modules, "measure_dora_velocity")

    if dora and dora.get("avg_cycle_time_hours") is not None:
        hours = float(dora["avg_cycle_time_hours"])
        checks.append(
            _check(
                "cycle_time",
                weights["cycle_time"],
                _linear_good_to_zero(hours, CYCLE_GOOD_HOURS, CYCLE_ZERO_HOURS),
                assessed=True,
                reason="",
                detail=f"avg_cycle_time_hours={hours}",
            )
        )
    else:
        checks.append(
            _check(
                "cycle_time",
                weights["cycle_time"],
                None,
                assessed=False,
                reason="DORA cycle time unavailable (GitHub API not run or no merged PRs)",
            )
        )

    if dora and dora.get("avg_review_lag_hours") is not None:
        lag = float(dora["avg_review_lag_hours"])
        checks.append(
            _check(
                "review_cadence",
                weights["review_cadence"],
                _linear_good_to_zero(lag, REVIEW_GOOD_HOURS, REVIEW_ZERO_HOURS),
                assessed=True,
                reason="",
                detail=f"avg_review_lag_hours={lag}",
            )
        )
    else:
        checks.append(
            _check(
                "review_cadence",
                weights["review_cadence"],
                None,
                assessed=False,
                reason="DORA review cadence unavailable",
            )
        )

    if dora and dora.get("deploy_frequency_per_month_proxy") is not None:
        freq = float(dora["deploy_frequency_per_month_proxy"])
        checks.append(
            _check(
                "deploy_frequency",
                weights["deploy_frequency"],
                _linear_higher_better(freq, DEPLOY_ZERO_PER_MONTH, DEPLOY_GOOD_PER_MONTH),
                assessed=True,
                reason="",
                detail=f"deploy_frequency_per_month_proxy={freq}",
            )
        )
    else:
        checks.append(
            _check(
                "deploy_frequency",
                weights["deploy_frequency"],
                None,
                assessed=False,
                reason="DORA deploy frequency unavailable",
            )
        )

    if dora and dora.get("bus_factor_half_contributions") is not None:
        bus = float(dora["bus_factor_half_contributions"])
        top1 = float(dora.get("top_contributor_share") or 0)
        score = _linear_higher_better(bus, 1.0, float(BUS_FACTOR_GOOD))
        if top1 >= 0.85:
            score = min(score, 25.0)
        elif top1 >= 0.7:
            score = min(score, 45.0)
        checks.append(
            _check(
                "bus_factor",
                weights["bus_factor"],
                score,
                assessed=True,
                reason="",
                detail=f"bus_factor={bus}, top1={top1}",
            )
        )
    else:
        checks.append(
            _check(
                "bus_factor",
                weights["bus_factor"],
                None,
                assessed=False,
                reason="DORA bus factor unavailable",
            )
        )

    if churn is not None and churn.assessed and churn.hot_share is not None:
        checks.append(
            _check(
                "file_churn",
                weights["file_churn"],
                _linear_good_to_zero(float(churn.hot_share), CHURN_HOT_SHARE_GOOD, CHURN_HOT_SHARE_ZERO),
                assessed=True,
                reason="",
                detail=f"hot_share={churn.hot_share}, files={churn.files_touched}",
            )
        )
    else:
        reason = "local git churn not assessed"
        if churn is not None and churn.reason_if_missing:
            reason = churn.reason_if_missing
        checks.append(
            _check("file_churn", weights["file_churn"], None, assessed=False, reason=reason)
        )

    score, assessed, reason = _weighted_checks(checks)
    why = "PR cycle time, review cadence, deploys, bus factor, churn."
    if assessed and score is not None:
        why = f"Delivery {score:.0f}/100 from DORA velocity and/or local churn."
    elif not assessed:
        why = reason or "GitHub DORA and local git churn unavailable"
    return _pillar_result(pillar, checks, why)


_CALIBRATION = {
    "historical_manual_audits": [
        {"name": "EDvera", "score": 38, "grade": "F"},
        {"name": "Maqui", "score": 71, "grade": "C"},
        {"name": "Rella", "score": 71, "grade": "C"},
        {"name": "Puberry", "score": 47, "grade": "F"},
        {"name": "Groove", "score": 31, "grade": "F"},
    ],
    "note": (
        "Manual CodeOps audits (≈37 weighted checks) used the same A–F bands. "
        "This MCP remaps seven read-only modules onto eight pillars; overall "
        "scores are comparable in band (F ≤59, C 70–79) but not bit-identical "
        "to those historical sheet totals."
    ),
}


def compute_codeops_scorecard(
    results: Mapping[str, ToolResult | dict[str, Any]] | None = None,
    *,
    extras: Mapping[str, Any] | None = None,
    complexity: ComplexityStats | None = None,
    security: SecurityScanStats | None = None,
    git_churn: GitChurnStats | None = None,
    local_git_path: str | None = None,
    collect_git: bool = True,
) -> CodeOpsScorecard:
    """Build the eight-pillar scorecard.

    Parameters
    ----------
    results:
        ``state.RESULTS`` or a dict of tool name → ToolResult/payload.
    extras:
        Optional path flags: has_readme, has_docs_dir, has_security_md, …
    complexity / security:
        Optional supplemental metrics from sampled file texts.
    git_churn / local_git_path / collect_git:
        Local git churn only (no network). If ``git_churn`` is omitted and
        ``collect_git`` is true, attempts ``local_git_path`` or cwd.
    """
    modules = _module_map(results or {})
    extra = dict(extras or {})

    churn = git_churn
    if churn is None and collect_git:
        churn = collect_local_git_churn(local_git_path)

    by_id = {p.id: p for p in PILLARS}
    pillars = [
        _score_maintainability(modules, by_id["maintainability"]),
        _score_scalability(modules, by_id["scalability"]),
        _score_readability(modules, by_id["readability"]),
        _score_documentation(modules, by_id["documentation"], extra),
        _score_technical_debt(modules, by_id["technical_debt"]),
        _score_complexity(modules, by_id["complexity"], complexity),
        _score_security(modules, by_id["security_hotspots"], extra, security),
        _score_delivery(modules, by_id["delivery_code_activity"], churn),
    ]

    assessed = [p for p in pillars if p.assessed and p.score is not None]
    notes: list[str] = []
    for p in pillars:
        if not p.assessed:
            notes.append(f"{p.name}: not assessed — {p.reason or p.why}")

    if not assessed:
        return CodeOpsScorecard(
            overall_score=None,
            overall_grade=None,
            assessed_pillar_count=0,
            total_pillar_count=len(pillars),
            pillars=pillars,
            weights_renormalized=False,
            notes=notes or ["No pillars assessed"],
            calibration=dict(_CALIBRATION),
        )

    weight_sum = sum(p.weight for p in assessed)
    overall = sum(float(p.score) * p.weight for p in assessed) / weight_sum
    renormalized = len(assessed) < len(pillars)
    if renormalized:
        notes.append(
            f"Overall weights renormalized across {len(assessed)}/{len(pillars)} assessed pillars."
        )

    return CodeOpsScorecard(
        overall_score=_clamp(overall),
        overall_grade=letter_grade(overall),
        assessed_pillar_count=len(assessed),
        total_pillar_count=len(pillars),
        pillars=pillars,
        weights_renormalized=renormalized,
        notes=notes,
        calibration=dict(_CALIBRATION),
    )
