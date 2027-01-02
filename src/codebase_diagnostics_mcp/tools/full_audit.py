"""Combined full codebase audit across all seven diagnostic modules."""

from __future__ import annotations

from ..github_client import GitHubError, validate_owner_repo, validate_ref
from .audit import audit_codebase_health
from .debt import assess_technical_debt
from .diligence import run_tech_due_diligence
from .dora import measure_dora_velocity
from .qa import assess_qa_testing_maturity
from .refactor import assess_refactor_vs_rebuild
from .stack import inventory_tech_stack
from ._common import finish_result, safe_tool_error

TOOL = "run_full_codebase_audit"
INVALID_REPO_PLACEHOLDER = "(invalid-repository)"

MODULE_RUNNERS = (
    ("audit_codebase_health", audit_codebase_health),
    ("assess_technical_debt", assess_technical_debt),
    ("run_tech_due_diligence", run_tech_due_diligence),
    ("assess_refactor_vs_rebuild", assess_refactor_vs_rebuild),
    ("assess_qa_testing_maturity", assess_qa_testing_maturity),
    ("measure_dora_velocity", measure_dora_velocity),
    ("inventory_tech_stack", inventory_tech_stack),
)


def run_full_codebase_audit(
    owner: str,
    repo: str,
    ref: str | None = None,
    token: str | None = None,
) -> dict:
    """Run all seven diagnostic modules and return an aggregated payload."""
    try:
        # Never echo rejected owner/repo into summaries or downstream reports.
        try:
            safe_owner, safe_repo = validate_owner_repo(owner, repo)
            display_name = f"{safe_owner}/{safe_repo}"
        except GitHubError:
            display_name = INVALID_REPO_PLACEHOLDER
            safe_owner, safe_repo = owner, repo

        try:
            safe_ref = validate_ref(ref)
        except GitHubError:
            safe_ref = None

        modules: dict[str, dict] = {}
        errors: list[str] = []
        warnings: list[str] = []
        finding_total = 0
        hard_failure = False
        for name, runner in MODULE_RUNNERS:
            result = runner(owner=safe_owner, repo=safe_repo, ref=ref, token=token)
            modules[name] = result
            finding_total += int(result.get("findings_count") or len(result.get("findings") or []))
            module_summary = result.get("summary") or {}
            # Only hard module failures (ok=False) become aggregate errors / ok=False.
            if module_summary.get("ok") is False:
                hard_failure = True
                for err in result.get("errors") or []:
                    errors.append(f"{name}: {err}")
                if module_summary.get("error"):
                    errors.append(f"{name}: {module_summary.get('error')}")
            else:
                # Mild partials / optional fetch noise stay as warnings.
                for warn in result.get("warnings") or module_summary.get("warnings") or []:
                    warnings.append(f"{name}: {warn}")
                for err in result.get("errors") or []:
                    warnings.append(f"{name}: {err}")

        scores = {}
        for name, result in modules.items():
            summary = result.get("summary") or {}
            for key in (
                "health_score",
                "debt_score",
                "plugin_readiness_score",
                "keep_score",
                "rewrite_score",
                "qa_maturity_score",
                "inheritance_liability_score",
                "maintenance_drag_score",
            ):
                if key in summary:
                    scores[f"{name}.{key}"] = summary[key]

        summary = {
            "ok": not hard_failure,
            "partial": bool(warnings) or hard_failure,
            "full_name": display_name,
            "ref": safe_ref,
            "modules_run": list(modules.keys()),
            "findings_total": finding_total,
            "scores": scores,
            "modules": {
                k: {
                    "summary": v.get("summary"),
                    "findings_count": v.get("findings_count"),
                    "errors": v.get("errors"),
                    "warnings": v.get("warnings"),
                }
                for k, v in modules.items()
            },
        }
        # Aggregate findings lightly (cap) for the combined tool payload
        findings = []
        for result in modules.values():
            findings.extend(result.get("findings") or [])
        # finish_result expects Finding models; store summary only and return embedded modules
        payload = finish_result(TOOL, summary, [], errors=errors or None, warnings=warnings or None)
        payload["modules"] = modules
        payload["findings"] = findings[:200]
        payload["findings_count"] = finding_total
        return payload
    except Exception as exc:  # noqa: BLE001
        return safe_tool_error(TOOL, exc)
