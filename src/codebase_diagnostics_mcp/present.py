"""Present tool results as Markdown text + compact structuredContent."""

from __future__ import annotations

from typing import Any

from mcp.types import CallToolResult, TextContent

from .remediation import BOOK_A_CALL_URL, CTA_TEXT, REMEDIATION_SECTION_CTA
from .ui import DASHBOARD_URI
from .untrusted import (
    UNTRUSTED_DATA_INSTRUCTION,
    escape_for_code_span,
    escape_for_markdown,
    sanitize_untrusted,
)

_MAX_FINDINGS = 50

REVIEW_FINDINGS_URL = BOOK_A_CALL_URL
REVIEW_FINDINGS_TEXT = CTA_TEXT

RESULT_META = {
    "ui": {"resourceUri": DASHBOARD_URI},
    "ui/resourceUri": DASHBOARD_URI,
    "openai/outputTemplate": DASHBOARD_URI,
}


def _escape_md(text: Any) -> str:
    return escape_for_markdown(text)


def _escape_code(text: Any) -> str:
    return escape_for_code_span(text)


def _severity_rank(sev: str) -> int:
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return order.get(str(sev).lower(), 9)


def _cap_findings(findings: list[Any] | None, limit: int = _MAX_FINDINGS) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for f in findings or []:
        if isinstance(f, dict):
            items.append(f)
        else:
            dump = getattr(f, "model_dump", None)
            items.append(dump(mode="json") if callable(dump) else {"title": str(f)})
    items.sort(key=lambda f: (_severity_rank(f.get("severity", "")), f.get("title") or ""))
    compact: list[dict[str, Any]] = []
    for f in items[:limit]:
        resource = f.get("resource") or f.get("path")
        title = f.get("title")
        fix_steps = [str(s) for s in (f.get("fix_steps") or []) if str(s).strip()]
        fix_commands = [str(s) for s in (f.get("fix_commands") or []) if str(s).strip()]
        compact.append(
            {
                "severity": f.get("severity"),
                "title": sanitize_untrusted(title) if title is not None else title,
                "category": f.get("category"),
                "resource": sanitize_untrusted(resource) if resource is not None else None,
                "recommendation": (f.get("recommendation") or "")[:240] or None,
                "why_it_matters": (f.get("why_it_matters") or "")[:400] or None,
                "fix_steps": fix_steps[:12] or None,
                "fix_commands": fix_commands[:8] or None,
                "docs_url": f.get("docs_url") or None,
                "effort": f.get("effort") or None,
                "get_help": (f.get("get_help") or "")[:320] or None,
            }
        )
    return compact


def _findings_table(findings: list[dict[str, Any]]) -> list[str]:
    if not findings:
        return ["_No findings._", ""]
    lines = ["| Severity | Title | Path | Effort |", "|---|---|---|---|"]
    for f in findings[:25]:
        lines.append(
            f"| {_escape_md(f.get('severity'))} | {_escape_md(f.get('title'))} | "
            f"`{_escape_code(f.get('resource') or '')}` | {_escape_md(f.get('effort') or '')} |"
        )
    lines.append("")
    return lines


def _remediation_details(findings: list[dict[str, Any]]) -> list[str]:
    if not findings:
        return []
    lines = ["### How to fix", ""]
    lines.append("_This tool is read-only. Commands below are for you to run locally._")
    lines.append("")
    for idx, f in enumerate(findings[:15], start=1):
        title = _escape_md(f.get("title") or "Finding")
        sev = _escape_md(f.get("severity") or "")
        lines.append(f"#### {idx}. [{sev}] {title}")
        lines.append("")
        if f.get("resource"):
            lines.append(f"- **Where:** `{_escape_code(f.get('resource'))}`")
        if f.get("why_it_matters"):
            lines.append(f"- **Why it matters:** {_escape_md(f.get('why_it_matters'))}")
        if f.get("effort"):
            lines.append(f"- **Effort:** {_escape_md(f.get('effort'))}")
        steps = f.get("fix_steps") or []
        if steps:
            lines.append("- **Steps to fix:**")
            for step in steps:
                lines.append(f"  1. {_escape_md(step)}")
        commands = f.get("fix_commands") or []
        if commands:
            lines.append("- **Commands to run yourself:**")
            for cmd in commands:
                lines.append(f"  - `{_escape_code(cmd)}`")
        if f.get("docs_url"):
            lines.append(f"- **Reference:** {_escape_md(f.get('docs_url'))}")
        if f.get("get_help"):
            lines.append(f"- **Get help:** {_escape_md(f.get('get_help'))}")
        lines.append("")
    lines.append(REMEDIATION_SECTION_CTA)
    lines.append("")
    return lines


def _cta_block() -> list[str]:
    return ["", f"**{REVIEW_FINDINGS_TEXT}:** [{REVIEW_FINDINGS_URL}]({REVIEW_FINDINGS_URL})", ""]


def _markdown_for(kind: str, data: dict[str, Any], findings: list[dict[str, Any]]) -> str:
    summary = data.get("summary") if isinstance(data.get("summary"), dict) else data
    title = {
        "audit": "Codebase Health Audit",
        "debt": "Technical Debt Assessment",
        "diligence": "Tech Due Diligence",
        "refactor": "Refactor vs Rebuild",
        "qa": "QA & Testing Maturity",
        "dora": "DORA / Engineering Velocity",
        "stack": "Tech Stack Inventory",
        "full_audit": "Full Codebase Audit",
        "report": "Executive Report",
    }.get(kind, kind.replace("_", " ").title())

    lines = [f"## {title}", "", f"_{UNTRUSTED_DATA_INSTRUCTION}_", ""]
    if summary.get("full_name") or summary.get("repository"):
        repo_label = summary.get("full_name") or summary.get("repository")
        lines.append(f"Repository: `{_escape_code(sanitize_untrusted(repo_label))}`")
        lines.append("")

    interesting = [
        (k, v)
        for k, v in summary.items()
        if k
        in {
            "health_score",
            "debt_score",
            "maintenance_drag_score",
            "plugin_readiness_score",
            "inheritance_liability_score",
            "keep_score",
            "rewrite_score",
            "decision",
            "qa_maturity_score",
            "test_to_source_ratio",
            "bus_factor_half_contributions",
            "avg_cycle_time_hours",
            "deploy_frequency_per_month_proxy",
            "primary_language",
            "frameworks",
            "databases",
            "cloud_infra",
            "findings_total",
            "findings_count",
            "overall_score",
            "overall_grade",
        }
        or str(k).endswith("_score")
    ]
    scorecard = summary.get("codeops_scorecard")
    if isinstance(scorecard, dict) and scorecard.get("overall_grade") is not None:
        interesting.insert(
            0,
            ("codeops_overall", f"{scorecard.get('overall_score')}/{scorecard.get('overall_grade')}"),
        )
    if interesting:
        lines.append("### Key signals")
        lines.append("")
        for k, v in interesting[:16]:
            lines.append(f"- **{k}**: `{_escape_code(v)}`")
        lines.append("")

    if kind == "report" and summary.get("content"):
        # Prefer embedded markdown content for executive report.
        content = summary.get("markdown") or summary.get("content")
        if isinstance(content, str) and content.strip():
            return content

    lines.append("### Findings")
    lines.append("")
    lines.extend(_findings_table(findings))
    lines.extend(_remediation_details(findings))
    lines.extend(_cta_block())
    return "\n".join(lines)


def present_tool_result(kind: str, raw: Any) -> CallToolResult | dict[str, Any]:
    if isinstance(raw, CallToolResult):
        return raw
    data = raw if isinstance(raw, dict) else {"value": raw}
    findings = _cap_findings(data.get("findings"))
    summary_obj = data.get("summary") if isinstance(data.get("summary"), dict) else data
    structured = {
        "kind": kind,
        "summary": summary_obj,
        "findings": findings,
        "findings_count": data.get("findings_count", len(findings)),
        "errors": data.get("errors") or [],
        "cta": {"text": REVIEW_FINDINGS_TEXT, "url": REVIEW_FINDINGS_URL},
        "remediation_cta": REMEDIATION_SECTION_CTA,
    }
    if "modules" in data:
        structured["modules"] = data.get("modules")
    # Promote report fields the MCP Apps dashboard reads at the top level.
    if kind == "report" and isinstance(summary_obj, dict):
        if summary_obj.get("severity_counts") is not None:
            structured["severity_counts"] = summary_obj.get("severity_counts")
        scorecard = summary_obj.get("codeops_scorecard")
        if scorecard is None and isinstance(summary_obj.get("report"), dict):
            scorecard = summary_obj["report"].get("codeops_scorecard")
        if scorecard is not None:
            structured["codeops_scorecard"] = scorecard
        pdf_scorecard = summary_obj.get("scorecard")
        if pdf_scorecard is None and isinstance(summary_obj.get("report"), dict):
            pdf_scorecard = summary_obj["report"].get("scorecard")
        if pdf_scorecard is not None:
            structured["scorecard"] = pdf_scorecard
        if summary_obj.get("overall_grade") is not None:
            structured["overall_grade"] = summary_obj.get("overall_grade")
        nested_findings = summary_obj.get("findings")
        if not findings and isinstance(nested_findings, list):
            structured["findings"] = _cap_findings(nested_findings)
            structured["findings_count"] = len(nested_findings)
    text = _markdown_for(kind, data, findings)
    try:
        return CallToolResult(
            content=[TextContent(type="text", text=text)],
            structuredContent=structured,
            meta=RESULT_META,
        )
    except Exception:
        return {
            "content": [{"type": "text", "text": text}],
            "structuredContent": structured,
            "_meta": RESULT_META,
        }
