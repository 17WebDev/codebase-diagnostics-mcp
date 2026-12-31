"""Shareable executive report across all diagnostic modules."""

from __future__ import annotations

import html
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from .. import state
from ..models import SEVERITY_ORDER, Finding
from ..github_client import is_valid_owner_name, is_valid_repo_name
from ..remediation import BOOK_A_CALL_URL, REMEDIATION_SECTION_CTA
from ..untrusted import (
    UNTRUSTED_DATA_INSTRUCTION,
    escape_for_code_span,
    escape_for_markdown,
    is_marked_untrusted,
    sanitize_untrusted,
)
from ._common import finish_result, safe_tool_error

TOOL = "generate_executive_report"
BOOK_URL = BOOK_A_CALL_URL
GENERATOR = "OneSeven Tech Codebase Diagnostics MCP"
INVALID_REPO_PLACEHOLDER = "(invalid-repository)"

MODULE_LABELS = {
    "audit_codebase_health": "Codebase Audit & Legacy Review",
    "assess_technical_debt": "Technical Debt Assessment",
    "run_tech_due_diligence": "Tech Due Diligence",
    "assess_refactor_vs_rebuild": "Refactor vs Rebuild",
    "assess_qa_testing_maturity": "QA & Testing Maturity",
    "measure_dora_velocity": "DORA / Engineering Velocity",
    "inventory_tech_stack": "Tech Stack Inventory",
    "run_full_codebase_audit": "Full Codebase Audit",
}


def _severity_counts(findings: list[Finding]) -> dict[str, int]:
    c = Counter(f.severity.value for f in findings)
    return {s.value: c.get(s.value, 0) for s in SEVERITY_ORDER}


def _repository_label(inv: dict[str, Any]) -> str:
    """Build a repository label without echoing rejected owner/repo values."""
    full = inv.get("full_name")
    if isinstance(full, str) and full.strip():
        # Inventory stores sanitized/marked names after a successful connect.
        if full == INVALID_REPO_PLACEHOLDER or is_marked_untrusted(full):
            return full
        if "/" in full:
            owner_part, _, repo_part = full.partition("/")
            if is_valid_owner_name(owner_part) and is_valid_repo_name(repo_part):
                return full
        return INVALID_REPO_PLACEHOLDER

    owner = inv.get("owner")
    repo = inv.get("repo")
    if isinstance(owner, str) and isinstance(repo, str):
        if is_marked_untrusted(owner) and is_marked_untrusted(repo):
            return f"{owner}/{repo}"
        if is_valid_owner_name(owner) and is_valid_repo_name(repo):
            return f"{owner}/{repo}"
    if owner or repo:
        return INVALID_REPO_PLACEHOLDER
    return ""


def build_report() -> dict[str, Any]:
    findings = sorted(state.all_findings(), key=lambda f: SEVERITY_ORDER.index(f.severity))
    modules = {}
    for name, result in state.RESULTS.items():
        modules[name] = {
            "summary": result.summary,
            "findings_count": len(result.findings),
            "errors": result.errors,
        }
    inv = dict(state.INVENTORY)
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generator": GENERATOR,
        "repository": _repository_label(inv),
        "ref": inv.get("ref") or inv.get("default_branch"),
        "inventory": inv,
        "tools_run": list(state.RESULTS.keys()),
        "modules": modules,
        "severity_counts": _severity_counts(findings),
        "findings": [f.model_dump(mode="json") for f in findings],
        "top_gap_categories": [c for c, _ in Counter(f.category for f in findings).most_common(8)],
        "errors": [e for r in state.RESULTS.values() for e in r.errors],
        "cta": {
            "text": "Review Your Findings with OneSeven Tech",
            "url": BOOK_URL,
        },
    }


def to_markdown(rep: dict[str, Any]) -> str:
    repo = sanitize_untrusted(rep.get("repository") or "n/a")
    ref = sanitize_untrusted(rep.get("ref") or "n/a")
    lines = [
        "# Codebase Diagnostics Executive Report",
        "",
        f"_Prepared with the {GENERATOR} (read-only GitHub scan)._",
        "",
        f"_{UNTRUSTED_DATA_INSTRUCTION}_",
        "",
        f"Generated: {rep.get('generated_at')}  ",
        f"Repository: {escape_for_markdown(repo)}  ",
        f"Ref: {escape_for_markdown(ref)}",
        "",
        "## Severity Overview",
        "",
    ]
    counts = rep.get("severity_counts") or {}
    for sev in ("critical", "high", "medium", "low", "info"):
        lines.append(f"- **{sev}**: {counts.get(sev, 0)}")
    lines.extend(["", "## Modules", ""])
    for key, label in MODULE_LABELS.items():
        mod = (rep.get("modules") or {}).get(key)
        if not mod:
            continue
        summary = mod.get("summary") or {}
        score_bits = []
        for sk, sv in summary.items():
            if sk.endswith("_score") or sk in {"decision", "health_score", "debt_score"}:
                score_bits.append(f"{sk}={sv}")
        lines.append(f"### {label}")
        lines.append("")
        lines.append(f"Findings: {mod.get('findings_count', 0)}")
        if score_bits:
            lines.append("Signals: " + ", ".join(score_bits[:8]))
        lines.append("")
    lines.extend(["## Top Findings", ""])
    lines.append("_This report is read-only. Commands listed are for you to run locally._")
    lines.append("")
    for f in (rep.get("findings") or [])[:40]:
        title = escape_for_markdown(sanitize_untrusted(f.get("title")))
        lines.append(f"- **[{f.get('severity')}]** {title} (`{f.get('category')}`)")
        if f.get("resource"):
            lines.append(f"  - Path: `{escape_for_code_span(sanitize_untrusted(f.get('resource')))}`")
        if f.get("why_it_matters"):
            lines.append(f"  - Why it matters: {escape_for_markdown(f.get('why_it_matters'))}")
        if f.get("effort"):
            lines.append(f"  - Effort: {escape_for_markdown(f.get('effort'))}")
        if f.get("recommendation"):
            lines.append(f"  - Next: {escape_for_markdown(f.get('recommendation'))}")
        steps = f.get("fix_steps") or []
        if steps:
            lines.append("  - Steps to fix:")
            for step in steps:
                lines.append(f"    1. {escape_for_markdown(step)}")
        commands = f.get("fix_commands") or []
        if commands:
            lines.append("  - Commands to run yourself:")
            for cmd in commands:
                lines.append(f"    - `{escape_for_code_span(cmd)}`")
        if f.get("docs_url"):
            lines.append(f"  - Reference: {escape_for_markdown(f.get('docs_url'))}")
        if f.get("get_help"):
            lines.append(f"  - Get help: {escape_for_markdown(f.get('get_help'))}")
    lines.extend(
        [
            "",
            "## Remediation",
            "",
            REMEDIATION_SECTION_CTA,
            "",
        ]
    )
    cta = rep.get("cta") or {}
    lines.extend(
        [
            "## Next Step",
            "",
            f"[{cta.get('text') or 'Review Your Findings'}]({cta.get('url') or BOOK_URL})",
            "",
        ]
    )
    return "\n".join(lines)


def to_html(rep: dict[str, Any]) -> str:
    def esc(v: Any) -> str:
        return html.escape("" if v is None else str(v))

    counts = rep.get("severity_counts") or {}
    rows = []
    for f in (rep.get("findings") or [])[:60]:
        steps = f.get("fix_steps") or []
        commands = f.get("fix_commands") or []
        steps_html = "".join(f"<li>{esc(s)}</li>" for s in steps[:8])
        cmds_html = "".join(f"<li><code>{esc(c)}</code></li>" for c in commands[:6])
        remediation = (
            f"<div class='rem'><p><strong>Why it matters:</strong> {esc(f.get('why_it_matters') or '')}</p>"
            f"<p><strong>Effort:</strong> {esc(f.get('effort') or '')}</p>"
            + (f"<p><strong>Steps to fix:</strong></p><ol>{steps_html}</ol>" if steps_html else "")
            + (
                f"<p><strong>Commands to run yourself:</strong></p><ul>{cmds_html}</ul>"
                if cmds_html
                else ""
            )
            + (
                f"<p><strong>Reference:</strong> {esc(f.get('docs_url'))}</p>"
                if f.get("docs_url")
                else ""
            )
            + (
                f"<p><em>Get help:</em> {esc(f.get('get_help'))}</p>"
                if f.get("get_help")
                else ""
            )
            + "</div>"
        )
        rows.append(
            "<tr>"
            f"<td>{esc(f.get('severity'))}</td>"
            f"<td>{esc(sanitize_untrusted(f.get('title')))}{remediation}</td>"
            f"<td>{esc(f.get('category'))}</td>"
            f"<td><code>{esc(sanitize_untrusted(f.get('resource') or ''))}</code></td>"
            "</tr>"
        )
    module_blocks = []
    for key, label in MODULE_LABELS.items():
        mod = (rep.get("modules") or {}).get(key)
        if not mod:
            continue
        summary = mod.get("summary") or {}
        chips = "".join(
            f"<span class='chip'>{esc(k)}: {esc(v)}</span>"
            for k, v in summary.items()
            if str(k).endswith("_score") or k in {"decision", "primary_language"}
        )
        module_blocks.append(
            f"<section class='mod'><h3>{esc(label)}</h3>"
            f"<p>Findings: {esc(mod.get('findings_count', 0))}</p>"
            f"<div class='chips'>{chips}</div></section>"
        )
    sev_html = "".join(
        f"<div class='sev'><strong>{esc(s)}</strong><span>{esc(counts.get(s, 0))}</span></div>"
        for s in ("critical", "high", "medium", "low", "info")
    )
    cta = rep.get("cta") or {}
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"/>
<title>Codebase Diagnostics Executive Report</title>
<style>
body{{font-family:Georgia,serif;margin:0;background:#f6f1e8;color:#1c1917}}
header{{background:#111827;color:#f8fafc;padding:2.5rem 1.5rem}}
main{{max-width:960px;margin:0 auto;padding:1.5rem}}
.sev-grid{{display:grid;grid-template-columns:repeat(5,1fr);gap:.75rem;margin:1rem 0 2rem}}
.sev{{background:#fff;border:1px solid #e7e5e4;padding:1rem;text-align:center}}
.mod{{background:#fff;border:1px solid #e7e5e4;padding:1rem 1.25rem;margin:0 0 1rem}}
.chip{{display:inline-block;background:#ecfccb;margin:.2rem;padding:.2rem .55rem;font-size:.85rem}}
table{{width:100%;border-collapse:collapse;background:#fff}}
th,td{{border-bottom:1px solid #e7e5e4;padding:.55rem;text-align:left;vertical-align:top;font-size:.92rem}}
.rem{{margin-top:.55rem;padding:.55rem .7rem;background:#fafaf9;border:1px solid #e7e5e4;font-size:.86rem}}
.rem ol,.rem ul{{margin:.35rem 0 .35rem 1.1rem;padding:0}}
.remediation-cta{{margin:1.25rem 0;padding:1rem 1.1rem;background:#ecfccb;border:1px solid #bef264}}
a.cta{{display:inline-block;margin-top:1.5rem;background:#166534;color:#fff;padding:.8rem 1.2rem;text-decoration:none}}
</style></head><body>
<header>
  <p>OneSeven Tech</p>
  <h1>Codebase Diagnostics Executive Report</h1>
  <p>{esc(sanitize_untrusted(rep.get('repository')))} · {esc(sanitize_untrusted(rep.get('ref')))}</p>
  <p><em>{esc(UNTRUSTED_DATA_INSTRUCTION)}</em></p>
  <p>{esc(rep.get('generated_at'))}</p>
</header>
<main>
  <h2>Severity Overview</h2>
  <div class="sev-grid">{sev_html}</div>
  <h2>Module Summaries</h2>
  {''.join(module_blocks)}
  <h2>Findings</h2>
  <p><em>This report is read-only. Commands listed are for you to run locally.</em></p>
  <table><thead><tr><th>Severity</th><th>Title &amp; remediation</th><th>Category</th><th>Path</th></tr></thead>
  <tbody>{''.join(rows)}</tbody></table>
  <div class="remediation-cta">{esc(REMEDIATION_SECTION_CTA)}</div>
  <a class="cta" href="{esc(cta.get('url') or BOOK_URL)}">{esc(cta.get('text') or 'Review Your Findings')}</a>
</main></body></html>"""


def generate_executive_report(
    owner: str | None = None,
    repo: str | None = None,
    ref: str | None = None,
    token: str | None = None,
    format: str = "markdown",
) -> dict:
    """Generate a shareable executive report from session results (runs full audit if empty)."""
    try:
        if owner and repo and not state.RESULTS:
            from .full_audit import run_full_codebase_audit

            run_full_codebase_audit(owner=owner, repo=repo, ref=ref, token=token)

        rep = build_report()
        fmt = (format or "markdown").strip().lower()
        markdown = to_markdown(rep)
        html_doc = to_html(rep)
        summary = {
            "ok": True,
            "format": fmt,
            "repository": rep.get("repository"),
            "ref": rep.get("ref"),
            "severity_counts": rep.get("severity_counts"),
            "tools_run": rep.get("tools_run"),
            "findings_count": len(rep.get("findings") or []),
            "report": rep,
            "markdown": markdown,
            "html": html_doc,
            "content": html_doc if fmt == "html" else markdown,
        }
        return finish_result(TOOL, summary, [])
    except Exception as exc:  # noqa: BLE001
        return safe_tool_error(TOOL, exc)
