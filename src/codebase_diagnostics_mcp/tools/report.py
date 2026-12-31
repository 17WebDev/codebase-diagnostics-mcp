"""Shareable executive report across all diagnostic modules."""

from __future__ import annotations

import html
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from .. import state
from ..models import SEVERITY_ORDER, Finding
from ..github_client import is_valid_owner_name, is_valid_repo_name
from ..scoring import compute_codeops_scorecard
from ..untrusted import (
    UNTRUSTED_DATA_INSTRUCTION,
    escape_for_code_span,
    escape_for_markdown,
    is_marked_untrusted,
    sanitize_untrusted,
)
from ._common import finish_result, safe_tool_error

TOOL = "generate_executive_report"
BOOK_URL = "https://www.oneseventech.com/call"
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


def _extras_from_modules() -> dict[str, Any]:
    """Pull path-flag extras for scoring from module summaries when present."""
    extras: dict[str, Any] = {}
    diligence = state.RESULTS.get("run_tech_due_diligence")
    if diligence and isinstance(diligence.summary, dict):
        for key in ("has_readme", "has_docs_dir", "has_security_md", "has_dependabot"):
            if key in diligence.summary:
                extras[key] = diligence.summary[key]
    return extras


def build_report(*, collect_git: bool = True, local_git_path: str | None = None) -> dict[str, Any]:
    findings = sorted(state.all_findings(), key=lambda f: SEVERITY_ORDER.index(f.severity))
    modules = {}
    for name, result in state.RESULTS.items():
        modules[name] = {
            "summary": result.summary,
            "findings_count": len(result.findings),
            "errors": result.errors,
        }
    inv = dict(state.INVENTORY)
    scorecard = compute_codeops_scorecard(
        state.RESULTS,
        extras=_extras_from_modules(),
        collect_git=collect_git,
        local_git_path=local_git_path,
    )
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generator": GENERATOR,
        "repository": _repository_label(inv),
        "ref": inv.get("ref") or inv.get("default_branch"),
        "inventory": inv,
        "tools_run": list(state.RESULTS.keys()),
        "modules": modules,
        "codeops_scorecard": scorecard.to_dict(),
        "severity_counts": _severity_counts(findings),
        "findings": [f.model_dump(mode="json") for f in findings],
        "top_gap_categories": [c for c, _ in Counter(f.category for f in findings).most_common(8)],
        "errors": [e for r in state.RESULTS.values() for e in r.errors],
        "cta": {
            "text": "Review Your Findings with OneSeven Tech",
            "url": BOOK_URL,
        },
    }


def _scorecard_markdown(scorecard: dict[str, Any] | None) -> list[str]:
    if not scorecard:
        return []
    lines = [
        "## CodeOps Scorecard",
        "",
    ]
    overall = scorecard.get("overall_score")
    grade = scorecard.get("overall_grade")
    if overall is None or grade is None:
        lines.append("_Overall grade not assessed — insufficient pillar data._")
    else:
        assessed = scorecard.get("assessed_pillar_count")
        total = scorecard.get("total_pillar_count")
        lines.append(f"**Overall: {overall}/100 ({grade})** — {assessed}/{total} pillars assessed.")
    lines.extend(
        [
            "",
            "| Pillar | Score | Grade | Why |",
            "|---|---:|:---:|---|",
        ]
    )
    for pillar in scorecard.get("pillars") or []:
        if pillar.get("assessed") and pillar.get("score") is not None:
            score_cell = str(pillar.get("score"))
            grade_cell = pillar.get("grade") or "—"
        else:
            score_cell = "n/a"
            grade_cell = "—"
        why = escape_for_markdown(pillar.get("why") or pillar.get("reason") or "")
        lines.append(
            f"| {escape_for_markdown(pillar.get('name'))} | {score_cell} | {grade_cell} | {why} |"
        )
    notes = scorecard.get("notes") or []
    if notes:
        lines.append("")
        for note in notes[:6]:
            lines.append(f"- _{escape_for_markdown(note)}_")
    lines.append("")
    return lines


def _scorecard_html(scorecard: dict[str, Any] | None, esc) -> str:
    if not scorecard:
        return ""
    overall = scorecard.get("overall_score")
    grade = scorecard.get("overall_grade")
    if overall is None or grade is None:
        headline = "<p><em>Overall grade not assessed — insufficient pillar data.</em></p>"
    else:
        headline = (
            f"<p class='overall'><strong>Overall: {esc(overall)}/100 "
            f"(<span class='grade'>{esc(grade)}</span>)</strong> — "
            f"{esc(scorecard.get('assessed_pillar_count'))}/"
            f"{esc(scorecard.get('total_pillar_count'))} pillars assessed.</p>"
        )
    rows = []
    for pillar in scorecard.get("pillars") or []:
        if pillar.get("assessed") and pillar.get("score") is not None:
            score_cell = esc(pillar.get("score"))
            grade_cell = esc(pillar.get("grade") or "—")
        else:
            score_cell = "n/a"
            grade_cell = "—"
        rows.append(
            "<tr>"
            f"<td>{esc(pillar.get('name'))}</td>"
            f"<td>{score_cell}</td>"
            f"<td><span class='grade'>{grade_cell}</span></td>"
            f"<td>{esc(pillar.get('why') or pillar.get('reason') or '')}</td>"
            "</tr>"
        )
    return (
        "<section class='scorecard' id='codeops-scorecard'>"
        "<h2>CodeOps Scorecard</h2>"
        f"{headline}"
        "<table><thead><tr><th>Pillar</th><th>Score</th><th>Grade</th><th>Why</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
        "</section>"
    )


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
    ]
    lines.extend(_scorecard_markdown(rep.get("codeops_scorecard")))
    lines.extend(
        [
        "## Severity Overview",
        "",
        ]
    )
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
    for f in (rep.get("findings") or [])[:40]:
        title = escape_for_markdown(sanitize_untrusted(f.get("title")))
        lines.append(f"- **[{f.get('severity')}]** {title} (`{f.get('category')}`)")
        if f.get("resource"):
            lines.append(f"  - Path: `{escape_for_code_span(sanitize_untrusted(f.get('resource')))}`")
        if f.get("recommendation"):
            lines.append(f"  - Next: {escape_for_markdown(f.get('recommendation'))}")
    cta = rep.get("cta") or {}
    lines.extend(
        [
            "",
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
        rows.append(
            "<tr>"
            f"<td>{esc(f.get('severity'))}</td>"
            f"<td>{esc(sanitize_untrusted(f.get('title')))}</td>"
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
    scorecard_html = _scorecard_html(rep.get("codeops_scorecard"), esc)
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
a.cta{{display:inline-block;margin-top:1.5rem;background:#166534;color:#fff;padding:.8rem 1.2rem;text-decoration:none}}
.scorecard{{background:#fff;border:1px solid #e7e5e4;padding:1rem 1.25rem;margin:0 0 1.5rem}}
.scorecard .overall{{margin:.25rem 0 1rem}}
.grade{{font-weight:700;letter-spacing:.02em}}
</style></head><body>
<header>
  <p>OneSeven Tech</p>
  <h1>Codebase Diagnostics Executive Report</h1>
  <p>{esc(sanitize_untrusted(rep.get('repository')))} · {esc(sanitize_untrusted(rep.get('ref')))}</p>
  <p><em>{esc(UNTRUSTED_DATA_INSTRUCTION)}</em></p>
  <p>{esc(rep.get('generated_at'))}</p>
</header>
<main>
  {scorecard_html}
  <h2>Severity Overview</h2>
  <div class="sev-grid">{sev_html}</div>
  <h2>Module Summaries</h2>
  {''.join(module_blocks)}
  <h2>Findings</h2>
  <table><thead><tr><th>Severity</th><th>Title</th><th>Category</th><th>Path</th></tr></thead>
  <tbody>{''.join(rows)}</tbody></table>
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

        # Local git churn is optional and read-only; disable network-free collection
        # only when callers pass through build_report(collect_git=...). Default on.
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
            "codeops_scorecard": rep.get("codeops_scorecard"),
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
