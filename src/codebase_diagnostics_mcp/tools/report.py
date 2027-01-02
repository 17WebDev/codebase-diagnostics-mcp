"""Shareable executive report across all diagnostic modules.

Renders a OneSeven Tech branded 1–2 page PDF executive brief (sibling to the
AWS Diagnostics MCP brief) plus Markdown/HTML for clients that cannot open PDF.
PDFs are written under a configurable reports directory (never cwd-relative);
Markdown is always returned so clients still get content if PDF save fails.
"""

from __future__ import annotations

import html
import os
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Any

from pydantic import Field

from .. import state
from ..github_client import is_valid_owner_name, is_valid_repo_name
from ..models import SEVERITY_ORDER, Finding
from ..remediation import BOOK_A_CALL_URL, CTA_TEXT, REMEDIATION_SECTION_CTA
from ..scoring import compute_codeops_scorecard
from ..untrusted import (
    UNTRUSTED_DATA_INSTRUCTION,
    UNTRUSTED_DATA_NOTICE,
    escape_for_code_span,
    escape_for_markdown,
    format_untrusted_plain,
    is_marked_untrusted,
    peel_untrusted_markers,
    sanitize_repo_full_name,
    sanitize_untrusted,
)
from ._common import (
    OPTIONAL_OWNER_DESC,
    OPTIONAL_REPO_DESC,
    REF_DESC,
    TOKEN_DESC,
    finish_result,
    safe_tool_error,
)

TOOL = "generate_executive_report"
BOOK_URL = BOOK_A_CALL_URL
GENERATOR = "OneSeven Tech Codebase Diagnostics MCP"
INVALID_REPO_PLACEHOLDER = "(invalid-repository)"

REPORT_DIR_ENV = "CODEBASE_DIAGNOSTICS_REPORT_DIR"
_DOWNLOADS_REPORT_SUBDIR = "Codebase Diagnostics Reports"
_HOME_REPORT_FALLBACK = "codebase-diagnostics-reports"
_LEGACY_OUTPUT_DEFAULT = "./reports"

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
        if full == INVALID_REPO_PLACEHOLDER:
            return full
        peeled = peel_untrusted_markers(full)
        if is_marked_untrusted(full) and "/" not in peeled:
            return full
        if "/" in peeled:
            owner_part, _, repo_part = peeled.partition("/")
            if is_valid_owner_name(owner_part) and is_valid_repo_name(repo_part):
                return peeled
        return INVALID_REPO_PLACEHOLDER

    owner = inv.get("owner")
    repo = inv.get("repo")
    if isinstance(owner, str) and isinstance(repo, str):
        owner_s = peel_untrusted_markers(owner)
        repo_s = peel_untrusted_markers(repo)
        if is_valid_owner_name(owner_s) and is_valid_repo_name(repo_s):
            return f"{owner_s}/{repo_s}"
        if is_marked_untrusted(owner) or is_marked_untrusted(repo):
            return f"{owner}/{repo}"
    if owner or repo:
        return INVALID_REPO_PLACEHOLDER
    return ""


def default_local_report_dir() -> Path:
    """Local-mode default folder for report files (never cwd-relative).

    Order: ``CODEBASE_DIAGNOSTICS_REPORT_DIR`` →
    ``~/Downloads/Codebase Diagnostics Reports`` when Downloads exists and is
    writable → ``~/codebase-diagnostics-reports``.
    """
    override = (os.environ.get(REPORT_DIR_ENV) or "").strip()
    if override:
        return Path(override).expanduser().resolve()
    home = Path.home()
    downloads = home / "Downloads"
    preferred = downloads / _DOWNLOADS_REPORT_SUBDIR
    try:
        if downloads.is_dir() and os.access(downloads, os.W_OK):
            return preferred.resolve()
    except OSError:
        pass
    return (home / _HOME_REPORT_FALLBACK).resolve()


def resolve_local_output_dir(output_dir: str | None = None) -> Path:
    """Resolve a local ``output_dir`` without using the process working directory."""
    base = default_local_report_dir()
    raw = _LEGACY_OUTPUT_DEFAULT if output_dir is None else str(output_dir).strip()
    if raw in {"", ".", _LEGACY_OUTPUT_DEFAULT, "reports"}:
        return base
    path = Path(raw).expanduser()
    if path.is_absolute():
        return path.resolve()
    return (base / path).resolve()


def book_a_call_link() -> str:
    return BOOK_URL


def _remediation_roadmap(findings: list[Finding], limit: int = 8) -> list[dict[str, Any]]:
    """Leadership-facing roadmap for the PDF brief (no fix commands).

    Detailed why/steps/commands live on each finding for Markdown/JSON/dashboard.
    """
    roadmap = []
    for n, f in enumerate([f for f in findings if f.severity.value != "info"][:limit], start=1):
        entry: dict[str, Any] = {
            "priority": n,
            "severity": f.severity.value,
            "action": f.recommendation or f.title,
            "finding": f.title,
        }
        if f.get_help:
            entry["get_help"] = f.get_help
        roadmap.append(entry)
    return roadmap


def _extras_from_modules() -> dict[str, Any]:
    """Pull path-flag extras for CodeOps scoring from module summaries when present."""
    extras: dict[str, Any] = {}
    diligence = state.RESULTS.get("run_tech_due_diligence")
    if diligence and isinstance(diligence.summary, dict):
        for key in ("has_readme", "has_docs_dir", "has_security_md", "has_dependabot"):
            if key in diligence.summary:
                extras[key] = diligence.summary[key]
    return extras


def _codeops_pdf_scorecard(codeops: dict[str, Any]) -> dict[str, Any] | None:
    """Map CodeOps engine output into the executive PDF optional scorecard slot.

    Returns None when no pillars were assessed so the PDF omits the strip
    (never invents a zeroed scorecard).
    """
    if not isinstance(codeops, dict):
        return None
    if codeops.get("overall_grade") is None or codeops.get("assessed_pillar_count", 0) <= 0:
        return None
    pillars: list[dict[str, Any]] = []
    for pillar in codeops.get("pillars") or []:
        if not isinstance(pillar, dict):
            continue
        assessed = bool(pillar.get("assessed")) and pillar.get("grade") is not None
        pillars.append(
            {
                "name": pillar.get("name") or pillar.get("id") or "Pillar",
                "id": pillar.get("id"),
                "grade": pillar.get("grade") if assessed else "—",
                "score": pillar.get("score") if assessed else None,
                "why": pillar.get("why") or pillar.get("reason") or "",
                "assessed": assessed,
            }
        )
    if not pillars:
        return None
    overall = codeops.get("overall_score")
    grade = codeops.get("overall_grade")
    return {
        "overall_grade": grade,
        "overall_score": overall,
        "overall_label": f"Engineering grade {grade}",
        "overall_blurb": (
            f"Eight-pillar engineering score {overall}/100 ({grade}) across "
            f"{codeops.get('assessed_pillar_count')}/{codeops.get('total_pillar_count')} "
            "assessed pillars."
        ),
        "pillars": pillars,
        # Keep the full engine payload for Markdown/HTML/dashboard consumers.
        "codeops": codeops,
    }


def build_report(*, collect_git: bool = True, local_git_path: str | None = None) -> dict[str, Any]:
    from .report_pdf import _headline_verdict, _priority_actions, _risk_grade, _top_risks

    findings = sorted(state.all_findings(), key=lambda f: SEVERITY_ORDER.index(f.severity))
    modules = {}
    for name, result in state.RESULTS.items():
        modules[name] = {
            "summary": result.summary,
            "findings_count": len(result.findings),
            "errors": result.errors,
        }
    inv = dict(state.INVENTORY)
    counts = _severity_counts(findings)
    all_errors = [e for r in state.RESULTS.values() for e in r.errors]
    finding_dicts = [f.model_dump(mode="json") for f in findings]
    roadmap = _remediation_roadmap(findings)
    # Treat hard errors and mild partial fetch warnings as an incomplete scan.
    all_warnings = [
        w
        for r in state.RESULTS.values()
        for w in ((r.summary or {}).get("warnings") or [])
        if str(w).strip()
    ]
    any_partial = any(bool((r.summary or {}).get("partial")) for r in state.RESULTS.values())
    incomplete = bool(all_errors) or any_partial or bool(all_warnings)
    grade = _risk_grade(counts, incomplete=incomplete and not findings)

    # CodeOps eight-pillar scorecard (feeds Markdown/HTML + the PDF optional slot).
    codeops = compute_codeops_scorecard(
        state.RESULTS,
        extras=_extras_from_modules(),
        collect_git=collect_git,
        local_git_path=local_git_path,
    ).to_dict()

    # --- OPTIONAL SCORECARD SLOT (PDF executive brief) ---
    # Prefer an explicit scorecard already stashed on inventory / a module
    # summary; otherwise populate from CodeOps when pillars were assessed.
    scorecard = inv.get("scorecard") if isinstance(inv.get("scorecard"), dict) else None
    pillars = inv.get("pillars") if isinstance(inv.get("pillars"), list) else None
    if scorecard is None:
        for result in state.RESULTS.values():
            sc = (result.summary or {}).get("scorecard")
            if isinstance(sc, dict):
                scorecard = sc
                break
            pl = (result.summary or {}).get("pillars")
            if isinstance(pl, list) and pl:
                pillars = pl
                break
    if scorecard is None:
        scorecard = _codeops_pdf_scorecard(codeops)
    if isinstance(scorecard, dict) and scorecard.get("overall_grade"):
        grade = {
            "grade": str(scorecard["overall_grade"]),
            "label": str(scorecard.get("overall_label") or "Scorecard grade"),
            "color": str(scorecard.get("overall_color") or grade.get("color")),
            "blurb": str(scorecard.get("overall_blurb") or grade.get("blurb") or ""),
        }
    # --- END OPTIONAL SCORECARD SLOT ---
    rep: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generator": GENERATOR,
        "notice": UNTRUSTED_DATA_NOTICE,
        "repository": _repository_label(inv),
        "ref": inv.get("ref") or inv.get("default_branch"),
        "inventory": inv,
        "tools_run": list(state.RESULTS.keys()),
        "modules": modules,
        "codeops_scorecard": codeops,
        "severity_counts": counts,
        "findings": finding_dicts,
        "top_gap_categories": [c for c, _ in Counter(f.category for f in findings).most_common(8)],
        "remediation_roadmap": roadmap,
        "errors": all_errors,
        "errors_total": len(all_errors),
        "errors_truncated": False,
        "warnings": all_warnings,
        "partial": any_partial or bool(all_warnings),
        "overall_grade": grade.get("grade"),
        "overall_label": grade.get("label"),
        "overall_color": grade.get("color"),
        "overall_blurb": grade.get("blurb"),
        "verdict": _headline_verdict(
            {
                "severity_counts": counts,
                "findings": finding_dicts,
                "errors_total": len(all_errors),
                "errors": all_errors,
                "warnings": all_warnings,
                "partial": any_partial or bool(all_warnings),
                "tools_run": list(state.RESULTS.keys()),
            },
            grade,
        ),
        "top_risks": _top_risks(finding_dicts, limit=5),
        "priority_actions": _priority_actions(
            {"remediation_roadmap": roadmap}, finding_dicts, limit=5
        ),
        "cta": {
            "text": CTA_TEXT,
            "url": BOOK_URL,
        },
    }
    if scorecard is not None:
        rep["scorecard"] = scorecard
    if pillars is not None:
        rep["pillars"] = pillars
    return rep


def to_markdown(rep: dict[str, Any]) -> str:
    repo = sanitize_repo_full_name(rep.get("repository") or "n/a")
    ref = sanitize_untrusted(rep.get("ref") or "n/a", mark=True)
    grade = rep.get("overall_grade") or "?"
    label = rep.get("overall_label") or "Risk grade"
    verdict = rep.get("verdict") or ""
    counts = rep.get("severity_counts") or {}
    lines = [
        "# Codebase Risk & Delivery Executive Brief",
        "",
        f"_Prepared with the {GENERATOR} (GitHub diagnostics scan; no repository changes)._",
        "",
        f"_{UNTRUSTED_DATA_INSTRUCTION}_",
        "",
        f"Generated: {rep.get('generated_at')}  ",
        f"Repository: {escape_for_markdown(repo)}  ",
        f"Ref: {escape_for_markdown(ref)}  ",
        f"Overall grade: **{escape_for_markdown(grade)}** ({escape_for_markdown(label)})",
        "",
        "## Headline verdict",
        "",
        escape_for_markdown(verdict),
        "",
    ]
    from .report_pdf import _incomplete_scan_plain

    incomplete_notice = _incomplete_scan_plain(rep)
    if incomplete_notice:
        lines.extend(
            [
                f"**Scan incomplete — {escape_for_markdown(incomplete_notice)}**",
                "",
            ]
        )
    lines.extend(
        [
            "## Severity Overview",
            "",
        ]
    )
    for sev in ("critical", "high", "medium", "low", "info"):
        lines.append(f"- **{sev}**: {counts.get(sev, 0)}")

    # Optional scorecard in Markdown when present (PDF slot + CodeOps detail).
    scorecard = rep.get("scorecard") if isinstance(rep.get("scorecard"), dict) else None
    codeops = rep.get("codeops_scorecard") if isinstance(rep.get("codeops_scorecard"), dict) else None
    pillars = (scorecard or {}).get("pillars") if scorecard else rep.get("pillars")
    if isinstance(pillars, list) and pillars:
        lines.extend(["", "## Engineering scorecard", ""])
        if scorecard and scorecard.get("overall_grade") is not None:
            lines.append(
                f"**Overall: {escape_for_markdown(scorecard.get('overall_score'))}/100 "
                f"({escape_for_markdown(scorecard.get('overall_grade'))})**"
            )
            lines.append("")
        lines.extend(
            [
                "| Pillar | Score | Grade | Why |",
                "|---|---:|:---:|---|",
            ]
        )
        for p in pillars[:8]:
            if not isinstance(p, dict):
                continue
            name = escape_for_markdown(format_untrusted_plain(p.get("name") or p.get("pillar") or ""))
            g = escape_for_markdown(p.get("grade") or "—")
            score_val = p.get("score")
            score_cell = escape_for_markdown(score_val) if score_val is not None else "n/a"
            why = escape_for_markdown(p.get("why") or "")
            lines.append(f"| {name} | {score_cell} | {g} | {why} |")
    elif isinstance(codeops, dict) and codeops.get("overall_grade") is not None:
        # Fallback detail table if scorecard slot was empty but CodeOps ran.
        lines.extend(["", "## Engineering scorecard", ""])
        lines.append(
            f"**Overall: {escape_for_markdown(codeops.get('overall_score'))}/100 "
            f"({escape_for_markdown(codeops.get('overall_grade'))})**"
        )

    lines.extend(["", "## Modules", ""])
    for key, label_m in MODULE_LABELS.items():
        mod = (rep.get("modules") or {}).get(key)
        if not mod:
            continue
        summary = mod.get("summary") or {}
        score_bits = []
        for sk, sv in summary.items():
            if sk.endswith("_score") or sk in {"decision", "health_score", "debt_score"}:
                score_bits.append(f"{sk}={sv}")
        lines.append(f"### {label_m}")
        lines.append("")
        lines.append(f"Findings: {mod.get('findings_count', 0)}")
        if score_bits:
            lines.append("Signals: " + ", ".join(score_bits[:8]))
        lines.append("")
    lines.extend(["## Top risks for leadership", ""])
    risks = rep.get("top_risks") or []
    if risks:
        for r in risks:
            title = escape_for_markdown(format_untrusted_plain(r.get("title")))
            impact = escape_for_markdown(r.get("impact") or "")
            lines.append(f"- **[{r.get('severity')}]** {title}")
            if impact:
                lines.append(f"  - Business impact: {impact}")
    else:
        for f in (rep.get("findings") or [])[:8]:
            title = escape_for_markdown(sanitize_untrusted(f.get("title")))
            lines.append(f"- **[{f.get('severity')}]** {title} (`{f.get('category')}`)")
            if f.get("resource"):
                lines.append(
                    f"  - Path: `{escape_for_code_span(sanitize_untrusted(f.get('resource')))}`"
                )
            if f.get("recommendation"):
                lines.append(f"  - Next: {escape_for_markdown(f.get('recommendation'))}")

    lines.extend(["", "## Priority actions", ""])
    actions = rep.get("priority_actions") or []
    if actions:
        for i, action in enumerate(actions, start=1):
            lines.append(f"{i}. {escape_for_markdown(format_untrusted_plain(action))}")
    else:
        for r in (rep.get("remediation_roadmap") or [])[:5]:
            lines.append(
                f"{r.get('priority')}. [{escape_for_markdown(str(r.get('severity', '')).upper())}] "
                f"{escape_for_markdown(format_untrusted_plain(r.get('action')))}"
            )

    lines.extend(["", "## Findings & how to fix", ""])
    lines.append("_This tool is read-only. Commands listed are for you to run locally._")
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

    cta = rep.get("cta") or {}
    lines.extend(
        [
            "",
            "## Remediation",
            "",
            REMEDIATION_SECTION_CTA,
            "",
            "## Next Step",
            "",
            f"[{cta.get('text') or CTA_TEXT}]({cta.get('url') or BOOK_URL})",
            "",
            f"Book a call: {BOOK_URL}",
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
    grade = esc(rep.get("overall_grade") or "?")
    verdict = esc(rep.get("verdict") or "")
    scorecard = rep.get("scorecard") if isinstance(rep.get("scorecard"), dict) else None
    pillars = (scorecard or {}).get("pillars") if scorecard else rep.get("pillars")
    scorecard_rows = []
    if isinstance(pillars, list):
        for p in pillars[:8]:
            if not isinstance(p, dict):
                continue
            score_cell = esc(p.get("score")) if p.get("score") is not None else "n/a"
            scorecard_rows.append(
                "<tr>"
                f"<td>{esc(p.get('name') or p.get('pillar') or '')}</td>"
                f"<td>{score_cell}</td>"
                f"<td><strong>{esc(p.get('grade') or '—')}</strong></td>"
                f"<td>{esc(p.get('why') or '')}</td>"
                "</tr>"
            )
    scorecard_html = ""
    if scorecard_rows:
        overall_line = ""
        if scorecard and scorecard.get("overall_grade") is not None:
            overall_line = (
                f"<p><strong>Overall: {esc(scorecard.get('overall_score'))}/100 "
                f"({esc(scorecard.get('overall_grade'))})</strong></p>"
            )
        scorecard_html = (
            "<section class='scorecard' id='codeops-scorecard'>"
            "<h2>Engineering scorecard</h2>"
            f"{overall_line}"
            "<table><thead><tr><th>Pillar</th><th>Score</th><th>Grade</th><th>Why</th></tr></thead>"
            f"<tbody>{''.join(scorecard_rows)}</tbody></table></section>"
        )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"/>
<title>Codebase Risk &amp; Delivery Executive Brief</title>
<style>
body{{font-family:Inter,Helvetica,Arial,sans-serif;margin:0;background:#FFFFFF;color:#0F1117}}
header{{background:#010101;color:#f8fafc;padding:2.5rem 1.5rem;border-bottom:4px solid #6C80FC}}
.mint{{width:26px;height:3px;background:#60F4D0;margin:1rem 0 .75rem}}
.grade{{display:inline-block;background:#D92D20;color:#fff;font-size:2rem;font-weight:700;
  width:58px;height:58px;line-height:58px;text-align:center;border-radius:10px;margin-right:1rem}}
main{{max-width:960px;margin:0 auto;padding:1.5rem}}
.sev-grid{{display:grid;grid-template-columns:repeat(5,1fr);gap:.75rem;margin:1rem 0 2rem}}
.sev{{background:#F7F8FA;border:1px solid #E5E7EB;padding:1rem;text-align:center;border-radius:8px}}
.mod{{background:#F7F8FA;border:1px solid #E5E7EB;padding:1rem 1.25rem;margin:0 0 1rem;border-radius:8px}}
.chip{{display:inline-block;background:#F1F2F5;margin:.2rem;padding:.2rem .55rem;font-size:.85rem;border-radius:6px}}
table{{width:100%;border-collapse:collapse;background:#fff}}
th,td{{border-bottom:1px solid #E5E7EB;padding:.55rem;text-align:left;vertical-align:top;font-size:.92rem}}
th{{background:#141414;color:#fff}}
.rem{{margin-top:.55rem;padding:.55rem .7rem;background:#F7F8FA;border:1px solid #E5E7EB;font-size:.86rem;border-radius:8px}}
.rem ol,.rem ul{{margin:.35rem 0 .35rem 1.1rem;padding:0}}
.remediation-cta{{margin:1.25rem 0;padding:1rem 1.1rem;background:#F1F2F5;border:1px solid #E5E7EB;border-radius:8px}}
a.cta{{display:inline-block;margin-top:1.5rem;background:#6C80FC;color:#fff;padding:.8rem 1.2rem;
  text-decoration:none;border-radius:999px}}
.scorecard{{background:#F7F8FA;border:1px solid #E5E7EB;padding:1rem 1.25rem;margin:0 0 1.5rem;border-radius:8px}}
</style></head><body>
<header>
  <p style="color:#B7BEE7;letter-spacing:.08em;font-size:.75rem">CODEBASE DIAGNOSTICS · EXECUTIVE BRIEF</p>
  <div class="mint"></div>
  <h1>Codebase Risk &amp; Delivery Executive Brief</h1>
  <p>{esc(sanitize_repo_full_name(rep.get('repository')))} · {esc(sanitize_untrusted(rep.get('ref'), mark=True))}</p>
  <p>{esc(rep.get('generated_at'))}</p>
</header>
<main>
  <p><span class="grade">{grade}</span><strong>{verdict}</strong></p>
  {scorecard_html}
  <h2>Severity Overview</h2>
  <div class="sev-grid">{sev_html}</div>
  <h2>Module Summaries</h2>
  {''.join(module_blocks)}
  <h2>Findings</h2>
  <p><em>This report is read-only. Commands listed are for you to run locally.</em></p>
  <table><thead><tr><th>Severity</th><th>Title &amp; remediation</th><th>Category</th><th>Path</th></tr></thead>
  <tbody>{''.join(rows)}</tbody></table>
  <div class="remediation-cta">{esc(REMEDIATION_SECTION_CTA)}</div>
  <a class="cta" href="{esc(cta.get('url') or BOOK_URL)}">{esc(cta.get('text') or CTA_TEXT)}</a>
</main></body></html>"""


def to_pdf(rep: dict[str, Any], link: str, path: Path) -> None:
    """Render the OneSeven Tech branded executive PDF brief."""
    from .report_pdf import build_pdf

    build_pdf(rep, link, path)


def _pdf_bytes(rep: dict[str, Any], link: str) -> bytes:
    import tempfile

    with tempfile.TemporaryDirectory(prefix="codebase-diagnostics-") as tmp:
        p = Path(tmp) / "report.pdf"
        to_pdf(rep, link, p)
        return p.read_bytes()


def generate_executive_report(
    owner: Annotated[str | None, Field(description=OPTIONAL_OWNER_DESC)] = None,
    repo: Annotated[str | None, Field(description=OPTIONAL_REPO_DESC)] = None,
    ref: Annotated[str | None, Field(description=REF_DESC)] = None,
    token: Annotated[str | None, Field(description=TOKEN_DESC)] = None,
    format: Annotated[
        str,
        Field(
            description=(
                "Output format: `pdf` (default leadership brief), `markdown`, "
                "`html`, or `all`. Markdown is always included alongside PDF."
            )
        ),
    ] = "pdf",
    output_dir: Annotated[
        str | None,
        Field(
            description=(
                "Optional local output directory. Defaults to "
                "`~/Downloads/Codebase Diagnostics Reports` (or "
                "`CODEBASE_DIAGNOSTICS_REPORT_DIR`). Relative paths resolve against "
                "that default — not the process cwd. Ignored in hosted/remote mode "
                "(short-lived download link instead)."
            )
        ),
    ] = None,
) -> dict:
    """Compile session diagnostic findings into a shareable executive brief (PDF + Markdown).

    Use after ``run_full_codebase_audit`` or individual modules when the user wants
    a leadership PDF. If the session has no results and you pass ``owner``+``repo``,
    this tool runs ``run_full_codebase_audit`` first. Prefer the individual audit
    tools when you only need JSON findings without a report artifact.

    Side effects (matches annotations: not read-only, not idempotent): writes a
    PDF/Markdown/HTML under the reports directory locally, or creates a short-lived
    hosted ``/reports/<token>.pdf`` download in remote mode — each call can create
    a new artifact. Underlying GitHub access remains read-only GET.

    Auth for any pre-report audit: optional read-only ``token``, or hosted GitHub
    sign-in for private repos. Returns Markdown (always), optional HTML, PDF path
    or hosted download metadata, and structured report fields. Typical cost: PDF
    render is local CPU; if a full audit must run first, add that module cost
    (often the dominant latency).
    """
    try:
        if owner and repo and not state.RESULTS:
            from .full_audit import run_full_codebase_audit

            run_full_codebase_audit(owner=owner, repo=repo, ref=ref, token=token)

        rep = build_report()
        link = book_a_call_link()
        rep["book_a_fix_url"] = link
        fmt = (format or "pdf").strip().lower()
        if fmt in {"md"}:
            fmt = "markdown"
        markdown = to_markdown(rep)
        html_doc = to_html(rep)

        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        written: dict[str, str] = {}
        pdf_error: str | None = None
        output_error: str | None = None
        pdf_meta: dict[str, Any] | None = None
        resolved_output_dir: str | None = None
        remote = state.is_remote_mode()

        want_pdf = fmt in {"pdf", "all"}
        want_md = fmt in {"markdown", "all", "pdf"}  # always keep markdown alongside pdf
        want_html = fmt in {"html", "all"}

        pdf_bytes: bytes | None = None
        if want_pdf:
            try:
                pdf_bytes = _pdf_bytes(rep, link)
            except Exception as exc:  # noqa: BLE001
                pdf_error = (
                    f"PDF generation failed ({type(exc).__name__}); "
                    "Markdown/HTML still returned."
                )

        if remote:
            if want_pdf and pdf_bytes is not None:
                import base64

                filename = f"codebase-diagnostics-report-{stamp}.pdf"
                token_id, ttl = state.store_download(
                    pdf_bytes, filename, content_type="application/pdf"
                )
                base = os.environ.get("MCP_PUBLIC_BASE_URL", "").rstrip("/")
                path = f"/reports/{token_id}.pdf"
                pdf_meta = {
                    "filename": filename,
                    "mime_type": "application/pdf",
                    "size_bytes": len(pdf_bytes),
                    "download_path": path,
                    "download_url": f"{base}{path}" if base else None,
                    "expires_in_seconds": int(ttl),
                    "base64": base64.b64encode(pdf_bytes).decode("ascii"),
                    "embedded": True,
                }
        else:
            out_dir = resolve_local_output_dir(output_dir)
            resolved_output_dir = str(out_dir)
            pdf_name = f"codebase-diagnostics-report-{stamp}.report.pdf"
            md_name = f"codebase-diagnostics-report-{stamp}.report.md"
            try:
                out_dir.mkdir(parents=True, exist_ok=True)
                if not os.access(out_dir, os.W_OK):
                    raise PermissionError(f"Directory is not writable: {out_dir}")
                if want_md:
                    p = out_dir / md_name
                    p.write_text(markdown)
                    written["markdown"] = str(p.resolve())
                if want_pdf and pdf_bytes is not None:
                    p = out_dir / pdf_name
                    p.write_bytes(pdf_bytes)
                    written["pdf"] = str(p.resolve())
                    pdf_meta = {
                        "filename": pdf_name,
                        "mime_type": "application/pdf",
                        "size_bytes": len(pdf_bytes),
                        "path": str(p.resolve()),
                        "embedded": False,
                    }
            except OSError as exc:
                output_error = (
                    f"Could not create or write report folder '{out_dir}': {exc}. "
                    f"Set {REPORT_DIR_ENV} to a writable directory, or create "
                    f"~/Downloads/{_DOWNLOADS_REPORT_SUBDIR}. "
                    "Returning the report inline instead."
                )
                if want_pdf and pdf_bytes is not None:
                    import base64

                    pdf_meta = {
                        "filename": pdf_name,
                        "mime_type": "application/pdf",
                        "size_bytes": len(pdf_bytes),
                        "base64": base64.b64encode(pdf_bytes).decode("ascii"),
                        "embedded": True,
                    }

        if fmt == "html":
            content = html_doc
        elif fmt == "markdown":
            content = markdown
        elif pdf_bytes is not None and written.get("pdf"):
            content = (
                f"Executive brief PDF saved to `{written['pdf']}`.\n\n" + markdown
            )
        elif pdf_bytes is not None and pdf_meta and pdf_meta.get("download_url"):
            content = (
                f"Executive brief PDF: {pdf_meta['download_url']}\n\n" + markdown
            )
        else:
            content = markdown

        summary: dict[str, Any] = {
            "ok": True,
            "format": fmt,
            "repository": rep.get("repository"),
            "ref": rep.get("ref"),
            "severity_counts": rep.get("severity_counts"),
            "overall_grade": rep.get("overall_grade"),
            "verdict": rep.get("verdict"),
            "codeops_scorecard": rep.get("codeops_scorecard"),
            "tools_run": rep.get("tools_run"),
            "findings_count": len(rep.get("findings") or []),
            "report": rep,
            "markdown": markdown,
            "html": html_doc if want_html or fmt == "html" else None,
            "content": content,
            "files": written,
            "cta": {"text": CTA_TEXT, "url": link, "review_findings_url": BOOK_URL},
        }
        if resolved_output_dir:
            summary["output_dir"] = resolved_output_dir
        if pdf_meta:
            summary["pdf"] = pdf_meta
        if pdf_error:
            summary["pdf_error"] = pdf_error
        if output_error:
            summary["output_error"] = output_error
            summary["delivery"] = "inline"
        if remote:
            summary["delivery"] = "remote"
        # Keep scorecard/pillars visible at the top level when present.
        if "scorecard" in rep:
            summary["scorecard"] = rep["scorecard"]
        if "pillars" in rep:
            summary["pillars"] = rep["pillars"]

        return finish_result(TOOL, summary, [])
    except Exception as exc:  # noqa: BLE001
        return safe_tool_error(TOOL, exc)
