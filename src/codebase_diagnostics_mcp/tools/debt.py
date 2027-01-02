"""Module 2: Technical Debt Assessment."""

from __future__ import annotations

from typing import Annotated

from pydantic import Field

from collections import Counter

from ..models import Severity
from ..scoring.metrics import complexity_for_file, scan_security_text, summarize_complexity
from ._common import (
    OWNER_DESC,
    REF_DESC,
    REPO_DESC,
    TOKEN_DESC,
    blob_paths,
    connect_repo,
    count_todos_in_text,
    file_size_map,
    finish_result,
    finding,
    is_source_file,
    safe_tool_error,
)

TOOL = "assess_technical_debt"
SAMPLE_LIMIT = 40


def assess_technical_debt(
    owner: Annotated[str, Field(description=OWNER_DESC)],
    repo: Annotated[str, Field(description=REPO_DESC)],
    ref: Annotated[str | None, Field(description=REF_DESC)] = None,
    token: Annotated[str | None, Field(description=TOKEN_DESC)] = None,
) -> dict:
    """Quantify technical debt: TODO/FIXME density, complexity hotspots, churn, and maintenance drag.

    Use when leadership asks how much debt exists or where maintenance cost
    concentrates. Prefer ``audit_codebase_health`` for structural/legacy/bloat
    only, ``assess_refactor_vs_rebuild`` for keep-vs-rewrite decisions, or
    ``run_full_codebase_audit`` for the combined pack. Not for writing fixes —
    pair with ``generate_executive_report`` for a PDF brief.

    Reads repository contents and recent commits via the read-only GitHub API
    (samples up to ~40 largest source files). Auth: optional read-only ``token``,
    or hosted GitHub sign-in for private repos.

    Returns debt score, findings, and sampled metrics. Typical cost: tens of
    content GETs plus commit list pages — medium GitHub quota use; expect
    several seconds on active repos.
    """
    try:
        client, meta, tree = connect_repo(owner, repo, ref=ref, token=token)
        paths = blob_paths(tree)
        sizes = file_size_map(tree)
        source = [p for p in paths if is_source_file(p)]
        findings = []

        # Sample source files for TODO/FIXME density, complexity, and security hotspots.
        sample = sorted(source, key=lambda p: -sizes.get(p, 0))[:SAMPLE_LIMIT]
        todo_total = 0
        hot_files: list[tuple[str, int]] = []
        complexity_samples = []
        security_secret_hits = 0
        security_dangerous_hits = 0
        files_scanned = 0
        for path in sample:
            try:
                text = client.get_file_content(owner, repo, path, ref=ref or meta.get("default_branch"))
            except Exception:
                continue
            files_scanned += 1
            count = count_todos_in_text(text)
            todo_total += count
            sample_complexity = complexity_for_file(path, text)
            if sample_complexity is not None:
                complexity_samples.append(sample_complexity)
            secrets, dangerous = scan_security_text(path, text)
            security_secret_hits += secrets
            security_dangerous_hits += dangerous
            if count:
                hot_files.append((path, count))
                findings.append(
                    finding(
                        tool=TOOL,
                        fid=f"todo:{path}",
                        category="todo_density",
                        severity=Severity.MEDIUM if count >= 5 else Severity.LOW,
                        title=f"TODO/FIXME markers ({count})",
                        detail=f"Found {count} debt markers in {path}",
                        resource=path,
                        recommendation="Triage markers into tracked work or remove stale comments.",
                    )
                )

        # Churn hotspots from recent commits (files touched repeatedly).
        commits = client.list_commits(owner, repo, ref=ref or meta.get("default_branch"), max_pages=2)
        author_counts: Counter[str] = Counter()
        for c in commits:
            author = ((c.get("author") or {}).get("login")) or ((c.get("commit") or {}).get("author") or {}).get("name") or "unknown"
            author_counts[str(author)] += 1

        # Outdated dependency signals via lockfiles / manifests presence without CI.
        manifests = client.list_dependency_manifests(tree)
        lockfiles = [p for p in manifests if p.endswith((".lock", "lock.json", "lock.yaml", "Pipfile.lock", "poetry.lock", "go.sum", "Gemfile.lock", "composer.lock"))]
        if manifests and not lockfiles:
            findings.append(
                finding(
                    tool=TOOL,
                    fid="deps:no-lockfile",
                    category="outdated_dependencies",
                    severity=Severity.MEDIUM,
                    title="Dependency manifests without lockfiles",
                    detail=f"Found manifests ({len(manifests)}) but no lockfiles.",
                    recommendation="Add lockfiles to pin transitive dependency risk.",
                )
            )

        large_modules = [(p, s) for p, s in sizes.items() if is_source_file(p) and s >= 80_000]
        for path, size in sorted(large_modules, key=lambda x: -x[1])[:15]:
            findings.append(
                finding(
                    tool=TOOL,
                    fid=f"complexity:{path}",
                    category="complexity_hotspot",
                    severity=Severity.MEDIUM,
                    title="Large source module (complexity proxy)",
                    detail=f"{path} is {size:,} bytes — likely high complexity / change risk.",
                    resource=path,
                    recommendation="Break into smaller units and add characterization tests before changes.",
                )
            )

        todo_density = round(todo_total / max(1, files_scanned or len(sample)), 2)
        maintenance_drag = min(
            100,
            int(todo_density * 8 + len(large_modules) * 2 + (10 if manifests and not lockfiles else 0) + min(30, len(findings))),
        )
        debt_score = maintenance_drag
        complexity_stats = summarize_complexity(complexity_samples)
        security_hotspot_hits = security_secret_hits + security_dangerous_hits

        summary = {
            "ok": True,
            "full_name": meta.get("full_name") or f"{owner}/{repo}",
            "files_sampled": files_scanned,
            "todo_fix_count": todo_total,
            "todo_density_per_file": todo_density,
            "complexity_hotspot_count": len(large_modules),
            "complexity_mean": complexity_stats.mean,
            "complexity_max": complexity_stats.max,
            "complexity_method": complexity_stats.method_summary,
            "security_hotspot_hits": security_hotspot_hits,
            "security_secret_hits": security_secret_hits,
            "security_dangerous_hits": security_dangerous_hits,
            "manifest_count": len(manifests),
            "lockfile_count": len(lockfiles),
            "recent_commit_count": len(commits),
            "top_commit_authors": dict(author_counts.most_common(8)),
            "maintenance_drag_score": maintenance_drag,
            "debt_score": debt_score,
            "todo_hot_files": [{"path": p, "count": c} for p, c in sorted(hot_files, key=lambda x: -x[1])[:10]],
        }
        return finish_result(TOOL, summary, findings)
    except Exception as exc:  # noqa: BLE001
        return safe_tool_error(TOOL, exc)
