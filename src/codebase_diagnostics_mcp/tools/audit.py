"""Module 1: Codebase Audit & Legacy Code Review."""

from __future__ import annotations

from typing import Annotated

from pydantic import Field

from collections import Counter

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
    safe_tool_error,
    top_level_dirs,
    LEGACY_HINTS,
)

TOOL = "audit_codebase_health"
BLOAT_BYTES = 250_000


def audit_codebase_health(
    owner: Annotated[str, Field(description=OWNER_DESC)],
    repo: Annotated[str, Field(description=REPO_DESC)],
    ref: Annotated[str | None, Field(description=REF_DESC)] = None,
    token: Annotated[str | None, Field(description=TOKEN_DESC)] = None,
) -> dict:
    """Flag overall codebase health risks: structure, stale/legacy path hotspots, and oversized files.

    Use when you need a fast structural health pass on one GitHub repository.
    Prefer ``assess_technical_debt`` for TODO/complexity/churn depth, or
    ``run_full_codebase_audit`` to run all seven modules together. Do not use this
    to edit code or open PRs — follow with ``generate_executive_report`` when you
    need a shareable PDF brief.

    Reads the repository via the read-only GitHub API (tree/metadata GETs only).
    Auth: optional read-only ``token``, or hosted GitHub sign-in for private repos;
    public repos work without a personal token subject to rate limits.

    Returns structured findings plus a health score/summary (Markdown + dashboard
    card in MCP Apps clients). Typical cost: a few GitHub API calls and
    seconds on small/medium repos; larger trees cost more API quota but stay
    cheap compared with ``run_full_codebase_audit``.
    """
    try:
        _client, meta, tree = connect_repo(owner, repo, ref=ref, token=token)
        paths = blob_paths(tree)
        sizes = file_size_map(tree)
        source = [p for p in paths if is_source_file(p)]
        dirs = top_level_dirs(paths)
        findings = []

        legacy = [p for p in paths if any(h in p.lower() for h in LEGACY_HINTS)]
        for path in legacy[:25]:
            findings.append(
                finding(
                    tool=TOOL,
                    fid=f"legacy:{path}",
                    category="legacy_hotspot",
                    severity=Severity.MEDIUM,
                    title="Legacy / stale path naming",
                    detail=f"Path suggests inherited or abandoned code: {path}",
                    resource=path,
                    recommendation="Confirm ownership and schedule cleanup or documentation.",
                )
            )

        bloated = sorted(((p, s) for p, s in sizes.items() if s >= BLOAT_BYTES), key=lambda x: -x[1])
        for path, size in bloated[:20]:
            findings.append(
                finding(
                    tool=TOOL,
                    fid=f"bloat:{path}",
                    category="file_bloat",
                    severity=Severity.HIGH if size >= 1_000_000 else Severity.MEDIUM,
                    title="Oversized file",
                    detail=f"{path} is {size:,} bytes",
                    resource=path,
                    recommendation="Split large modules or move generated/binary assets out of source trees.",
                )
            )

        if len(source) == 0:
            findings.append(
                finding(
                    tool=TOOL,
                    fid="structure:no-source",
                    category="repo_structure",
                    severity=Severity.HIGH,
                    title="No recognizable source files",
                    detail="Tree scan found no common source extensions.",
                    recommendation="Confirm the repository / ref contains application source.",
                )
            )

        # Flat mega-root risk
        root_files = sum(1 for p in source if "/" not in p)
        if root_files >= 25:
            findings.append(
                finding(
                    tool=TOOL,
                    fid="structure:flat-root",
                    category="repo_structure",
                    severity=Severity.MEDIUM,
                    title="Crowded repository root",
                    detail=f"{root_files} source files live at the repository root.",
                    recommendation="Introduce package/module directories to reduce inheritance risk.",
                )
            )

        inherited_risk = min(
            100,
            int(len(legacy) * 4 + len(bloated) * 3 + (15 if root_files >= 25 else 0) + (10 if meta.get("fork") else 0)),
        )
        health_score = max(0, 100 - inherited_risk)

        summary = {
            "ok": True,
            "full_name": meta.get("full_name") or f"{owner}/{repo}",
            "default_branch": meta.get("default_branch"),
            "ref": ref or meta.get("default_branch"),
            "file_count": len(paths),
            "source_file_count": len(source),
            "top_level_dirs": dict(dirs.most_common(15)),
            "legacy_path_count": len(legacy),
            "bloated_file_count": len(bloated),
            "inherited_code_risk_score": inherited_risk,
            "health_score": health_score,
            "is_fork": bool(meta.get("fork")),
            "archived": bool(meta.get("archived")),
            "language": meta.get("language"),
            "ext_counts": dict(Counter(p.rsplit(".", 1)[-1] for p in source if "." in p).most_common(12)),
        }
        return finish_result(TOOL, summary, findings)
    except Exception as exc:  # noqa: BLE001 — surface as tool error payload
        return safe_tool_error(TOOL, exc)
