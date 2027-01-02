"""Module 3: Tech Due Diligence (Plug-In Readiness & Inheritance Liability)."""

from __future__ import annotations

from typing import Annotated

from pydantic import Field

from ..models import Severity
from ..scoring.metrics import path_flags
from ._common import (
    AI_HINT_RE,
    WRAPPER_HINTS,
    OWNER_DESC,
    REF_DESC,
    REPO_DESC,
    TOKEN_DESC,
    blob_paths,
    connect_repo,
    finish_result,
    finding,
    is_source_file,
    looks_ai_generated,
    safe_tool_error,
)

TOOL = "run_tech_due_diligence"
SAMPLE_LIMIT = 30


def run_tech_due_diligence(
    owner: Annotated[str, Field(description=OWNER_DESC)],
    repo: Annotated[str, Field(description=REPO_DESC)],
    ref: Annotated[str | None, Field(description=REF_DESC)] = None,
    token: Annotated[str | None, Field(description=TOKEN_DESC)] = None,
) -> dict:
    """Assess plug-in readiness and inheritance liability: license, wrapper/AI indicators, and dep risk.

    Use for M&A, vendor evaluation, or “can we inherit this codebase?” questions.
    Prefer ``inventory_tech_stack`` for language/framework inventory alone, or
    ``run_full_codebase_audit`` when you need every diagnostic module. Do not use
    for security penetration testing beyond static path/content signals.

    Reads repo metadata, dependency manifests, and sampled sources via the
    read-only GitHub API. Auth: optional read-only ``token``, or hosted GitHub
    sign-in for private repos.

    Returns findings, plugin-readiness style scores, and license/dep context.
    Typical cost: medium — metadata plus ~30 sampled file GETs; several seconds.
    """
    try:
        client, meta, tree = connect_repo(owner, repo, ref=ref, token=token)
        paths = blob_paths(tree)
        source = [p for p in paths if is_source_file(p)]
        findings = []

        license_spdx = None
        if isinstance(meta.get("license"), dict):
            license_spdx = meta["license"].get("spdx_id")
        if not license_spdx:
            findings.append(
                finding(
                    tool=TOOL,
                    fid="license:missing",
                    category="license_risk",
                    severity=Severity.HIGH,
                    title="No SPDX license detected on repository",
                    detail="Missing license increases M&A / inheritance liability.",
                    recommendation="Add an explicit LICENSE and document third-party notices.",
                )
            )
        elif license_spdx in {"GPL-2.0", "GPL-3.0", "AGPL-3.0"}:
            findings.append(
                finding(
                    tool=TOOL,
                    fid=f"license:{license_spdx}",
                    category="license_risk",
                    severity=Severity.HIGH,
                    title=f"Copyleft license ({license_spdx})",
                    detail="Copyleft terms can constrain plug-in / commercial redistribution.",
                    recommendation="Legal review before acquisition or embedding.",
                )
            )

        manifests = client.list_dependency_manifests(tree)
        wrapperish = [p for p in paths if any(h in p.lower() for h in WRAPPER_HINTS)]
        for path in wrapperish[:20]:
            findings.append(
                finding(
                    tool=TOOL,
                    fid=f"wrapper:{path}",
                    category="wrapper_indicator",
                    severity=Severity.LOW,
                    title="Wrapper / vendor-style path",
                    detail=path,
                    resource=path,
                    recommendation="Clarify own-IP vs third-party generated surfaces.",
                )
            )

        ai_hits = 0
        sample = source[:SAMPLE_LIMIT]
        for path in sample:
            try:
                text = client.get_file_content(owner, repo, path, ref=ref or meta.get("default_branch"))
            except Exception:
                continue
            if looks_ai_generated(text) or AI_HINT_RE.search(text):
                ai_hits += 1
                findings.append(
                    finding(
                        tool=TOOL,
                        fid=f"ai:{path}",
                        category="ai_generated_indicator",
                        severity=Severity.MEDIUM,
                        title="Possible AI-generated / auto-generated code marker",
                        detail=f"Markers found in {path}",
                        resource=path,
                        recommendation="Document provenance; ensure review coverage for generated code.",
                    )
                )

        flags = path_flags(paths)
        has_readme = flags["has_readme"]
        has_docs = flags["has_docs_dir"]
        has_security_md = flags["has_security_md"]
        if not has_readme:
            findings.append(
                finding(
                    tool=TOOL,
                    fid="docs:readme",
                    category="architecture_context",
                    severity=Severity.MEDIUM,
                    title="Missing README",
                    recommendation="Add architecture overview to improve plug-in readiness.",
                )
            )

        inheritance_liability = min(
            100,
            int(
                (25 if not license_spdx else 0)
                + (20 if license_spdx in {"GPL-2.0", "GPL-3.0", "AGPL-3.0"} else 0)
                + ai_hits * 4
                + min(20, len(wrapperish))
                + (10 if not has_docs else 0)
            ),
        )
        plugin_readiness = max(0, 100 - inheritance_liability)

        summary = {
            "ok": True,
            "full_name": meta.get("full_name") or f"{owner}/{repo}",
            "framing": "Plug-In Readiness & Inheritance Liability",
            "license_spdx": license_spdx,
            "manifest_count": len(manifests),
            "wrapper_path_count": len(wrapperish),
            "ai_indicator_hits": ai_hits,
            "has_readme": has_readme,
            "has_docs_dir": has_docs,
            "has_security_md": has_security_md,
            "has_dependabot": flags["has_dependabot"],
            "topics": meta.get("topics") or [],
            "description": meta.get("description"),
            "plugin_readiness_score": plugin_readiness,
            "inheritance_liability_score": inheritance_liability,
            "own_ip_signal": "mixed" if wrapperish or ai_hits else "likely_primary",
        }
        return finish_result(TOOL, summary, findings)
    except Exception as exc:  # noqa: BLE001
        return safe_tool_error(TOOL, exc)
