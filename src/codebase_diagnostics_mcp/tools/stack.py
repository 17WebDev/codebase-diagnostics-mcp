"""Module 7: Tech Stack Inventory."""

from __future__ import annotations

from ..models import Severity
from ._common import (
    CLOUD_HINTS,
    DB_HINTS,
    FRAMEWORK_HINTS,
    blob_paths,
    connect_repo,
    finish_result,
    finding,
    safe_tool_error,
)

TOOL = "inventory_tech_stack"


def _detect_from_paths_and_text(paths: list[str], texts: dict[str, str]) -> dict[str, list[str]]:
    hay = "\n".join(paths).lower() + "\n" + "\n".join(texts.values()).lower()
    frameworks = [name for name, keys in FRAMEWORK_HINTS.items() if any(k in hay for k in keys)]
    databases = [name for name, keys in DB_HINTS.items() if any(k in hay for k in keys)]
    cloud = []
    for name, keys in CLOUD_HINTS.items():
        if any(k.lower() in hay for k in keys):
            cloud.append(name)
    return {
        "frameworks": sorted(set(frameworks)),
        "databases": sorted(set(databases)),
        "cloud_infra": sorted(set(cloud)),
    }


def inventory_tech_stack(
    owner: str,
    repo: str,
    ref: str | None = None,
    token: str | None = None,
) -> dict:
    """Detect languages, frameworks, databases, cloud/infra, and key dependencies."""
    try:
        client, meta, tree = connect_repo(owner, repo, ref=ref, token=token)
        paths = blob_paths(tree)
        findings = []

        languages = client.list_languages(owner, repo)
        manifests = client.list_dependency_manifests(tree)

        # Read a subset of manifests for dependency signals
        texts: dict[str, str] = {}
        for path in manifests[:25]:
            try:
                texts[path] = client.get_file_content(owner, repo, path, ref=ref or meta.get("default_branch"))
            except Exception:
                continue

        detected = _detect_from_paths_and_text(paths, texts)

        # Key dependency names (very lightweight parse)
        key_deps: list[str] = []
        for path, text in texts.items():
            base = path.rsplit("/", 1)[-1]
            if base == "package.json":
                for line in text.splitlines():
                    line = line.strip().rstrip(",")
                    if line.startswith('"') and "@" not in line[:2] and ":" in line:
                        name = line.split(":", 1)[0].strip().strip('"')
                        if name not in {"name", "version", "private", "scripts", "dependencies", "devDependencies", "peerDependencies", "engines", "type", "main", "license"}:
                            if line.split(":", 1)[1].strip().startswith('"'):
                                key_deps.append(name)
            elif base in {"requirements.txt", "requirements-dev.txt"}:
                for line in text.splitlines():
                    raw = line.strip()
                    if raw and not raw.startswith("#"):
                        key_deps.append(raw.split("==")[0].split(">=")[0].split("~=")[0].strip())
            elif base == "pyproject.toml":
                for line in text.splitlines():
                    if line.strip().startswith('"') and "=" not in line.split('"', 2)[0]:
                        pass
                    if "dependencies" in line.lower():
                        continue
                    if line.strip().startswith('"') and ">=" in line or line.strip().startswith('"') and "==" in line:
                        dep = line.strip().strip(",").strip('"').split(">=")[0].split("==")[0]
                        if dep:
                            key_deps.append(dep)

        key_deps_all = sorted({d for d in key_deps if d})
        key_deps_total = len(key_deps_all)
        key_deps = key_deps_all[:60]

        if not languages:
            findings.append(
                finding(
                    tool=TOOL,
                    fid="lang:unknown",
                    category="languages",
                    severity=Severity.LOW,
                    title="GitHub languages API returned empty",
                    recommendation="Confirm repository contains source files.",
                )
            )
        if not manifests:
            findings.append(
                finding(
                    tool=TOOL,
                    fid="deps:none",
                    category="dependencies",
                    severity=Severity.MEDIUM,
                    title="No dependency manifests detected",
                    recommendation="Ensure package manifests are committed for reproducible builds.",
                )
            )
        if "docker" in detected["cloud_infra"]:
            findings.append(
                finding(
                    tool=TOOL,
                    fid="infra:docker",
                    category="cloud_infra",
                    severity=Severity.INFO,
                    title="Docker packaging detected",
                    recommendation="Document runtime images and base image update policy.",
                )
            )

        topics = list(meta.get("topics") or [])
        manifests_capped = manifests[:80]
        summary = {
            "ok": True,
            "full_name": meta.get("full_name") or f"{owner}/{repo}",
            "primary_language": meta.get("language"),
            "languages": languages,
            "frameworks": detected["frameworks"],
            "databases": detected["databases"],
            "cloud_infra": detected["cloud_infra"],
            "manifests": manifests_capped,
            "key_dependencies": key_deps,
            "topics": topics,
        }
        if key_deps_total > len(key_deps):
            summary["key_dependencies_total"] = key_deps_total
            summary["key_dependencies_truncated"] = True
        if len(manifests) > len(manifests_capped):
            summary["manifests_total"] = len(manifests)
            summary["manifests_truncated"] = True
        if len(topics) > 80:
            summary["topics_total"] = len(topics)
            summary["topics_truncated"] = True
        return finish_result(TOOL, summary, findings)
    except Exception as exc:  # noqa: BLE001
        return safe_tool_error(TOOL, exc)
