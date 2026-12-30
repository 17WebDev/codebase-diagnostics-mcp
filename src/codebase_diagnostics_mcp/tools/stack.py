"""Module 7: Tech Stack Inventory."""

from __future__ import annotations

import json
import re

from ..models import Severity
from ._common import (
    CLOUD_HINTS,
    DB_HINTS,
    FRAMEWORK_HINTS,
    blob_paths,
    connect_repo,
    finish_result,
    finding,
    is_source_file,
    path_ext,
    safe_tool_error,
)

TOOL = "inventory_tech_stack"

# Prose / legal files — never use their text for framework keyword scans.
# MIT/BSD/Apache licenses contain "EXPRESS OR IMPLIED", READMEs say "next steps", etc.
PROSE_BASENAMES = frozenset(
    {
        "license",
        "license.md",
        "license.txt",
        "copying",
        "copying.txt",
        "readme",
        "readme.md",
        "readme.rst",
        "readme.txt",
        "changelog",
        "changelog.md",
        "changes",
        "changes.md",
        "contributing",
        "contributing.md",
        "code_of_conduct.md",
        "authors",
        "authors.md",
        "notice",
        "notice.md",
        "security.md",
    }
)

# Manifests whose contents are structured dependency evidence.
DEP_MANIFEST_BASENAMES = frozenset(
    {
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "requirements.txt",
        "requirements-dev.txt",
        "Pipfile",
        "Pipfile.lock",
        "poetry.lock",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "go.mod",
        "Cargo.toml",
        "Gemfile",
        "Gemfile.lock",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "composer.json",
        "composer.lock",
    }
)

# npm/PyPI/etc. package names that evidence a framework (exact match on dep name).
FRAMEWORK_DEP_NAMES: dict[str, frozenset[str]] = {
    "react": frozenset({"react", "react-dom", "react-native"}),
    "nextjs": frozenset({"next"}),
    "django": frozenset({"django", "djangorestframework"}),
    "flask": frozenset({"flask"}),
    "fastapi": frozenset({"fastapi"}),
    "express": frozenset({"express"}),
    "rails": frozenset({"rails"}),
    "spring": frozenset(
        {
            "spring-boot",
            "spring-boot-starter",
            "spring-boot-starter-web",
            "spring-core",
            "spring-web",
            "spring-webmvc",
            "spring-context",
        }
    ),
    "laravel": frozenset({"laravel/framework"}),
    "nestjs": frozenset({"@nestjs/core", "@nestjs/common", "@nestjs/platform-express"}),
    "vue": frozenset({"vue", "nuxt", "@vue/runtime-core", "@vue/runtime-dom"}),
    "angular": frozenset({"@angular/core", "@angular/common", "@angular/platform-browser"}),
}

# Path fragments that are strong structural evidence (not English prose).
FRAMEWORK_PATH_EVIDENCE: dict[str, tuple[str, ...]] = {
    "django": ("/manage.py", "manage.py", "/django/", "django/conf"),
    "rails": ("/config/routes.rb", "config/application.rb", "/app/controllers/"),
    "laravel": ("/artisan", "/app/http/", "app/http/controllers"),
    "spring": ("/src/main/java/", "application.yml", "application.properties"),
    "nestjs": ("/nestjs/", ".module.ts", ".controller.ts"),
    "nextjs": ("/pages/", "/app/layout.tsx", "next.config."),
    "angular": ("angular.json", "/app.module.ts"),
    "flask": ("/flask/",),
    "fastapi": ("/fastapi/",),
    "vue": ("vue.config.", "nuxt.config."),
    "react": ("/react-dom/",),
    "express": ("/node_modules/express/",),
}

# Short English tokens that must never match bare substring scans of prose.
AMBIGUOUS_FRAMEWORKS = frozenset(
    {"express", "nextjs", "spring", "rails", "vue", "react"}
)

_SOURCE_SAMPLE_LIMIT = 20
_PACKAGE_JSON_DEP_KEYS = (
    "dependencies",
    "devDependencies",
    "peerDependencies",
    "optionalDependencies",
)


def _basename_lower(path: str) -> str:
    return path.rsplit("/", 1)[-1].lower()


def _is_prose_path(path: str) -> bool:
    return _basename_lower(path) in PROSE_BASENAMES


def _is_dep_manifest_path(path: str) -> bool:
    return _basename_lower(path) in DEP_MANIFEST_BASENAMES


def _strip_code_comments(text: str, path: str) -> str:
    """Remove common comment forms so prose inside comments cannot match frameworks."""
    ext = path_ext(path)
    out = text
    if ext in {".js", ".jsx", ".ts", ".tsx", ".java", ".kt", ".go", ".c", ".cpp", ".cs", ".php"}:
        out = re.sub(r"/\*.*?\*/", " ", out, flags=re.DOTALL)
        out = re.sub(r"//.*?$", " ", out, flags=re.MULTILINE)
    if ext in {".py", ".rb"}:
        out = re.sub(r"#.*?$", " ", out, flags=re.MULTILINE)
    if ext == ".py":
        out = re.sub(r'"""[\s\S]*?"""', " ", out)
        out = re.sub(r"'''[\s\S]*?'''", " ", out)
    if ext == ".rb":
        out = re.sub(r"=begin[\s\S]*?=end", " ", out)
    return out


def _package_names_from_package_json(text: str) -> set[str]:
    names: set[str] = set()
    try:
        data = json.loads(text)
    except Exception:
        # Fall back to line scrape for truncated / invalid JSON.
        for line in text.splitlines():
            line = line.strip().rstrip(",")
            if not line.startswith('"') or ":" not in line:
                continue
            name = line.split(":", 1)[0].strip().strip('"')
            if name and name not in {
                "name",
                "version",
                "private",
                "scripts",
                "dependencies",
                "devDependencies",
                "peerDependencies",
                "optionalDependencies",
                "engines",
                "type",
                "main",
                "license",
                "description",
                "author",
                "repository",
            }:
                if line.split(":", 1)[1].strip().startswith('"'):
                    names.add(name.lower())
        return names
    if not isinstance(data, dict):
        return names
    for key in _PACKAGE_JSON_DEP_KEYS:
        block = data.get(key)
        if isinstance(block, dict):
            for name in block:
                if isinstance(name, str) and name:
                    names.add(name.lower())
    return names


def _package_names_from_requirements(text: str) -> set[str]:
    names: set[str] = set()
    for line in text.splitlines():
        raw = line.strip()
        if not raw or raw.startswith("#") or raw.startswith("-"):
            continue
        name = re.split(r"[=<>!~;\s\[]", raw, maxsplit=1)[0].strip()
        if name:
            names.add(name.lower())
    return names


def _package_names_from_pyproject(text: str) -> set[str]:
    names: set[str] = set()
    for match in re.finditer(
        r'^\s*["\']([A-Za-z0-9_.\-]+)["\']\s*([=>~!<]|$)',
        text,
        flags=re.MULTILINE,
    ):
        names.add(match.group(1).lower())
    for match in re.finditer(
        r'^\s*([A-Za-z0-9_.\-]+)\s*=\s*["\']',
        text,
        flags=re.MULTILINE,
    ):
        key = match.group(1).lower()
        if key not in {"name", "version", "description", "readme", "requires-python"}:
            names.add(key)
    return names


def _package_names_from_gemfile(text: str) -> set[str]:
    names: set[str] = set()
    for match in re.finditer(r"""gem\s+['"]([^'"]+)['"]""", text, flags=re.IGNORECASE):
        names.add(match.group(1).lower())
    return names


def _package_names_from_composer(text: str) -> set[str]:
    names: set[str] = set()
    try:
        data = json.loads(text)
    except Exception:
        return names
    if not isinstance(data, dict):
        return names
    for key in ("require", "require-dev"):
        block = data.get(key)
        if isinstance(block, dict):
            for name in block:
                if isinstance(name, str):
                    names.add(name.lower())
    return names


def _package_names_from_go_mod(text: str) -> set[str]:
    names: set[str] = set()
    for match in re.finditer(r"^\s*((?:require\s+)?)([^\s]+)\s+v", text, flags=re.MULTILINE):
        names.add(match.group(2).lower())
    return names


def _package_names_from_cargo(text: str) -> set[str]:
    names: set[str] = set()
    in_deps = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_deps = "dependencies" in stripped.lower()
            continue
        if in_deps and "=" in stripped and not stripped.startswith("#"):
            name = stripped.split("=", 1)[0].strip().strip('"')
            if name:
                names.add(name.lower())
    return names


def _package_names_from_pom(text: str) -> set[str]:
    names: set[str] = set()
    for match in re.finditer(
        r"<artifactId>\s*([^<]+)\s*</artifactId>",
        text,
        flags=re.IGNORECASE,
    ):
        names.add(match.group(1).strip().lower())
    return names


def _package_names_from_gradle(text: str) -> set[str]:
    names: set[str] = set()
    for match in re.finditer(
        r"""(?:implementation|api|compileOnly|runtimeOnly|testImplementation)\s*[(\s]+['"]([^:'"]+):([^:'"]+)""",
        text,
    ):
        names.add(match.group(2).lower())
    return names


def _package_names_from_lockfile(text: str, path: str) -> set[str]:
    """Extract package names from npm/yarn/pnpm lockfiles (best-effort)."""
    names: set[str] = set()
    base = _basename_lower(path)
    if base == "package-lock.json":
        try:
            data = json.loads(text)
        except Exception:
            return names
        packages = data.get("packages") if isinstance(data, dict) else None
        if isinstance(packages, dict):
            for key in packages:
                if not isinstance(key, str) or not key:
                    continue
                # "node_modules/express" or "node_modules/@nestjs/core"
                if "node_modules/" in key:
                    names.add(key.rsplit("node_modules/", 1)[-1].lower())
        deps = data.get("dependencies") if isinstance(data, dict) else None
        if isinstance(deps, dict):
            for name in deps:
                if isinstance(name, str):
                    names.add(name.lower())
        return names
    # yarn.lock / pnpm-lock: lines like "express@^4.18.0:" or "  express:"
    for match in re.finditer(
        r"""^(?:['"]?(@?[\w./-]+?)@[^'"]+['"]?| {2}(@?[\w./-]+)):""",
        text,
        flags=re.MULTILINE,
    ):
        name = match.group(1) or match.group(2)
        if name and name.lower() not in {"dependencies", "packages", "importers"}:
            names.add(name.lower())
    return names


def extract_dependency_names(path: str, text: str) -> set[str]:
    """Return normalized dependency package names from a manifest file."""
    base = _basename_lower(path)
    if base == "package.json":
        return _package_names_from_package_json(text)
    if base in {"package-lock.json", "yarn.lock", "pnpm-lock.yaml"}:
        return _package_names_from_lockfile(text, path)
    if base in {"requirements.txt", "requirements-dev.txt"}:
        return _package_names_from_requirements(text)
    if base == "pyproject.toml":
        return _package_names_from_pyproject(text)
    if base in {"Pipfile", "Pipfile.lock", "poetry.lock"}:
        return _package_names_from_pyproject(text) | _package_names_from_requirements(text)
    if base in {"Gemfile", "Gemfile.lock"}:
        return _package_names_from_gemfile(text)
    if base in {"composer.json", "composer.lock"}:
        return _package_names_from_composer(text)
    if base == "go.mod":
        return _package_names_from_go_mod(text)
    if base == "Cargo.toml":
        return _package_names_from_cargo(text)
    if base == "pom.xml":
        return _package_names_from_pom(text)
    if base in {"build.gradle", "build.gradle.kts"}:
        return _package_names_from_gradle(text)
    if base in {"setup.py", "setup.cfg"}:
        return _package_names_from_requirements(text) | _package_names_from_pyproject(text)
    return set()


def _import_patterns_for_package(pkg: str) -> list[re.Pattern[str]]:
    """Build require/import regexes for a package name (npm or Python module)."""
    esc = re.escape(pkg)
    patterns = [
        # require('express') / require("express/router")
        re.compile(rf"""require\s*\(\s*['"]{esc}(?:/[^'"]*)?['"]\s*\)""", re.IGNORECASE),
        # import x from 'express' / import 'express'
        re.compile(
            rf"""import\s+(?:[\w*\s{{}},]+from\s+)?['"]{esc}(?:/[^'"]*)?['"]""",
            re.IGNORECASE,
        ),
        # const x = await import('express')
        re.compile(rf"""import\s*\(\s*['"]{esc}(?:/[^'"]*)?['"]\s*\)""", re.IGNORECASE),
        # from express import … / import express
        re.compile(rf"""(?:from\s+{esc}(?:\.[\w.]+)?\s+import\b|\bimport\s+{esc}\b)""", re.IGNORECASE),
    ]
    return patterns


def _source_has_framework_import(text: str, path: str, framework: str) -> bool:
    cleaned = _strip_code_comments(text, path)
    packages = FRAMEWORK_DEP_NAMES.get(framework) or frozenset()
    # Also try the FRAMEWORK_HINTS tokens for import paths (e.g. @nestjs).
    hint_pkgs = set(packages)
    for hint in FRAMEWORK_HINTS.get(framework, ()):
        if hint.startswith("@") or "/" in hint:
            hint_pkgs.add(hint.lower())
        elif hint not in {"next", "express", "spring", "rails", "vue", "react"}:
            # Skip ambiguous bare English tokens as import package names only when
            # they are also declared dep names (handled via packages set).
            pass
        else:
            hint_pkgs.add(hint.lower())
    # Always include canonical dep names; for express include "express".
    if framework == "express":
        hint_pkgs.add("express")
    if framework == "nextjs":
        hint_pkgs.add("next")
    if framework == "nestjs":
        hint_pkgs.update({"@nestjs/core", "@nestjs/common"})
    if framework == "angular":
        hint_pkgs.add("@angular/core")
    for pkg in hint_pkgs:
        for pattern in _import_patterns_for_package(pkg):
            if pattern.search(cleaned):
                return True
    return False


def _path_has_framework_evidence(paths_lower: str, framework: str) -> bool:
    for fragment in FRAMEWORK_PATH_EVIDENCE.get(framework, ()):
        if fragment.lower() in paths_lower:
            return True
    return False


def _dep_names_match_framework(dep_names: set[str], framework: str) -> bool:
    wanted = FRAMEWORK_DEP_NAMES.get(framework) or frozenset()
    if not wanted:
        return False
    lower = {d.lower() for d in dep_names}
    if lower & {w.lower() for w in wanted}:
        return True
    # Maven/Gradle style: spring-boot-starter-web matches spring-boot-starter prefix set.
    if framework == "spring":
        for dep in lower:
            if dep.startswith("spring-boot") or dep.startswith("spring-web") or dep == "spring-core":
                return True
    return False


def _detect_frameworks(
    paths: list[str],
    texts: dict[str, str],
) -> list[str]:
    """Detect frameworks from dependency manifests, imports/requires, or strong paths.

    Never uses LICENSE / README / comment prose substring matches.
    """
    paths_lower = "\n".join(p.lower() for p in paths)
    dep_names: set[str] = set()
    source_texts: list[tuple[str, str]] = []

    for path, text in texts.items():
        if _is_prose_path(path):
            continue
        if _is_dep_manifest_path(path):
            dep_names |= extract_dependency_names(path, text)
        elif is_source_file(path):
            source_texts.append((path, text))

    found: set[str] = set()
    for name in FRAMEWORK_HINTS:
        if _dep_names_match_framework(dep_names, name):
            found.add(name)
            continue
        if any(_source_has_framework_import(text, path, name) for path, text in source_texts):
            found.add(name)
            continue
        # Path evidence only for non-ambiguous frameworks, or strong structural paths.
        if _path_has_framework_evidence(paths_lower, name):
            if name in AMBIGUOUS_FRAMEWORKS:
                # Ambiguous names need deps or imports; path-only is too weak except
                # for explicit node_modules/express style evidence already in the map.
                if name == "express" and "/node_modules/express/" in paths_lower:
                    found.add(name)
                elif name != "express":
                    # nextjs/react/vue/spring/rails: require deps or imports only.
                    continue
            else:
                found.add(name)
    return sorted(found)


def _evidence_texts_for_cloud_db(texts: dict[str, str]) -> str:
    """Join non-prose file contents for DB/cloud heuristics."""
    parts: list[str] = []
    for path, text in texts.items():
        if _is_prose_path(path):
            continue
        parts.append(text.lower())
    return "\n".join(parts)


def _detect_from_paths_and_text(paths: list[str], texts: dict[str, str]) -> dict[str, list[str]]:
    """Detect frameworks (strict), databases, and cloud/infra from paths + file texts."""
    frameworks = _detect_frameworks(paths, texts)
    # DB/cloud: path + non-prose text only (exclude LICENSE/README).
    hay = "\n".join(p.lower() for p in paths) + "\n" + _evidence_texts_for_cloud_db(texts)
    databases = [name for name, keys in DB_HINTS.items() if any(k in hay for k in keys)]
    cloud = []
    for name, keys in CLOUD_HINTS.items():
        if any(k.lower() in hay for k in keys):
            cloud.append(name)
    return {
        "frameworks": frameworks,
        "databases": sorted(set(databases)),
        "cloud_infra": sorted(set(cloud)),
    }


def _select_source_samples(paths: list[str], *, limit: int = _SOURCE_SAMPLE_LIMIT) -> list[str]:
    """Prefer app entrypoints for import/require scanning."""
    source = [p for p in paths if is_source_file(p) and not _is_prose_path(p)]
    preferred = (
        "server",
        "app",
        "index",
        "main",
        "application",
        "route",
        "api",
        "boot",
    )

    def rank(path: str) -> tuple[int, str]:
        base = path.rsplit("/", 1)[-1].lower()
        score = 0
        for i, hint in enumerate(preferred):
            if hint in base:
                score -= 10 - i
        return (score, path)

    return sorted(source, key=rank)[:limit]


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
        ref_name = ref or meta.get("default_branch")

        # Read dependency manifests (skip prose/legal files) + sample sources for imports.
        texts: dict[str, str] = {}
        dep_paths = [p for p in manifests if _is_dep_manifest_path(p)][:25]
        for path in dep_paths:
            try:
                texts[path] = client.get_file_content(owner, repo, path, ref=ref_name)
            except Exception:
                continue
        for path in _select_source_samples(paths):
            if path in texts:
                continue
            try:
                texts[path] = client.get_file_content(owner, repo, path, ref=ref_name)
            except Exception:
                continue

        detected = _detect_from_paths_and_text(paths, texts)

        # Key dependency names (lightweight parse of manifests we already fetched)
        key_deps: list[str] = []
        for path, text in texts.items():
            if not _is_dep_manifest_path(path):
                continue
            key_deps.extend(sorted(extract_dependency_names(path, text)))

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
