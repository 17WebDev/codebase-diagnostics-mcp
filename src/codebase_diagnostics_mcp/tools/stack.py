"""Module 7: Tech Stack Inventory."""

from __future__ import annotations

import json
import re
import tomllib
from typing import Annotated, Any

from pydantic import Field

from ..models import Severity
from ._common import (
    CLOUD_HINTS,
    DB_HINTS,
    FRAMEWORK_HINTS,
    OWNER_DESC,
    REF_DESC,
    REPO_DESC,
    TOKEN_DESC,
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
# All entries MUST be lowercase — compared via _basename_lower().
DEP_MANIFEST_BASENAMES = frozenset(
    {
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "npm-shrinkwrap.json",
        "requirements.txt",
        "requirements-dev.txt",
        "pipfile",
        "pipfile.lock",
        "poetry.lock",
        "uv.lock",
        "pdm.lock",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "go.mod",
        "cargo.toml",
        "gemfile",
        "gemfile.lock",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "composer.json",
        "composer.lock",
    }
)

# npm/yarn/pnpm lockfiles — may list transitive packages.
NPM_LOCKFILE_BASENAMES = frozenset(
    {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "npm-shrinkwrap.json",
    }
)
# Python / Ruby lockfiles with first-party package entries.
OTHER_LOCKFILE_BASENAMES = frozenset(
    {
        "poetry.lock",
        "uv.lock",
        "pdm.lock",
        "pipfile.lock",
        "gemfile.lock",
        "composer.lock",
        "cargo.lock",
    }
)

# Infra files fetched for cloud/DB (and Dockerfile install) evidence — lowercase.
INFRA_EVIDENCE_BASENAMES = frozenset(
    {
        "dockerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
        "render.yaml",
        "netlify.toml",
        "vercel.json",
        "wrangler.toml",
        "serverless.yml",
        "serverless.yaml",
    }
)
INFRA_EVIDENCE_SUFFIXES = (".tf", ".tfvars", ".hcl")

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

# Config-file path fragments that alone identify an ambiguous framework.
FRAMEWORK_CONFIG_PATH_OK: dict[str, tuple[str, ...]] = {
    "nextjs": ("next.config.",),
    "vue": ("vue.config.", "nuxt.config."),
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


def _is_requirements_basename(base: str) -> bool:
    """Match requirements.txt and variants like requirements-test.txt / requirements_dev.txt."""
    if base in {"requirements.txt", "requirements-dev.txt"}:
        return True
    return base.startswith("requirements") and base.endswith(".txt")


def _is_dep_manifest_path(path: str) -> bool:
    base = _basename_lower(path)
    if base in DEP_MANIFEST_BASENAMES:
        return True
    return _is_requirements_basename(base)


def _is_infra_evidence_path(path: str) -> bool:
    lower = path.lower().replace("\\", "/")
    base = lower.rsplit("/", 1)[-1]
    if base in INFRA_EVIDENCE_BASENAMES:
        return True
    return any(lower.endswith(suf) for suf in INFRA_EVIDENCE_SUFFIXES)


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


def _pep508_name(spec: str) -> str | None:
    """Extract the distribution name from a PEP 508 requirement string."""
    raw = (spec or "").strip()
    if not raw or raw.startswith("#"):
        return None
    # Strip environment markers / extras: "fastapi>=1.0; python_version>='3.11'"
    raw = raw.split(";", 1)[0].strip()
    name = re.split(r"[<>=!~\s\[]", raw, maxsplit=1)[0].strip().strip("\"'")
    return name.lower() if name else None


def _collect_requirement_strings(value: object, out: set[str]) -> None:
    if isinstance(value, str):
        name = _pep508_name(value)
        if name:
            out.add(name)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _collect_requirement_strings(item, out)
    elif isinstance(value, dict):
        for item in value.values():
            _collect_requirement_strings(item, out)


_DEP_SECTION_MARKERS = (
    "dependencies",
    "optional-dependencies",
    "dependency-groups",
    "dev-dependencies",
    "dev-packages",
    "install_requires",
    "setup_requires",
    "extras_require",
    "[packages]",
    "[project]",
)


def _fallback_declared_dep_names(text: str) -> set[str]:
    """Conservative scrape of package names inside dependency sections only.

    Used when TOML/JSON parsing fails (truncated manifests). Ignores prose such as
    ``description`` fields outside dependency contexts.
    """
    names: set[str] = set()
    in_deps = False
    skip_keys = {
        "name",
        "version",
        "description",
        "authors",
        "license",
        "readme",
        "requires-python",
        "python",
        "project",
        "dependencies",
        "optional-dependencies",
        "dependency-groups",
        "packages",
        "dev-packages",
        "default",
        "develop",
        "source",
        "url",
        "extras",
    }
    for line in text.splitlines():
        lower = line.lower()
        stripped = line.strip()
        if any(marker in lower for marker in _DEP_SECTION_MARKERS):
            in_deps = True
        if not in_deps:
            continue
        # Leaving a dependency section for an unrelated table/key.
        if stripped.startswith("[") and not any(
            m.strip("[]") in lower for m in ("packages", "project", "dependency-groups", "tool.poetry")
        ):
            if "dependencies" not in lower and "packages" not in lower:
                in_deps = False
                continue
        for match in re.finditer(
            r"""["']([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^\]]*\])?(?:[<>=!~].*)?["']""",
            line,
        ):
            name = match.group(1).lower()
            if name not in skip_keys and "." not in name[:1]:
                names.add(name)
        # TOML key = value package maps: django = "^4.2"
        key_match = re.match(
            r"""^\s*["']?([A-Za-z0-9][A-Za-z0-9_.-]*)["']?\s*=""",
            line,
        )
        if key_match:
            name = key_match.group(1).lower()
            if name not in skip_keys:
                names.add(name)
    return names


def _package_names_from_pyproject(text: str) -> set[str]:
    """Parse pyproject.toml project / optional / dependency-group requirements.

    Uses tomllib (stdlib on Python 3.11+). Broken TOML falls back to conservative
    dependency-section matching (not free-text description fields).
    """
    names: set[str] = set()
    try:
        data = tomllib.loads(text)
    except Exception:
        return _fallback_declared_dep_names(text)
    if not isinstance(data, dict):
        return names

    project = data.get("project")
    if isinstance(project, dict):
        _collect_requirement_strings(project.get("dependencies"), names)
        optional = project.get("optional-dependencies")
        if isinstance(optional, dict):
            _collect_requirement_strings(optional, names)

    # PEP 735 dependency-groups
    groups = data.get("dependency-groups")
    if isinstance(groups, dict):
        _collect_requirement_strings(groups, names)

    # Poetry
    tool = data.get("tool")
    if isinstance(tool, dict):
        poetry = tool.get("poetry")
        if isinstance(poetry, dict):
            for key in ("dependencies", "dev-dependencies"):
                block = poetry.get(key)
                if isinstance(block, dict):
                    for name in block:
                        if isinstance(name, str) and name.lower() != "python":
                            names.add(name.lower())
            group = poetry.get("group")
            if isinstance(group, dict):
                for section in group.values():
                    if isinstance(section, dict):
                        deps = section.get("dependencies")
                        if isinstance(deps, dict):
                            for name in deps:
                                if isinstance(name, str):
                                    names.add(name.lower())
    return names


def _package_names_from_poetry_lock(text: str) -> set[str]:
    """Extract first-party package names from poetry.lock / uv.lock / pdm.lock."""
    names: set[str] = set()
    # TOML [[package]] name = "django"
    for match in re.finditer(
        r'(?m)^name\s*=\s*["\']([^"\']+)["\']',
        text,
    ):
        name = match.group(1).lower()
        if name not in {"python"}:
            names.add(name)
    if names:
        return names
    try:
        data = tomllib.loads(text)
    except Exception:
        return _fallback_declared_dep_names(text)
    if isinstance(data, dict):
        packages = data.get("package")
        if isinstance(packages, list):
            for pkg in packages:
                if isinstance(pkg, dict):
                    name = pkg.get("name")
                    if isinstance(name, str):
                        names.add(name.lower())
        elif isinstance(packages, dict):
            for name in packages:
                if isinstance(name, str):
                    names.add(name.lower())
    return names or _fallback_declared_dep_names(text)


def _package_names_from_pipfile(text: str) -> set[str]:
    """Parse Pipfile ``[packages]`` / ``[dev-packages]`` (TOML)."""
    names: set[str] = set()
    try:
        data = tomllib.loads(text)
    except Exception:
        return _fallback_declared_dep_names(text)
    if not isinstance(data, dict):
        return names
    for section in ("packages", "dev-packages"):
        block = data.get(section)
        if isinstance(block, dict):
            for name in block:
                if isinstance(name, str):
                    names.add(name.lower())
    return names


def _fallback_pipfile_lock_names(text: str) -> set[str]:
    """Scrape package keys under ``default`` / ``develop`` from truncated JSON.

    Pipfile.lock has no TOML-style dependency section markers, so the generic
    fallback misses ``"django": {`` entries. Only keys that look like package
    maps (string → object) are collected — never free-text description fields.
    """
    names: set[str] = set()
    lower = text.lower()
    if '"default"' not in lower and '"develop"' not in lower:
        return names
    skip = {
        "default",
        "develop",
        "_meta",
        "meta",
        "hash",
        "version",
        "hashes",
        "markers",
        "extras",
        "index",
        "requires",
        "sources",
        "name",
        "url",
        "verify_ssl",
        "file",
        "ref",
        "git",
        "path",
        "editable",
        "pipfile-spec",
        "requires_python",
    }
    # Package maps are `"name": { ... }`. Also accept a truncated cut-off right
    # after `"name":` (main detects that); meta keys are skipped.
    for match in re.finditer(r'"([A-Za-z0-9_.-]+)"\s*:\s*(?:\{|$)', text, flags=re.MULTILINE):
        name = match.group(1).lower()
        if name not in skip:
            names.add(name)
    return names


def _package_names_from_pipfile_lock(text: str) -> set[str]:
    """Parse Pipfile.lock JSON ``default`` / ``develop`` package maps."""
    names: set[str] = set()
    try:
        data = json.loads(text)
    except Exception:
        return _fallback_pipfile_lock_names(text) or _fallback_declared_dep_names(text)
    if not isinstance(data, dict):
        return names
    for section in ("default", "develop"):
        block = data.get(section)
        if isinstance(block, dict):
            for name in block:
                if isinstance(name, str):
                    names.add(name.lower())
    return names


def _package_names_from_setup_py(text: str) -> set[str]:
    """Extract install_requires / extras_require package names from setup.py."""
    names: set[str] = set()
    # install_requires=["django>=4", 'flask']
    for match in re.finditer(
        r"(?:install_requires|setup_requires|tests_require)\s*=\s*\[(.*?)\]",
        text,
        flags=re.IGNORECASE | re.DOTALL,
    ):
        for item in re.finditer(r"""['"]([^'"]+)['"]""", match.group(1)):
            name = _pep508_name(item.group(1))
            if name:
                names.add(name)
    for match in re.finditer(
        r"extras_require\s*=\s*\{(.*?)\}",
        text,
        flags=re.IGNORECASE | re.DOTALL,
    ):
        for item in re.finditer(r"""['"]([^'"]+)['"]""", match.group(1)):
            # Skip extra group labels when they look like keys without version ops —
            # still safe: framework names as extras are rare; prefer PEP508-looking.
            raw = item.group(1)
            if re.search(r"[<>=!~]", raw) or re.match(r"^[A-Za-z0-9_.-]+$", raw):
                name = _pep508_name(raw)
                if name and name not in {"test", "dev", "docs", "all"}:
                    names.add(name)
    return names or _fallback_declared_dep_names(text)


def _package_names_from_setup_cfg(text: str) -> set[str]:
    """Parse setup.cfg ``install_requires`` / extras_require package lists."""
    names: set[str] = set()
    in_options = False
    collecting_reqs = False
    for line in text.splitlines():
        raw = line.rstrip("\n")
        stripped = raw.strip()
        lower = stripped.lower()
        if lower.startswith("[") and lower.endswith("]"):
            in_options = lower == "[options]" or lower.startswith("[options.extras_require")
            collecting_reqs = in_options and lower.startswith("[options.extras_require")
            continue
        if not in_options or not stripped or stripped.startswith("#"):
            continue
        # Option keys start at column 0 (no leading whitespace).
        if raw[:1] not in {" ", "\t"} and re.match(r"^[A-Za-z0-9_.-]+\s*=", stripped):
            key, _, rest = stripped.partition("=")
            key_l = key.strip().lower()
            if key_l in {"install_requires", "setup_requires"}:
                collecting_reqs = True
                for part in re.split(r"[\s;]+", rest.strip()):
                    name = _pep508_name(part)
                    if name:
                        names.add(name)
            elif in_options and lower.startswith("[options.extras_require") is False:
                # Another [options] key — stop install_requires collection.
                # Extras group labels (under [options.extras_require]) keep collecting.
                if not collecting_reqs or key_l in {
                    "packages",
                    "python_requires",
                    "zip_safe",
                    "include_package_data",
                    "package_dir",
                }:
                    collecting_reqs = False
            else:
                collecting_reqs = True
            continue
        if collecting_reqs:
            name = _pep508_name(stripped)
            if name:
                names.add(name)
    return names


def _npm_package_token_name(token: str) -> str | None:
    """Strip version suffixes from npm/yarn/pnpm tokens, including scoped packages."""
    t = (token or "").strip().strip("\"'")
    if not t or t.startswith("-") or t in {".", ".."}:
        return None
    if t.startswith("@"):
        # @scope/name or @scope/name@version / @scope/name@^1
        if t.count("@") >= 2:
            scope_pkg, _ver = t.rsplit("@", 1)
            return scope_pkg.lower() if scope_pkg.startswith("@") else t.lower()
        return t.lower()
    if "@" in t:
        return t.split("@", 1)[0].lower()
    return t.lower()


# --- Dockerfile dependency extraction (linear-time, tolerant) -----------------

_DOCKER_NPM_EXES = frozenset({"npm", "yarn", "pnpm", "bun"})
_DOCKER_PIP_EXES = frozenset({"pip", "pip3", "poetry", "uv"})
_DOCKER_SHELL_EXES = frozenset({"sh", "bash", "dash", "zsh", "ash"})
# Per package-manager: flags whose next argv token is a value (not a package).
# Checked against each tool's docs. Unknown flags take no value.
# Notably pip ``--user`` is boolean (install to user site) — not listed here.
_DOCKER_VALUE_FLAGS_BY_TOOL: dict[str, frozenset[str]] = {
    "npm": frozenset(
        {
            "--prefix",
            "--userconfig",
            "--globalconfig",
            "--cache",
            "--tmp",
            "--tmpdir",
            "--registry",
            "--tag",
            "--workspace",
            "-w",
            "--omit",
            "--include",
            "--install-strategy",
            "--before",
            "--loglevel",
            "--logs-dir",
            "--logs-max",
            "--fetch-retries",
            "--fetch-retry-mintimeout",
            "--fetch-retry-maxtimeout",
            "--fetch-retry-factor",
            "--fetch-timeout",
            "--otp",
            "--access",
            "--script-shell",
            "--shell",
            "--node-options",
        }
    ),
    "yarn": frozenset(
        {
            "--cwd",
            "--registry",
            "--network-timeout",
            "--network-concurrency",
            "--mutex",
            "--preferred-cache-folder",
            "--cache-folder",
            "--modules-folder",
            "--global-folder",
            "--prefix",
            "--mode",  # Yarn Berry
        }
    ),
    "pnpm": frozenset(
        {
            "--dir",
            "-C",
            "--prefix",
            "--store-dir",
            "--global-dir",
            "--cache-dir",
            "--state-dir",
            "--virtual-store-dir",
            "--lockfile-dir",
            "--modules-dir",
            "--registry",
            "--filter",
            "-F",
            "--test-pattern",
            "--changed-files-ignore-pattern",
            "--hoist-pattern",
            "--public-hoist-pattern",
            "--npm-path",
            "--loglevel",
            "--reporter",
            "--network-concurrency",
            "--child-concurrency",
            "--fetch-retries",
            "--fetch-retry-factor",
            "--fetch-retry-mintimeout",
            "--fetch-retry-maxtimeout",
            "--fetch-timeout",
        }
    ),
    "bun": frozenset(
        {
            "--cwd",
            "--config",
            "-c",
            "--backend",
            "--linker",
            "--registry",
            "--cache-dir",
        }
    ),
    "pip": frozenset(
        {
            "-r",
            "--requirement",
            "-c",
            "--constraint",
            "-e",
            "--editable",
            "-t",
            "--target",
            "--platform",
            "--python-version",
            "--implementation",
            "--abi",
            "--root",
            "--prefix",
            "--src",
            "-b",
            "--build",
            "--upgrade-strategy",
            "-i",
            "--index-url",
            "--pypi-url",
            "--extra-index-url",
            "-f",
            "--find-links",
            "--no-binary",
            "--only-binary",
            "--progress-bar",
            "--root-user-action",
            "--report",
            "--group",
            "--python",
            "--config-settings",
            "-C",
            "--global-option",
            "--hash",
            "--use-feature",
            "--use-deprecated",
            "--client-cert",
            "--cert",
            "--proxy",
            "--retries",
            "--timeout",
            "--exists-action",
            "--trusted-host",
            "--key",
            "--log",
            "--refresh-package",
            "--uploaded-prior-to",
            "--all-releases",
            "--only-final",
        }
    ),
    "uv": frozenset(
        {
            # ``uv pip install`` mirrors pip value flags; ``uv add`` extras included.
            "-r",
            "--requirement",
            "--requirements",
            "-c",
            "--constraint",
            "-e",
            "--editable",
            "-t",
            "--target",
            "--python",
            "--python-version",
            "--platform",
            "--implementation",
            "--abi",
            "--root",
            "--prefix",
            "--src",
            "--upgrade-strategy",
            "-i",
            "--index-url",
            "--index",
            "--default-index",
            "--extra-index-url",
            "-f",
            "--find-links",
            "--find-link",
            "--no-binary",
            "--only-binary",
            "--config-settings",
            "--config-file",
            "--cache-dir",
            "--directory",
            "--project",
            "--package",
            "--group",
            "--optional",
            "--python-preference",
            "--link-mode",
            "--index-strategy",
            "--keyring-provider",
            "--resolver",
            "--reinstall-package",
            "--upgrade-package",
            "-P",
            "--with",
            "--exclude-newer",
        }
    ),
    "poetry": frozenset(
        {
            "--directory",
            "-C",
            "--project",
            "--group",
            "-G",
            "--extras",
            "-E",
            "--python",
            "--source",
            "-e",
            "--editable",
            "--platform",
            "--marker",
            "--config-settings",
        }
    ),
}


def _dockerfile_value_flags(tool: str) -> frozenset[str]:
    return _DOCKER_VALUE_FLAGS_BY_TOOL.get(tool, frozenset())


def _dockerfile_advance_past_flag(
    tokens: list[str], index: int, value_flags: frozenset[str]
) -> int:
    """Advance past a flag token; unknown flags take no value."""
    if index >= len(tokens):
        return index
    t = tokens[index]
    if "=" in t:
        return index + 1
    flag = t.split("=", 1)[0]
    if flag in value_flags:
        return index + 2
    return index + 1


def _dockerfile_escape_char(text: str) -> str:
    """Return the continuation escape character (default ``\\``, or from ``# escape=``)."""
    for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        stripped = line.strip()
        if not stripped:
            continue
        if not stripped.startswith("#"):
            return "\\"
        # Parser directive must appear before any non-comment instruction.
        lower = stripped.lower()
        if lower.startswith("# escape="):
            val = stripped.split("=", 1)[1].strip()
            # Only unwrap matching quotes; do not strip backtick when it *is* the value.
            if len(val) >= 2 and val[0] == val[-1] and val[0] in "'\"":
                val = val[1:-1]
            return val[:1] if val else "\\"
        if lower.startswith("# syntax="):
            continue
        # Other comments before instructions are fine; keep scanning for escape=.
    return "\\"


def _dockerfile_strip_inline_comment(line: str) -> str:
    """Remove an unquoted trailing ``# ...`` comment in linear time."""
    in_single = False
    in_double = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            # Treat as comment when at start or preceded by whitespace.
            if i == 0 or line[i - 1] in " \t":
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _dockerfile_peel_leading_flags(body: str) -> str:
    """Remove leading ``--flag`` / ``--mount=…`` tokens without disturbing JSON ``[``."""
    text = (body or "").lstrip()
    while text.startswith("--"):
        in_single = False
        in_double = False
        i = 0
        n = len(text)
        while i < n:
            ch = text[i]
            if ch == "'" and not in_double:
                in_single = not in_single
            elif ch == '"' and not in_single:
                in_double = not in_double
            elif not in_single and not in_double:
                if ch in " \t\n\r" or ch == "[":
                    break
            i += 1
        text = text[i:].lstrip()
    return text


def _dockerfile_instruction_bodies(text: str) -> list[str]:
    """Yield shell/JSON bodies for RUN / CMD / ENTRYPOINT / ONBUILD RUN.

    Joins continuation lines (backslash or ``# escape=`` char), drops comment
    lines, supports heredocs, and never raises on malformed input.
    """
    normalized = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    escape = _dockerfile_escape_char(normalized)
    raw_lines = normalized.split("\n")
    bodies: list[str] = []
    i = 0
    n = len(raw_lines)

    def _is_comment_or_blank(s: str) -> bool:
        t = s.strip()
        return (not t) or t.startswith("#")

    while i < n:
        line = raw_lines[i]
        stripped = line.strip()
        if _is_comment_or_blank(stripped):
            i += 1
            continue

        # Join physical continuations (escape at EOL); skip blank/comment between.
        physical = [_dockerfile_strip_inline_comment(line)]
        while physical[-1].endswith(escape):
            physical[-1] = physical[-1][: -len(escape)].rstrip()
            i += 1
            while i < n and _is_comment_or_blank(raw_lines[i]):
                i += 1
            if i >= n:
                break
            physical.append(_dockerfile_strip_inline_comment(raw_lines[i]))
        joined = " ".join(p for p in physical if p)
        i += 1

        parts = joined.split(None, 1)
        if not parts:
            continue
        keyword = parts[0].upper()
        rest = parts[1] if len(parts) > 1 else ""

        if keyword == "ONBUILD":
            sub = rest.split(None, 1)
            if not sub or sub[0].upper() != "RUN":
                continue
            keyword = "RUN"
            rest = sub[1] if len(sub) > 1 else ""

        if keyword not in {"RUN", "CMD", "ENTRYPOINT"}:
            continue

        # Peel --mount / other RUN flags before detecting heredoc or command.
        rest_peeled = _dockerfile_peel_leading_flags(rest)
        heredoc_token = rest_peeled.lstrip()
        if heredoc_token.startswith("<<"):
            marker = heredoc_token[2:].strip()
            if marker.startswith("-"):
                marker = marker[1:].lstrip()
            # Delimiter is the first token; ignore anything after on the same line.
            delim = marker.split(None, 1)[0].strip("'\"") if marker else ""
            body_lines: list[str] = []
            while i < n:
                hl = raw_lines[i]
                i += 1
                if delim and (hl.rstrip("\n\r") == delim or hl.strip() == delim):
                    break
                body_lines.append(hl)
            bodies.append("\n".join(body_lines))
            continue

        bodies.append(rest)

    return bodies


def _dockerfile_tokenize_shell(text: str) -> list[str]:
    """Split into argv-like tokens respecting single/double quotes (linear)."""
    tokens: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(text or "")
    while i < n:
        ch = text[i]
        if in_single:
            if ch == "'":
                in_single = False
            else:
                buf.append(ch)
            i += 1
            continue
        if in_double:
            if ch == '"':
                in_double = False
            elif ch == "\\" and i + 1 < n:
                buf.append(text[i + 1])
                i += 2
                continue
            else:
                buf.append(ch)
            i += 1
            continue
        if ch in " \t\n\r":
            if buf:
                tokens.append("".join(buf))
                buf = []
            i += 1
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        buf.append(ch)
        i += 1
    if buf:
        tokens.append("".join(buf))
    return tokens


def _dockerfile_split_commands(text: str) -> list[str]:
    """Split on ``&&`` ``||`` ``;`` ``|`` and newlines outside quotes (linear)."""
    parts: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(text or "")
    while i < n:
        ch = text[i]
        if in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            buf.append(ch)
            if ch == '"':
                in_double = False
            elif ch == "\\" and i + 1 < n:
                buf.append(text[i + 1])
                i += 2
                continue
            i += 1
            continue
        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue
        if ch == "\n":
            parts.append("".join(buf))
            buf = []
            i += 1
            continue
        if ch == ";" or ch == "|":
            # Treat | and ; as separators (pipeline / sequence).
            if ch == "|" and i + 1 < n and text[i + 1] == "|":
                parts.append("".join(buf))
                buf = []
                i += 2
                continue
            parts.append("".join(buf))
            buf = []
            i += 1
            continue
        if ch == "&" and i + 1 < n and text[i + 1] == "&":
            parts.append("".join(buf))
            buf = []
            i += 2
            continue
        buf.append(ch)
        i += 1
    parts.append("".join(buf))
    return [p.strip() for p in parts if p.strip()]


def _dockerfile_exe_basename(token: str) -> str:
    t = (token or "").strip().strip("\"'")
    if "/" in t:
        t = t.rsplit("/", 1)[-1]
    return t.lower()


def _dockerfile_collect_pkg_args(
    tokens: list[str], *, kind: str, tool: str
) -> set[str]:
    """Collect exact package names after an install verb; skip flags/values."""
    names: set[str] = set()
    value_flags = _dockerfile_value_flags(tool)
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t.startswith("-"):
            i = _dockerfile_advance_past_flag(tokens, i, value_flags)
            continue
        if kind == "npm":
            name = _npm_package_token_name(t)
        else:
            name = _pep508_name(t)
        if name:
            names.add(name)
        i += 1
    return names


def _dockerfile_names_from_argv(argv: list[str]) -> set[str]:
    """Find package-manager install verbs in an argv list and collect packages."""
    names: set[str] = set()
    if not argv:
        return names
    tokens = [a for a in argv if isinstance(a, str) and a != ""]
    i = 0
    n = len(tokens)

    while i < n:
        raw = tokens[i]
        exe = _dockerfile_exe_basename(raw)

        # Skip sudo / env assignments / bare flags at this position.
        if exe == "sudo":
            i += 1
            continue
        # ``env [NAME=VALUE]... command`` — peel and keep scanning for the real cmd.
        if exe == "env":
            i += 1
            while i < n:
                tok = tokens[i]
                if tok.startswith("-"):
                    # ``env -u NAME`` / ``env --unset NAME`` take a value.
                    flag = tok.split("=", 1)[0]
                    if flag in {"-u", "--unset"}:
                        i = _dockerfile_advance_past_flag(
                            tokens, i, frozenset({"-u", "--unset"})
                        )
                    else:
                        i += 1
                    continue
                if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tok):
                    i += 1
                    continue
                break
            continue
        if "=" in raw and not raw.startswith("-") and exe not in (
            _DOCKER_NPM_EXES | _DOCKER_PIP_EXES | {"python", "python3", "pip", "pip3"}
        ):
            # KEY=value environment assignment.
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", raw):
                i += 1
                continue
        if raw.startswith("-") and exe not in _DOCKER_NPM_EXES:
            # Could be python -m … handled below; otherwise skip lone flags later.
            pass

        # sh/bash -c / -lc 'script'
        if exe in _DOCKER_SHELL_EXES:
            j = i + 1
            script: str | None = None
            while j < n:
                opt = tokens[j]
                if opt in {"-c", "-lc", "-c"} or opt.startswith("-") and "c" in opt.lstrip("-"):
                    # -c / -lc / -ec etc. — next token is the script when present.
                    if opt in {"-c", "-lc"} or (
                        opt.startswith("-") and not opt.startswith("--") and "c" in opt
                    ):
                        if j + 1 < n:
                            script = tokens[j + 1]
                        break
                if opt.startswith("-"):
                    j += 1
                    continue
                break
            if script is not None:
                names |= _dockerfile_names_from_shell_script(script)
            return names

        # python[3] -m pip install …
        if exe in {"python", "python3"}:
            if i + 3 < n and tokens[i + 1] == "-m" and _dockerfile_exe_basename(tokens[i + 2]) in {
                "pip",
                "pip3",
            }:
                rest = tokens[i + 3 :]
                pip_flags = _dockerfile_value_flags("pip")
                k = 0
                while k < len(rest) and rest[k].startswith("-"):
                    k = _dockerfile_advance_past_flag(rest, k, pip_flags)
                if k < len(rest) and rest[k].lower() == "install":
                    names |= _dockerfile_collect_pkg_args(
                        rest[k + 1 :], kind="pep508", tool="pip"
                    )
            return names

        # npm / yarn / pnpm / bun
        if exe in _DOCKER_NPM_EXES:
            rest = tokens[i + 1 :]
            tool_flags = _dockerfile_value_flags(exe)
            k = 0
            while k < len(rest) and rest[k].startswith("-"):
                k = _dockerfile_advance_past_flag(rest, k, tool_flags)
            if k >= len(rest):
                return names
            verb = rest[k].lower()
            # yarn global add <pkgs>
            if exe == "yarn" and verb == "global":
                g = k + 1
                while g < len(rest) and rest[g].startswith("-"):
                    g = _dockerfile_advance_past_flag(rest, g, tool_flags)
                if g < len(rest) and rest[g].lower() == "add":
                    names |= _dockerfile_collect_pkg_args(
                        rest[g + 1 :], kind="npm", tool="yarn"
                    )
                return names
            ok = False
            if exe == "npm" and verb in {"install", "i", "ci", "add"}:
                # npm ci has no packages — only count when install/add/i with args
                ok = verb != "ci"
            elif exe in {"yarn", "pnpm"} and verb == "add":
                ok = True
            elif exe == "bun" and verb in {"add", "install"}:
                ok = True
            if ok:
                names |= _dockerfile_collect_pkg_args(
                    rest[k + 1 :], kind="npm", tool=exe
                )
            return names

        # pip / pip3 / poetry / uv
        if exe in _DOCKER_PIP_EXES:
            rest = tokens[i + 1 :]
            tool = "pip" if exe in {"pip", "pip3"} else exe
            if exe == "uv" and rest and rest[0].lower() == "pip":
                rest = rest[1:]
                tool = "uv"
            tool_flags = _dockerfile_value_flags(tool)
            k = 0
            while k < len(rest) and rest[k].startswith("-"):
                k = _dockerfile_advance_past_flag(rest, k, tool_flags)
            if k >= len(rest):
                return names
            verb = rest[k].lower()
            if verb in {"install", "add"}:
                names |= _dockerfile_collect_pkg_args(
                    rest[k + 1 :], kind="pep508", tool=tool
                )
            return names

        # Unrecognized leading token — advance past env/flags/cd and keep scanning.
        if exe in {"cd", "export", "set", "unset", "true", "false", ":", "command"}:
            # cd /path — skip path arg
            if exe == "cd" and i + 1 < n:
                i += 2
            else:
                i += 1
            continue
        if raw.startswith("-"):
            # Tool unknown yet — unknown flags take no value.
            i = _dockerfile_advance_past_flag(tokens, i, frozenset())
            continue
        # Unknown command (echo/printf/uninstall/…) — stop this argv walk.
        if exe in {"echo", "printf", "label", "uninstall", "remove", "rm"}:
            return names
        # Fall through: try next token (e.g. after a lone assignment already handled).
        i += 1

    return names


def _dockerfile_names_from_shell_script(script: str) -> set[str]:
    names: set[str] = set()
    for command in _dockerfile_split_commands(script):
        # Ignore uninstall-style commands entirely.
        lower = command.lstrip().lower()
        if lower.startswith("npm uninstall") or lower.startswith("pip uninstall"):
            continue
        if lower.startswith("echo ") or lower.startswith("printf "):
            continue
        argv = _dockerfile_tokenize_shell(command)
        names |= _dockerfile_names_from_argv(argv)
    return names


def _dockerfile_parse_json_or_fallback(body: str) -> list[str] | None:
    """Return JSON exec argv, or None to fall back to shell parsing."""
    text = (body or "").lstrip()
    if not text.startswith("["):
        return None
    try:
        data = json.loads(text)
    except Exception:
        # Malformed JSON — treat the whole body as shell (safe fallback).
        return None
    if isinstance(data, list) and all(isinstance(x, str) for x in data):
        return data
    return None


def _package_names_from_dockerfile(text: str) -> set[str]:
    """Extract dependency names from Dockerfile install commands (tolerant, O(n)).

    Handles continuations (including ``# escape=``), CRLF, heredocs, JSON exec
    (and ``sh -c`` inside it), RUN flags such as ``--mount``, env prefixes,
    ``sudo``, absolute paths, ``python -m pip``, CMD/ENTRYPOINT/ONBUILD RUN, and
    command chaining. Echo/printf/LABEL/ENV/comments/uninstall are ignored.
    """
    names: set[str] = set()
    try:
        bodies = _dockerfile_instruction_bodies(text)
    except Exception:
        return names
    for body in bodies:
        try:
            stripped = _dockerfile_peel_leading_flags(body)
            argv = _dockerfile_parse_json_or_fallback(stripped)
            if argv is not None:
                names |= _dockerfile_names_from_argv(argv)
                continue
            names |= _dockerfile_names_from_shell_script(stripped)
        except Exception:
            continue
    return names


def _package_names_from_gemfile(text: str) -> set[str]:
    """Parse Gemfile gem declarations; ignore =begin/=end and # comments."""
    names: set[str] = set()
    cleaned = re.sub(r"=begin[\s\S]*?=end", " ", text, flags=re.IGNORECASE)
    cleaned = re.sub(r"#.*?$", " ", cleaned, flags=re.MULTILINE)
    for match in re.finditer(r"""gem\s+['"]([^'"]+)['"]""", cleaned, flags=re.IGNORECASE):
        names.add(match.group(1).lower())
    return names


def _package_names_from_gemfile_lock(text: str) -> set[str]:
    """Parse Gemfile.lock specs entries (4-space ``name (version)`` lines)."""
    names: set[str] = set()
    in_specs = False
    for line in text.splitlines():
        if line.strip() == "specs:":
            in_specs = True
            continue
        if in_specs and line and not line.startswith(" ") and line.strip().endswith(":"):
            in_specs = False
            continue
        if not in_specs:
            continue
        # Top-level gem under specs: exactly 4 spaces before the name.
        match = re.match(r"^ {4}([A-Za-z0-9_-]+) \(", line)
        if match:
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
    """Return normalized dependency package names from a manifest or Dockerfile."""
    base = _basename_lower(path)
    if base == "package.json":
        return _package_names_from_package_json(text)
    if base in NPM_LOCKFILE_BASENAMES:
        return _package_names_from_lockfile(text, path)
    if _is_requirements_basename(base):
        return _package_names_from_requirements(text)
    if base == "pyproject.toml":
        return _package_names_from_pyproject(text)
    if base == "pipfile":
        return _package_names_from_pipfile(text)
    if base == "pipfile.lock":
        return _package_names_from_pipfile_lock(text)
    if base in {"poetry.lock", "uv.lock", "pdm.lock"}:
        return _package_names_from_poetry_lock(text)
    if base == "gemfile":
        return _package_names_from_gemfile(text)
    if base == "gemfile.lock":
        return _package_names_from_gemfile_lock(text)
    if base in {"composer.json", "composer.lock"}:
        return _package_names_from_composer(text)
    if base == "go.mod":
        return _package_names_from_go_mod(text)
    if base == "cargo.toml":
        return _package_names_from_cargo(text)
    if base == "pom.xml":
        return _package_names_from_pom(text)
    if base in {"build.gradle", "build.gradle.kts"}:
        return _package_names_from_gradle(text)
    if base == "setup.py":
        return _package_names_from_setup_py(text)
    if base == "setup.cfg":
        return _package_names_from_setup_cfg(text)
    if base == "dockerfile":
        return _package_names_from_dockerfile(text)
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


def _strip_hash_comments(text: str) -> str:
    return re.sub(r"#.*?$", " ", text, flags=re.MULTILINE)


def _detect_frameworks(
    paths: list[str],
    texts: dict[str, str],
) -> list[str]:
    """Detect frameworks from dependency manifests, imports/requires, or strong paths.

    Never uses LICENSE / README / comment prose substring matches.
    Express is never reported from an npm lockfile alone without a package.json
    declaration (lockfiles include transitive packages).
    """
    paths_lower = "\n".join(p.lower() for p in paths)
    direct_names: set[str] = set()  # package.json + non-lock manifests + Dockerfile
    lock_names: set[str] = set()
    source_texts: list[tuple[str, str]] = []
    has_package_json = False

    for path, text in texts.items():
        if _is_prose_path(path):
            continue
        base = _basename_lower(path)
        if base == "package.json":
            has_package_json = True
            direct_names |= extract_dependency_names(path, text)
            continue
        if _is_dep_manifest_path(path) or base == "dockerfile":
            names = extract_dependency_names(path, text)
            if base in NPM_LOCKFILE_BASENAMES:
                lock_names |= names
            elif base in OTHER_LOCKFILE_BASENAMES:
                # poetry/uv/pdm/gemfile locks: first-party package entries are OK
                direct_names |= names
            else:
                direct_names |= names
            continue
        if is_source_file(path):
            source_texts.append((path, text))

    dep_names = direct_names | lock_names

    found: set[str] = set()
    for name in FRAMEWORK_HINTS:
        if name == "express":
            # Never Express from lockfile alone when package.json doesn't declare it.
            express_ok = _dep_names_match_framework(direct_names, "express")
            if not express_ok and not has_package_json:
                express_ok = False  # lock-only still insufficient for express
            if express_ok:
                found.add(name)
                continue
        elif _dep_names_match_framework(dep_names, name):
            found.add(name)
            continue
        if any(_source_has_framework_import(text, path, name) for path, text in source_texts):
            found.add(name)
            continue
        if not _path_has_framework_evidence(paths_lower, name):
            continue
        if name in AMBIGUOUS_FRAMEWORKS:
            # Ambiguous names: allow only strong config/module path fragments.
            if any(frag in paths_lower for frag in FRAMEWORK_CONFIG_PATH_OK.get(name, ())):
                found.add(name)
            continue
        found.add(name)
    return sorted(found)


def _evidence_texts_for_cloud_db(texts: dict[str, str]) -> str:
    """Join non-prose structured file contents for DB/cloud heuristics (comments stripped)."""
    parts: list[str] = []
    for path, text in texts.items():
        if _is_prose_path(path):
            continue
        # Prefer infra + dep manifests; skip arbitrary source prose.
        if not (
            _is_dep_manifest_path(path)
            or _is_infra_evidence_path(path)
            or _basename_lower(path) == "dockerfile"
        ):
            continue
        cleaned = _strip_hash_comments(text)
        base = _basename_lower(path)
        if base.endswith((".yml", ".yaml", ".tf", ".tfvars", ".hcl")):
            cleaned = re.sub(r"/\*.*?\*/", " ", cleaned, flags=re.DOTALL)
            # HCL / Terraform also uses // line comments.
            cleaned = re.sub(r"//.*?$", " ", cleaned, flags=re.MULTILINE)
        parts.append(cleaned.lower())
    return "\n".join(parts)


def _detect_from_paths_and_text(paths: list[str], texts: dict[str, str]) -> dict[str, list[str]]:
    """Detect frameworks (strict), databases, and cloud/infra from paths + file texts."""
    frameworks = _detect_frameworks(paths, texts)
    # DB/cloud: paths + structured infra/manifest contents (not LICENSE/README/comments).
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
    owner: Annotated[str, Field(description=OWNER_DESC)],
    repo: Annotated[str, Field(description=REPO_DESC)],
    ref: Annotated[str | None, Field(description=REF_DESC)] = None,
    token: Annotated[str | None, Field(description=TOKEN_DESC)] = None,
) -> dict:
    """Inventory languages, frameworks, databases, cloud/infra evidence, and key dependencies.

    Use when you need a stack map before deeper debt or diligence work. Prefer
    ``run_tech_due_diligence`` for license/wrapper/AI liability, or
    ``run_full_codebase_audit`` to include every module. Detection is heuristic
    from manifests and sampled sources — not a live runtime probe.

    Reads languages, dependency manifests, infra files, and sampled sources via
    the read-only GitHub API (often dozens of content GETs). Auth: optional
    read-only ``token``, or hosted GitHub sign-in for private repos.

    Returns stack inventory findings/summary. Typical cost: higher than single
    audit modules; expect more API calls and several–tens of seconds on large
    monorepos.
    """
    try:
        client, meta, tree = connect_repo(owner, repo, ref=ref, token=token)
        paths = blob_paths(tree)
        findings = []

        languages = client.list_languages(owner, repo)
        manifests = client.list_dependency_manifests(tree)
        ref_name = ref or meta.get("default_branch")

        # Read dependency manifests, infra evidence, and sample sources for imports.
        texts: dict[str, str] = {}
        required_fetch_errors: list[str] = []
        optional_fetch_errors: list[str] = []
        dep_paths = [p for p in manifests if _is_dep_manifest_path(p)][:25]
        infra_paths = [
            p for p in manifests if _is_infra_evidence_path(p) and p not in dep_paths
        ][:20]
        # Also pick infra paths from the full tree (suffixes / Dockerfiles) if not listed.
        for path in paths:
            if _is_infra_evidence_path(path) and path not in infra_paths and path not in dep_paths:
                infra_paths.append(path)
            if len(infra_paths) >= 20:
                break
        source_paths = [p for p in _select_source_samples(paths) if p not in dep_paths]

        def _fetch(path: str, *, required: bool) -> None:
            try:
                texts[path] = client.get_file_content(owner, repo, path, ref=ref_name)
            except Exception as exc:  # noqa: BLE001
                msg = f"Failed to fetch `{path}`: {exc}"
                if required:
                    required_fetch_errors.append(msg)
                else:
                    optional_fetch_errors.append(msg)

        for path in dep_paths:
            _fetch(path, required=True)
        for path in infra_paths:
            _fetch(path, required=False)
        for path in source_paths:
            if path in texts:
                continue
            _fetch(path, required=False)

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

        dep_fetch_failed = bool(dep_paths) and not any(p in texts for p in dep_paths)
        # Mild partial: some required manifests failed but at least one succeeded,
        # and/or optional infra/source samples failed.
        mild_partial = bool(optional_fetch_errors) or (
            bool(required_fetch_errors) and not dep_fetch_failed
        )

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
        # Only raise "commit your manifests" when the tree truly has none —
        # not when every fetch failed (that is an Errors + remediation case).
        if not manifests and not dep_fetch_failed:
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
        partial = mild_partial or dep_fetch_failed
        summary: dict[str, Any] = {
            # Hard failure only when every required dependency manifest fetch failed.
            "ok": not dep_fetch_failed,
            "partial": partial,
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
        if dep_fetch_failed:
            summary["inventory_unavailable"] = True
            summary["remediation"] = (
                "Retry with a GitHub token, or wait for rate-limit reset, then re-run "
                "inventory_tech_stack. Dependency inventory is unavailable until manifests "
                "can be fetched."
            )
        if key_deps_total > len(key_deps):
            summary["key_dependencies_total"] = key_deps_total
            summary["key_dependencies_truncated"] = True
        if len(manifests) > len(manifests_capped):
            summary["manifests_total"] = len(manifests)
            summary["manifests_truncated"] = True
        if len(topics) > 80:
            summary["topics_total"] = len(topics)
            summary["topics_truncated"] = True
        # Hard errors vs mild warnings — optional failures must not fail full_audit.
        errors = required_fetch_errors[:20] if dep_fetch_failed else None
        if dep_fetch_failed and not errors:
            errors = [
                "Dependency manifests could not be fetched (auth, rate limit, or network)."
            ]
        warnings: list[str] | None = None
        if mild_partial:
            warnings = (required_fetch_errors + optional_fetch_errors)[:20]
        return finish_result(
            TOOL,
            summary,
            findings,
            errors=errors,
            warnings=warnings,
        )
    except Exception as exc:  # noqa: BLE001
        return safe_tool_error(TOOL, exc)
