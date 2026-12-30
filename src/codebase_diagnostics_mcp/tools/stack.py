"""Module 7: Tech Stack Inventory."""

from __future__ import annotations

import json
import re
import tomllib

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


# Shell-form install verbs → how to parse subsequent package tokens.
_DOCKER_SHELL_INSTALL_RE = re.compile(
    r"(?:"
    r"pip(?:3)?\s+install|python\s+-m\s+pip\s+install|uv\s+pip\s+install|uv\s+add|"
    r"poetry\s+add|"
    r"npm\s+install|npm\s+i\b|yarn\s+add|pnpm\s+add|bun\s+add|bun\s+install"
    r")\s+(.+)$",
    re.IGNORECASE,
)
_DOCKER_NPM_LIKE = frozenset({"npm", "yarn", "pnpm", "bun"})


def _dockerfile_logical_lines(text: str) -> list[str]:
    """Join backslash-continued Dockerfile lines; tolerate CRLF and trailing ``\\``.

    Blank lines and full-line ``#`` comments between continued segments are
    skipped so multi-line ``RUN`` installs still parse. Comment-only lines that
    are not part of a continuation are dropped (so ``# RUN npm install`` is
    ignored). A dangling backslash at EOF does not raise.
    """
    normalized = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    logical: list[str] = []
    buf: list[str] = []
    continuing = False
    for line in normalized.split("\n"):
        stripped = line.strip()
        if continuing and (not stripped or stripped.startswith("#")):
            continue
        if not continuing and stripped.startswith("#"):
            continue
        # Inline `#` comments on shell-form lines (best-effort; not inside quotes).
        code = re.sub(r"\s+#.*$", "", line).rstrip()
        if code.endswith("\\"):
            buf.append(code[:-1].rstrip())
            continuing = True
            continue
        if continuing:
            buf.append(code)
            logical.append(" ".join(p for p in buf if p))
            buf = []
            continuing = False
        else:
            if code.strip():
                logical.append(code)
    if buf:
        logical.append(" ".join(p for p in buf if p))
    return logical


def _dockerfile_tokens_from_shell_tail(tail: str, *, kind: str) -> set[str]:
    names: set[str] = set()
    for token in tail.split():
        if token.startswith("-"):
            continue
        if kind == "npm":
            name = _npm_package_token_name(token)
        else:
            name = _pep508_name(token)
        if name:
            names.add(name)
    return names


def _split_dockerfile_shell_and(command: str) -> list[str]:
    """Split on ``&&`` outside quotes so echoed install text is not treated as a command."""
    parts: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    i = 0
    text = command or ""
    while i < len(text):
        ch = text[i]
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
        elif ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
        elif (
            ch == "&"
            and not in_single
            and not in_double
            and i + 1 < len(text)
            and text[i + 1] == "&"
        ):
            parts.append("".join(buf))
            buf = []
            i += 2
            continue
        else:
            buf.append(ch)
        i += 1
    parts.append("".join(buf))
    return parts


def _dockerfile_names_from_shell_command(command: str) -> set[str]:
    """Parse one shell segment (after ``RUN`` / ``&&``) for install package names."""
    names: set[str] = set()
    text = (command or "").strip()
    if not text:
        return names
    # Ignore echo/printf noise that merely mentions install strings.
    first = text.split(None, 1)[0].lower() if text.split() else ""
    if first in {"echo", "printf"}:
        return names
    # Require the install verb at the start of the segment (not inside a string).
    match = _DOCKER_SHELL_INSTALL_RE.match(text)
    if not match:
        return names
    matched = match.group(0).lower()
    kind = "npm" if any(k in matched for k in ("npm", "yarn", "pnpm", "bun")) else "pep508"
    return _dockerfile_tokens_from_shell_tail(match.group(1), kind=kind)


def _dockerfile_names_from_json_exec(argv: list[str]) -> set[str]:
    """Parse ``RUN ["npm","install","express@4"]``-style argv lists."""
    names: set[str] = set()
    if len(argv) < 2:
        return names
    tokens = [a for a in argv if isinstance(a, str)]
    if len(tokens) < 2:
        return names
    exe = tokens[0].rsplit("/", 1)[-1].lower()

    if exe in _DOCKER_NPM_LIKE:
        rest = tokens[1:]
        while rest and rest[0].startswith("-"):
            rest = rest[1:]
        if not rest:
            return names
        sub = rest[0].lower()
        if exe == "npm" and sub in {"install", "i"}:
            pkgs = rest[1:]
        elif exe in {"yarn", "pnpm"} and sub == "add":
            pkgs = rest[1:]
        elif exe == "bun" and sub in {"add", "install"}:
            pkgs = rest[1:]
        else:
            return names
        for token in pkgs:
            if token.startswith("-"):
                continue
            name = _npm_package_token_name(token)
            if name:
                names.add(name)
        return names

    # python -m pip install … / pip install … / poetry add … / uv pip install|uv add …
    if exe == "python" and len(tokens) >= 3 and tokens[1] == "-m":
        tokens = tokens[2:]
        exe = tokens[0].rsplit("/", 1)[-1].lower() if tokens else ""
    if exe == "uv" and len(tokens) >= 2 and tokens[1].lower() == "pip":
        tokens = [tokens[0], *tokens[2:]]
    if exe not in {"pip", "pip3", "poetry", "uv"} or len(tokens) < 2:
        return names
    sub = tokens[1].lower()
    if sub not in {"install", "add"}:
        return names
    for token in tokens[2:]:
        if token.startswith("-"):
            continue
        name = _pep508_name(token)
        if name:
            names.add(name)
    return names


def _package_names_from_dockerfile(text: str) -> set[str]:
    """Extract package names from Dockerfile install commands.

    Supports single-line and backslash-continued ``RUN`` installs (including
    blank/comment lines between continuations and CRLF), chained ``&&``
    segments, and JSON exec form. Commented-out commands and echo/label text
    are ignored. Malformed JSON exec and a trailing ``\\`` at EOF never raise.
    """
    names: set[str] = set()
    try:
        lines = _dockerfile_logical_lines(text)
    except Exception:
        return names
    for line in lines:
        stripped = line.strip()
        if not stripped.upper().startswith("RUN"):
            continue
        body = stripped[3:].lstrip()
        if not body:
            continue
        # JSON exec form: RUN ["npm", "install", "express@4"]
        if body.startswith("["):
            try:
                argv = json.loads(body)
            except Exception:
                continue
            if isinstance(argv, list) and all(isinstance(x, str) for x in argv):
                names |= _dockerfile_names_from_json_exec(argv)
            continue
        # Shell form — split on && (outside quotes) so chained installs each count.
        for segment in _split_dockerfile_shell_and(body):
            names |= _dockerfile_names_from_shell_command(segment)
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

        # Read dependency manifests, infra evidence, and sample sources for imports.
        texts: dict[str, str] = {}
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
        for path in dep_paths + infra_paths:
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
