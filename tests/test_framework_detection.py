"""Framework detection must use real deps/imports — not LICENSE/README prose."""

from __future__ import annotations

import json

from codebase_diagnostics_mcp.tools.stack import (
    _detect_from_paths_and_text,
    extract_dependency_names,
)

MIT_LICENSE = """\
MIT License

Copyright (c) 2024 Acme

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


def test_mit_license_alone_does_not_detect_express() -> None:
    result = _detect_from_paths_and_text(
        ["LICENSE", "README.md", "src/app.py"],
        {
            "LICENSE": MIT_LICENSE,
            "README.md": "Next steps: express your ideas. Spring is coming.",
            "src/app.py": "# TODO: express warranty comments must not count\nprint('hi')\n",
        },
    )
    assert "express" not in result["frameworks"]
    assert "nextjs" not in result["frameworks"]
    assert "spring" not in result["frameworks"]
    assert "rails" not in result["frameworks"]
    assert "vue" not in result["frameworks"]
    assert "react" not in result["frameworks"]


def test_express_detected_from_package_json_dependencies() -> None:
    pkg = json.dumps(
        {
            "name": "api",
            "dependencies": {"express": "^4.18.2", "pg": "^8.0.0"},
        }
    )
    result = _detect_from_paths_and_text(
        ["package.json", "LICENSE"],
        {"package.json": pkg, "LICENSE": MIT_LICENSE},
    )
    assert "express" in result["frameworks"]


def test_express_detected_from_import() -> None:
    result = _detect_from_paths_and_text(
        ["src/server.ts", "LICENSE"],
        {
            "LICENSE": MIT_LICENSE,
            "src/server.ts": "import express from 'express';\nconst app = express();\n",
        },
    )
    assert "express" in result["frameworks"]


def test_express_detected_from_require() -> None:
    result = _detect_from_paths_and_text(
        ["src/server.js", "LICENSE"],
        {
            "LICENSE": MIT_LICENSE,
            "src/server.js": "const express = require('express');\nmodule.exports = express();\n",
        },
    )
    assert "express" in result["frameworks"]


def test_express_in_comment_only_not_detected() -> None:
    result = _detect_from_paths_and_text(
        ["src/server.js"],
        {
            "src/server.js": "// We used to use express here\n/* require('express') */\nconsole.log('ok');\n",
        },
    )
    assert "express" not in result["frameworks"]


def test_nested_package_json_express_detected() -> None:
    nested = json.dumps(
        {
            "name": "@acme/api",
            "dependencies": {"express": "^4.19.0"},
        }
    )
    root = json.dumps({"name": "monorepo", "private": True, "workspaces": ["packages/*"]})
    result = _detect_from_paths_and_text(
        ["package.json", "packages/api/package.json", "LICENSE"],
        {
            "package.json": root,
            "packages/api/package.json": nested,
            "LICENSE": MIT_LICENSE,
        },
    )
    assert "express" in result["frameworks"]
    deps = extract_dependency_names("packages/api/package.json", nested)
    assert "express" in deps


def test_fastapi_from_requirements_still_detected() -> None:
    result = _detect_from_paths_and_text(
        ["requirements.txt", "LICENSE"],
        {
            "requirements.txt": "fastapi==0.110.0\nuvicorn[standard]==0.27.0\n",
            "LICENSE": MIT_LICENSE,
        },
    )
    assert "fastapi" in result["frameworks"]


def test_django_from_import_still_detected() -> None:
    result = _detect_from_paths_and_text(
        ["app/views.py", "LICENSE"],
        {
            "LICENSE": MIT_LICENSE,
            "app/views.py": "from django.http import HttpResponse\n",
        },
    )
    assert "django" in result["frameworks"]


def test_gemfile_rails_case_sensitive_basename() -> None:
    """Gemfile must match even though basenames are lowercased for comparison."""
    result = _detect_from_paths_and_text(
        ["Gemfile", "LICENSE"],
        {
            "Gemfile": "source 'https://rubygems.org'\ngem 'rails', '~> 7.1'\n",
            "LICENSE": MIT_LICENSE,
        },
    )
    assert "rails" in result["frameworks"]


def test_pipfile_fastapi_case_sensitive_basename() -> None:
    """Pipfile (mixed-case path) must be read as a dependency manifest."""
    pipfile = """\
[[source]]
url = "https://pypi.org/simple"
verify_ssl = true
name = "pypi"

[packages]
fastapi = ">=1.0"
uvicorn = "*"

[dev-packages]
pytest = "*"
"""
    result = _detect_from_paths_and_text(
        ["Pipfile"],
        {"Pipfile": pipfile},
    )
    assert "fastapi" in result["frameworks"]


def test_pyproject_project_dependencies_one_line() -> None:
    toml = '[project]\nname = "svc"\ndependencies = ["fastapi>=1.0", "uvicorn"]\n'
    result = _detect_from_paths_and_text(
        ["pyproject.toml"],
        {"pyproject.toml": toml},
    )
    assert "fastapi" in result["frameworks"]


def test_pyproject_project_dependencies_multiline_optional_and_groups() -> None:
    toml = """\
[project]
name = "svc"
dependencies = [
  "httpx>=0.27",
]
[project.optional-dependencies]
web = ["fastapi>=1.0"]
[dependency-groups]
dev = ["pytest>=8"]
"""
    result = _detect_from_paths_and_text(
        ["pyproject.toml"],
        {"pyproject.toml": toml},
    )
    assert "fastapi" in result["frameworks"]


def test_pyproject_broken_toml_does_not_raise() -> None:
    result = _detect_from_paths_and_text(
        ["pyproject.toml"],
        {"pyproject.toml": "[project\ndependencies = ["},
    )
    assert result["frameworks"] == []


def test_poetry_lock_django_flask_fastapi() -> None:
    for pkg, framework in (
        ("django", "django"),
        ("flask", "flask"),
        ("fastapi", "fastapi"),
    ):
        text = f'[[package]]\nname = "{pkg}"\nversion = "1.0.0"\ndescription = "unrelated"\n'
        result = _detect_from_paths_and_text(["poetry.lock"], {"poetry.lock": text})
        assert framework in result["frameworks"], pkg


def test_uv_lock_and_pdm_lock_fastapi() -> None:
    text = '[[package]]\nname = "fastapi"\nversion = "0.110.0"\n'
    assert "fastapi" in _detect_from_paths_and_text(["uv.lock"], {"uv.lock": text})["frameworks"]
    assert "fastapi" in _detect_from_paths_and_text(["pdm.lock"], {"pdm.lock": text})["frameworks"]


def test_setup_py_and_setup_cfg_django() -> None:
    setup_py = "from setuptools import setup\nsetup(install_requires=['django>=4.2', 'flask'])\n"
    assert "django" in _detect_from_paths_and_text(["setup.py"], {"setup.py": setup_py})["frameworks"]
    assert "flask" in _detect_from_paths_and_text(["setup.py"], {"setup.py": setup_py})["frameworks"]
    cfg = "[options]\ninstall_requires =\n    django>=4.2\n"
    assert "django" in _detect_from_paths_and_text(["setup.cfg"], {"setup.cfg": cfg})["frameworks"]


def test_requirements_variant_flask() -> None:
    result = _detect_from_paths_and_text(
        ["requirements-test.txt"],
        {"requirements-test.txt": "flask==3.0.0\n"},
    )
    assert "flask" in result["frameworks"]


def test_gemfile_lock_rails_root_and_nested() -> None:
    lock = """\
GEM
  remote: https://rubygems.org/
  specs:
    actionpack (7.1.0)
    rails (7.1.0)
      actionpack (= 7.1.0)
"""
    assert "rails" in _detect_from_paths_and_text(["Gemfile.lock"], {"Gemfile.lock": lock})["frameworks"]
    assert (
        "rails"
        in _detect_from_paths_and_text(
            ["services/Gemfile.lock"], {"services/Gemfile.lock": lock}
        )["frameworks"]
    )


def test_truncated_pyproject_declares_django_not_description() -> None:
    broken = '[project\ndescription = "learn django the hard way"\ndependencies = ["django>=4.2"'
    result = _detect_from_paths_and_text(["pyproject.toml"], {"pyproject.toml": broken})
    assert "django" in result["frameworks"]
    prose_only = '[project\nname = "x"\ndescription = "A django tutorial for beginners"\n'
    assert (
        _detect_from_paths_and_text(["pyproject.toml"], {"pyproject.toml": prose_only})["frameworks"]
        == []
    )


def test_truncated_pipfile_lock_declares_django() -> None:
    broken = '{"default": {"django": {"version": "==4.2.0"}, "requests"'
    result = _detect_from_paths_and_text(["Pipfile.lock"], {"Pipfile.lock": broken})
    assert "django" in result["frameworks"]


def test_truncated_pipfile_lock_cut_off_after_django_key() -> None:
    """Cut off right after ``"django":`` (no opening brace) still detects Django."""
    broken = '{"default": {"django":'
    result = _detect_from_paths_and_text(["Pipfile.lock"], {"Pipfile.lock": broken})
    assert "django" in result["frameworks"]


def test_dockerfile_npm_install_express_version_suffix() -> None:
    docker = "FROM node:20\nRUN npm install express@4 lodash\n"
    result = _detect_from_paths_and_text(["Dockerfile"], {"Dockerfile": docker})
    assert "express" in result["frameworks"]
    assert "react" not in result["frameworks"]
    scoped = "FROM node:20\nRUN yarn add @nestjs/core@10.0.0\n"
    names = extract_dependency_names("Dockerfile", scoped)
    assert "@nestjs/core" in names


def test_dockerfile_multiline_backslash_npm_and_pip() -> None:
    docker = (
        "FROM node:20\n"
        "RUN npm install \\\n"
        "    express@4 \\\n"
        "    lodash\n"
        "RUN pip install \\\n"
        "    django>=4.2 \\\n"
        "    uvicorn\n"
    )
    result = _detect_from_paths_and_text(["Dockerfile"], {"Dockerfile": docker})
    assert "express" in result["frameworks"]
    assert "django" in result["frameworks"]


def test_dockerfile_multiline_with_comments_blanks_crlf_and_and() -> None:
    docker = (
        "FROM python:3.12\r\n"
        "RUN pip install \\\r\n"
        "\r\n"
        "    # continued after blank + comment\r\n"
        "    fastapi==0.110.0 && \\\r\n"
        "    npm install \\\r\n"
        "    express@4\r\n"
        "RUN bun add \\\r\n"
        "    # ignore this line\r\n"
        "    @nestjs/core@10.0.0\r\n"
    )
    result = _detect_from_paths_and_text(["Dockerfile"], {"Dockerfile": docker})
    assert "fastapi" in result["frameworks"]
    assert "express" in result["frameworks"]
    names = extract_dependency_names("Dockerfile", docker)
    assert "@nestjs/core" in names


def test_dockerfile_json_exec_form_installs() -> None:
    docker = (
        "FROM node:20\n"
        'RUN ["npm","install","express@4"]\n'
        'RUN ["pip","install","django[argon2]==4.2"]\n'
        'RUN ["/usr/bin/yarn","add","@nestjs/core@10.0.0"]\n'
        'RUN ["uv","pip","install","flask"]\n'
        'RUN ["poetry","add","fastapi"]\n'
        "RUN [not-json\n"
    )
    result = _detect_from_paths_and_text(["Dockerfile"], {"Dockerfile": docker})
    assert "express" in result["frameworks"]
    assert "django" in result["frameworks"]
    assert "flask" in result["frameworks"]
    assert "fastapi" in result["frameworks"]
    names = extract_dependency_names("Dockerfile", docker)
    assert "@nestjs/core" in names
    # Dangling backslash at EOF must not raise; packages before ``\\`` still count.
    eof = "FROM node:20\nRUN npm install express@4 \\\n"
    assert "express" in _detect_from_paths_and_text(["Dockerfile"], {"Dockerfile": eof})["frameworks"]


def test_dockerfile_ignores_comments_echo_and_name_prefixes() -> None:
    docker = (
        "FROM python:3.12\n"
        "# RUN pip install django\n"
        "# RUN npm install express\n"
        'RUN echo "pip install django && npm install express"\n'
        "LABEL description=\"pip install flask\"\n"
        "RUN pip install django-filter\n"
    )
    result = _detect_from_paths_and_text(["Dockerfile"], {"Dockerfile": docker})
    assert "django" not in result["frameworks"]
    assert "express" not in result["frameworks"]
    assert "flask" not in result["frameworks"]
    names = extract_dependency_names("Dockerfile", docker)
    assert "django-filter" in names


def test_dockerfile_tolerant_forms_main_parity() -> None:
    """Seventeen Dockerfile shapes main detects that a strict parser missed."""
    cases: list[tuple[str, str]] = [
        ('FROM node:20\nRUN ["sh", "-c", "npm install express"]\n', "express"),
        (
            'FROM node:20\nRUN ["/bin/bash", "-lc", "cd /app && npm install express@4"]\n',
            "express",
        ),
        (
            "FROM node:20\nRUN --mount=type=cache,target=/root/.npm npm install express@4\n",
            "express",
        ),
        (
            'FROM node:20\nRUN --mount=type=cache,target=/root/.npm ["npm", "install", "express"]\n',
            "express",
        ),
        ("FROM node:20\nRUN <<EOF\nnpm install express@4\nEOF\n", "express"),
        ("FROM node:20\nRUN <<'EOF'\nset -e\npip install flask==3\nEOF\n", "flask"),
        ("# escape=`\nFROM node:20\nRUN npm install `\n    express@4\n", "express"),
        ("FROM node:20\nRUN NODE_ENV=production npm install express@4\n", "express"),
        ("FROM node:20\nRUN sudo npm install -g express@4\n", "express"),
        ("FROM node:20\nRUN cd /app; npm install express@4\n", "express"),
        ("FROM node:20\nRUN npm install express; npm cache clean\n", "express"),
        ("FROM node:20\nRUN npm ci || npm install express@4\n", "express"),
        ("FROM node:20\nRUN /usr/local/bin/npm install express@4\n", "express"),
        ("FROM node:20\nRUN python3 -m pip install django==4\n", "django"),
        ("FROM node:20\nRUN pip --disable-pip-version-check install django\n", "django"),
        (
            'FROM node:20\nCMD ["sh", "-c", "npm install express && npm start"]\n',
            "express",
        ),
        ("FROM node:20\nONBUILD RUN npm install express@4\n", "express"),
    ]
    for docker, framework in cases:
        result = _detect_from_paths_and_text(["Dockerfile"], {"Dockerfile": docker})
        assert framework in result["frameworks"], docker


def test_dockerfile_mount_multiline_env_sudo_sh_c_combo() -> None:
    docker = (
        "FROM node:20\n"
        "RUN --mount=type=cache,target=/root/.npm \\\n"
        "    NODE_ENV=production sudo sh -c \"npm install express@4\"\n"
    )
    assert (
        "express"
        in _detect_from_paths_and_text(["Dockerfile"], {"Dockerfile": docker})["frameworks"]
    )


def test_dockerfile_avoids_echo_and_prefix_false_detections() -> None:
    for docker in (
        "FROM node:20\nRUN npm install lodash; echo express\n",
        "FROM node:20\nRUN npm install lodash || echo express\n",
        "FROM node:20\nRUN npm install --prefix express lodash\n",
    ):
        result = _detect_from_paths_and_text(["Dockerfile"], {"Dockerfile": docker})
        assert "express" not in result["frameworks"], docker
    # --prefix value skipped; lodash still counted as a dep name.
    names = extract_dependency_names(
        "Dockerfile", "FROM node:20\nRUN npm install --prefix express lodash\n"
    )
    assert "lodash" in names
    assert "express" not in names


def test_dockerfile_pip_user_flag_and_env_yarn_global() -> None:
    """pip --user is boolean; env prefix and yarn global add must still detect."""
    cases: list[tuple[str, str]] = [
        ("FROM python:3.12\nRUN pip install --user django\n", "django"),
        (
            'FROM python:3.12\nRUN ["pip", "install", "--user", "django"]\n',
            "django",
        ),
        ("FROM python:3.12\nRUN pip install django --user\n", "django"),
        (
            "FROM python:3.12\nRUN pip install --user django flask fastapi\n",
            "django",
        ),
        (
            "FROM node:20\nRUN env NODE_ENV=production npm install express\n",
            "express",
        ),
        ("FROM node:20\nRUN yarn global add express\n", "express"),
    ]
    for docker, framework in cases:
        result = _detect_from_paths_and_text(["Dockerfile"], {"Dockerfile": docker})
        assert framework in result["frameworks"], docker
    multi = extract_dependency_names(
        "Dockerfile",
        "FROM python:3.12\nRUN pip install --user django flask fastapi\n",
    )
    assert {"django", "flask", "fastapi"} <= multi


def test_dockerfile_value_flags_not_detected_as_packages() -> None:
    """Real value-taking flags must not contribute their values as package names."""
    cases: list[tuple[str, set[str], set[str]]] = [
        (
            "FROM node:20\nRUN npm install --prefix express --registry https://registry.npmjs.org/ lodash\n",
            {"lodash"},
            {"express"},
        ),
        (
            "FROM python:3.12\nRUN pip install --index-url https://pypi.org/simple --target django flask\n",
            {"flask"},
            {"django"},
        ),
        (
            "FROM node:20\nRUN yarn add --cwd express lodash\n",
            {"lodash"},
            {"express"},
        ),
        (
            "FROM node:20\nRUN pnpm add --dir express lodash\n",
            {"lodash"},
            {"express"},
        ),
        (
            "FROM oven/bun\nRUN bun add --cwd express lodash\n",
            {"lodash"},
            {"express"},
        ),
        (
            "FROM python:3.12\nRUN uv pip install --index-url https://example.com/simple --target django flask\n",
            {"flask"},
            {"django"},
        ),
        (
            "FROM python:3.12\nRUN poetry add --directory express fastapi\n",
            {"fastapi"},
            {"express"},
        ),
    ]
    for docker, must_have, must_not in cases:
        names = extract_dependency_names("Dockerfile", docker)
        for pkg in must_have:
            assert pkg in names, (docker, pkg, names)
        for pkg in must_not:
            assert pkg not in names, (docker, pkg, names)


def test_dockerfile_parser_linear_time_on_long_whitespace() -> None:
    import time

    # Blocker: quadratic scan on huge whitespace after install verb.
    docker = "FROM node:20\nRUN npm install lodash" + (" " * 100_000) + "x\n"
    start = time.perf_counter()
    names = extract_dependency_names("Dockerfile", docker)
    elapsed = time.perf_counter() - start
    assert "lodash" in names
    assert elapsed < 1.0, f"Dockerfile parse too slow: {elapsed:.3f}s"

    # Other large / awkward inputs must not hang or raise.
    for awkward in (
        "FROM node:20\nRUN npm install " + ('"lodash" ' * 5000) + "\n",
        "FROM node:20\nRUN npm install lodash \\\n" + ("    \\\n" * 2000) + " express\n",
        "FROM node:20\nRUN npm install lodash; " + ("true; " * 5000) + "npm install express\n",
        "FROM node:20\nRUN <<EOF\nnpm install express\n",  # unclosed heredoc
    ):
        start = time.perf_counter()
        extract_dependency_names("Dockerfile", awkward)
        assert time.perf_counter() - start < 1.0


def test_express_not_from_lockfile_alone_without_package_json_decl() -> None:
    """Express in package-lock only is intentional non-detection (may be transitive)."""
    lock = json.dumps(
        {
            "packages": {
                "": {},
                "node_modules/express": {"version": "4.18.2"},
                "node_modules/inherits": {"version": "2.0.4"},
            }
        }
    )
    # Lockfile alone — no package.json — must not report Express.
    alone = _detect_from_paths_and_text(["package-lock.json"], {"package-lock.json": lock})
    assert "express" not in alone["frameworks"]
    pkg = json.dumps({"name": "app", "dependencies": {"inherits": "^2.0.4"}})
    result = _detect_from_paths_and_text(
        ["package.json", "package-lock.json"],
        {"package.json": pkg, "package-lock.json": lock},
    )
    assert "express" not in result["frameworks"]
    pkg2 = json.dumps({"name": "app", "dependencies": {"express": "^4.18.2"}})
    result2 = _detect_from_paths_and_text(
        ["package.json", "package-lock.json"],
        {"package.json": pkg2, "package-lock.json": lock},
    )
    assert "express" in result2["frameworks"]


def test_gemfile_begin_end_comment_rails_ignored() -> None:
    gemfile = "=begin\ngem 'rails'\n=end\ngem 'rake'\n"
    result = _detect_from_paths_and_text(["Gemfile"], {"Gemfile": gemfile})
    assert "rails" not in result["frameworks"]


def test_terraform_double_slash_gcp_comment_ignored() -> None:
    result = _detect_from_paths_and_text(
        ["infra/main.tf"],
        {"infra/main.tf": 'provider "aws" {}\n// gcp leftover comment\n'},
    )
    assert "aws" in result["cloud_infra"]
    assert "gcp" not in result["cloud_infra"]


def test_aws_from_terraform_not_comment() -> None:
    result = _detect_from_paths_and_text(
        ["infra/main.tf"],
        {
            "infra/main.tf": 'provider "aws" {\n  region = "us-east-1"\n}\n# azure leftover comment\n',
        },
    )
    assert "aws" in result["cloud_infra"]
    assert "terraform" in result["cloud_infra"]


def test_postgres_from_docker_compose_image() -> None:
    compose = """\
services:
  db:
    image: postgres:15
    # mysql:8 would be a comment only
"""
    result = _detect_from_paths_and_text(
        ["docker-compose.yml"],
        {"docker-compose.yml": compose},
    )
    assert "postgres" in result["databases"]
    assert "mysql" not in result["databases"]
    assert "docker" in result["cloud_infra"]


def test_fastapi_from_dockerfile_pip_install() -> None:
    docker = """\
FROM python:3.12-slim
# pip install express  — comment must not count
RUN pip install fastapi==0.110.0 uvicorn
"""
    result = _detect_from_paths_and_text(
        ["Dockerfile"],
        {"Dockerfile": docker},
    )
    assert "fastapi" in result["frameworks"]
    assert "express" not in result["frameworks"]
    assert "docker" in result["cloud_infra"]


def test_next_config_alone_detects_nextjs() -> None:
    result = _detect_from_paths_and_text(
        ["next.config.mjs"],
        {},
    )
    assert "nextjs" in result["frameworks"]


def test_vue_config_alone_detects_vue() -> None:
    result = _detect_from_paths_and_text(
        ["vue.config.ts"],
        {},
    )
    assert "vue" in result["frameworks"]
