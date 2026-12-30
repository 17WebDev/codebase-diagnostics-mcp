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
