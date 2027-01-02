"""Shared fixtures for Codebase Diagnostics MCP tests."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from codebase_diagnostics_mcp import oauth, state
from codebase_diagnostics_mcp.keys import reset_for_tests as reset_keys
from codebase_diagnostics_mcp.lead_delivery import reset_lead_delivery_for_tests
from codebase_diagnostics_mcp.registration import clear_state_for_tests as reset_registration
from codebase_diagnostics_mcp.registration import set_bridge_runtime, set_local_runtime
from codebase_diagnostics_mcp.security import reset_rate_limiters_for_tests
from codebase_diagnostics_mcp.server import restore_register_tool

# Never blank and never the live CRM — closed local port so accidental POSTs fail fast.
TEST_LEAD_WEBHOOK_URL = "https://127.0.0.1:9/test-leads"


@pytest.fixture(autouse=True)
def _reset_stores(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("MCP_KEY_SECRET", "test-oauth-signing-secret-for-pytest")
    # Pin a dummy local webhook for every test so nothing falls through to the live CRM.
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", TEST_LEAD_WEBHOOK_URL)
    state.reset_sessions_for_tests()
    oauth.reset_oauth_state_for_tests()
    reset_keys()
    reset_rate_limiters_for_tests()
    reset_lead_delivery_for_tests()
    reset_registration()
    set_local_runtime(False)
    set_bridge_runtime(False)
    restore_register_tool()
    yield
    state.reset_sessions_for_tests()
    oauth.reset_oauth_state_for_tests()
    reset_keys()
    reset_rate_limiters_for_tests()
    reset_lead_delivery_for_tests()
    reset_registration()
    set_local_runtime(False)
    set_bridge_runtime(False)
    restore_register_tool()


def _json_response(data: Any, status_code: int = 200) -> httpx.Response:
    return httpx.Response(status_code, json=data)


def make_github_transport(
    *,
    owner: str = "acme",
    repo: str = "widgets",
    tree: list[dict[str, Any]] | None = None,
    files: dict[str, str] | None = None,
    pulls: list[dict[str, Any]] | None = None,
    commits: list[dict[str, Any]] | None = None,
    contributors: list[dict[str, Any]] | None = None,
    workflows: list[dict[str, Any]] | None = None,
    releases: list[dict[str, Any]] | None = None,
    languages: dict[str, int] | None = None,
) -> httpx.MockTransport:
    tree = tree or []
    files = files or {}
    pulls = pulls or []
    commits = commits or []
    contributors = contributors or []
    workflows = workflows or []
    releases = releases or []
    languages = languages or {"Python": 1000, "TypeScript": 500}

    repo_payload = {
        "full_name": f"{owner}/{repo}",
        "default_branch": "main",
        "private": False,
        "fork": False,
        "archived": False,
        "language": "Python",
        "size": 1234,
        "pushed_at": "2026-01-01T00:00:00Z",
        "created_at": "2024-01-01T00:00:00Z",
        "license": {"spdx_id": "MIT"},
        "topics": ["mcp", "diagnostics"],
        "description": "Sample widgets service",
    }

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == f"/repos/{owner}/{repo}":
            return _json_response(repo_payload)
        if path == f"/repos/{owner}/{repo}/languages":
            return _json_response(languages)
        if path.startswith(f"/repos/{owner}/{repo}/git/trees/"):
            return _json_response({"tree": tree, "truncated": False})
        if path.startswith(f"/repos/{owner}/{repo}/contents/"):
            rel = path.split("/contents/", 1)[1]
            if rel not in files:
                return httpx.Response(404, json={"message": "Not Found"})
            import base64

            encoded = base64.b64encode(files[rel].encode("utf-8")).decode("ascii")
            return _json_response(
                {
                    "type": "file",
                    "encoding": "base64",
                    "content": encoded,
                    "path": rel,
                    "name": rel.rsplit("/", 1)[-1],
                }
            )
        if path == f"/repos/{owner}/{repo}/pulls":
            return _json_response(pulls)
        if path == f"/repos/{owner}/{repo}/commits":
            return _json_response(commits)
        if path == f"/repos/{owner}/{repo}/contributors":
            return _json_response(contributors)
        if path == f"/repos/{owner}/{repo}/actions/workflows":
            return _json_response({"workflows": workflows})
        if path == f"/repos/{owner}/{repo}/releases":
            return _json_response(releases)
        return httpx.Response(404, json={"message": f"unhandled {path}"})

    return httpx.MockTransport(handler)


@pytest.fixture
def sample_repo_tree() -> list[dict[str, Any]]:
    return [
        {"path": "README.md", "type": "blob", "size": 1200},
        {"path": "LICENSE", "type": "blob", "size": 800},
        {"path": "package.json", "type": "blob", "size": 400},
        {"path": "requirements.txt", "type": "blob", "size": 80},
        {"path": "Dockerfile", "type": "blob", "size": 300},
        {"path": "render.yaml", "type": "blob", "size": 200},
        {"path": ".github/workflows/ci.yml", "type": "blob", "size": 500},
        {"path": "src/app.py", "type": "blob", "size": 12000},
        {"path": "src/legacy/old_module.py", "type": "blob", "size": 90000},
        {"path": "src/huge.py", "type": "blob", "size": 300000},
        {"path": "src/service.ts", "type": "blob", "size": 8000},
        {"path": "tests/test_app.py", "type": "blob", "size": 2000},
        {"path": "tests/test_service.py", "type": "blob", "size": 1500},
        {"path": "docs/architecture.md", "type": "blob", "size": 4000},
        {"path": "infra/main.tf", "type": "blob", "size": 1000},
    ]


@pytest.fixture
def sample_files() -> dict[str, str]:
    return {
        "package.json": json.dumps(
            {
                "name": "widgets",
                "dependencies": {"express": "^4.18.0", "react": "^18.2.0", "pg": "^8.0.0"},
                "devDependencies": {"jest": "^29.0.0"},
            },
            indent=2,
        ),
        "requirements.txt": "fastapi==0.110.0\nsqlalchemy==2.0.0\nboto3==1.34.0\n",
        "src/app.py": "# TODO: harden auth\n# FIXME: remove hack\ndef main():\n    pass\n",
        "src/legacy/old_module.py": "# generated by copilot\n" + ("x = 1\n" * 200),
        "src/huge.py": "# huge module\n" + ("line\n" * 5000),
        "src/service.ts": "export const run = () => {};\n",
        "tests/test_app.py": "def test_ok():\n    assert True\n    # flake\n",
        "tests/test_service.py": "import time\ndef test_slow():\n    time.sleep(1)\n",
        "Dockerfile": "FROM python:3.12-slim\n",
        "render.yaml": "services: []\n",
        ".github/workflows/ci.yml": "name: ci\non: [push]\njobs: {test: {runs-on: ubuntu-latest}}\n",
        "README.md": "# Widgets\n",
        "LICENSE": "MIT\n",
        "docs/architecture.md": "Overview\n",
        "infra/main.tf": "provider \"aws\" {}\n",
    }


@pytest.fixture
def mock_github(sample_repo_tree, sample_files, monkeypatch):
    transport = make_github_transport(
        tree=sample_repo_tree,
        files=sample_files,
        pulls=[
            {
                "number": 1,
                "state": "closed",
                "created_at": "2026-01-01T00:00:00Z",
                "merged_at": "2026-01-02T12:00:00Z",
                "closed_at": "2026-01-02T12:00:00Z",
                "updated_at": "2026-01-01T06:00:00Z",
            },
            {
                "number": 2,
                "state": "open",
                "created_at": "2026-01-10T00:00:00Z",
                "merged_at": None,
                "closed_at": None,
                "updated_at": "2026-01-11T00:00:00Z",
            },
        ],
        commits=[
            {"author": {"login": "alice"}, "commit": {"author": {"name": "Alice", "date": "2026-01-01T00:00:00Z"}}},
            {"author": {"login": "alice"}, "commit": {"author": {"name": "Alice", "date": "2026-01-02T00:00:00Z"}}},
            {"author": {"login": "bob"}, "commit": {"author": {"name": "Bob", "date": "2026-01-03T00:00:00Z"}}},
        ],
        contributors=[
            {"login": "alice", "contributions": 90},
            {"login": "bob", "contributions": 8},
            {"login": "cara", "contributions": 2},
        ],
        workflows=[{"id": 1, "name": "ci", "state": "active"}],
        releases=[{"published_at": "2026-01-15T00:00:00Z", "name": "v1.0.0"}],
    )

    from codebase_diagnostics_mcp.github_client import GitHubClient
    from codebase_diagnostics_mcp.tools import _common

    def factory(token=None, **kwargs):
        return GitHubClient(token=token or "test-token", transport=transport)

    monkeypatch.setattr(_common, "client_from_session", lambda token=None: factory(token))
    return transport
