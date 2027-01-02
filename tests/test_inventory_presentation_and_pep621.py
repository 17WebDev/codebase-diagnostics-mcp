"""Regression: no [untrusted] leak in presentation; PEP 621 requests deps parse."""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from codebase_diagnostics_mcp import state
from codebase_diagnostics_mcp.github_client import GitHubClient
from codebase_diagnostics_mcp.present import present_tool_result
from codebase_diagnostics_mcp.tools import _common
from codebase_diagnostics_mcp.tools.stack import extract_dependency_names, inventory_tech_stack
from codebase_diagnostics_mcp.untrusted import UNTRUSTED_CLOSE, UNTRUSTED_OPEN, sanitize_untrusted

# Real-shaped excerpt from psf/requests main pyproject.toml (PEP 621 + setuptools).
REQUESTS_PYPROJECT = """\
[build-system]
requires = ["setuptools>=61.0"]
build-backend = "setuptools.build_meta"

[project]
name = "requests"
description = "Python HTTP for Humans."
readme = "README.md"
license = {text = "Apache-2.0"}
requires-python = ">=3.10"
dependencies = [
    "charset_normalizer>=2,<4",
    "idna>=2.5,<4",
    "urllib3>=1.26,<3",
    "certifi>=2023.5.7"
]
dynamic = ["version"]

[project.optional-dependencies]
security = []
socks = ["PySocks>=1.5.6, !=1.5.7"]
use_chardet_on_py3 = ["chardet>=3.0.2,<8"]

[dependency-groups]
test = [
    "pytest>=3",
    "pytest-cov",
]
"""


def test_requests_shaped_pyproject_extracts_core_and_optional_deps() -> None:
    names = extract_dependency_names("pyproject.toml", REQUESTS_PYPROJECT)
    for required in (
        "charset_normalizer",
        "idna",
        "urllib3",
        "certifi",
        "pysocks",
        "chardet",
        "pytest",
        "pytest-cov",
    ):
        assert required in names, f"missing {required} in {sorted(names)}"


def test_validated_repo_stays_plain_free_text_is_fenced() -> None:
    from codebase_diagnostics_mcp.untrusted import sanitize_repo_full_name

    assert sanitize_repo_full_name("psf/requests") == "psf/requests"
    # Free text defaults to fenced structuredContent.
    out = sanitize_untrusted("Python HTTP for Humans.")
    assert out.startswith(UNTRUSTED_OPEN)
    assert out.endswith(UNTRUSTED_CLOSE)


def _requests_transport() -> httpx.MockTransport:
    tree = [
        {"path": "pyproject.toml", "type": "blob", "size": len(REQUESTS_PYPROJECT)},
        {"path": "src/requests/__init__.py", "type": "blob", "size": 40},
        {"path": "README.md", "type": "blob", "size": 20},
        {"path": "requirements-dev.txt", "type": "blob", "size": 12},
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/repos/psf/requests":
            return httpx.Response(
                200,
                json={
                    "full_name": "psf/requests",
                    "default_branch": "main",
                    "private": False,
                    "language": "Python",
                    "size": 1000,
                    "description": "Python HTTP for Humans.",
                    "topics": ["python", "http"],
                    "license": {"spdx_id": "Apache-2.0"},
                },
            )
        if path == "/repos/psf/requests/git/trees/main":
            return httpx.Response(200, json={"tree": tree, "truncated": False})
        if path == "/repos/psf/requests/languages":
            return httpx.Response(200, json={"Python": 90000})
        if path == "/repos/psf/requests/contents/pyproject.toml":
            return httpx.Response(
                200,
                json={
                    "type": "file",
                    "encoding": "base64",
                    "content": __import__("base64")
                    .b64encode(REQUESTS_PYPROJECT.encode())
                    .decode(),
                    "size": len(REQUESTS_PYPROJECT),
                    "path": "pyproject.toml",
                },
            )
        if "/contents/" in path:
            # Other files: empty ok so inventory can proceed.
            body = b"# stub\n"
            return httpx.Response(
                200,
                json={
                    "type": "file",
                    "encoding": "base64",
                    "content": __import__("base64").b64encode(body).decode(),
                    "size": len(body),
                    "path": path.rsplit("/", 1)[-1],
                },
            )
        return httpx.Response(404, json={"message": "not found"})

    return httpx.MockTransport(handler)


@pytest.fixture
def mock_requests_github(monkeypatch: pytest.MonkeyPatch):
    transport = _requests_transport()
    monkeypatch.setattr(
        _common,
        "client_from_session",
        lambda token=None: GitHubClient(token="t", transport=transport),
    )
    state.reset_sessions_for_tests()
    yield
    state.reset_sessions_for_tests()


def test_inventory_presents_requests_deps_without_markers(mock_requests_github) -> None:
    result = inventory_tech_stack("psf", "requests")
    deps = result["summary"].get("key_dependencies") or []
    assert "charset_normalizer" in deps
    assert "urllib3" in deps
    assert "certifi" in deps
    assert "idna" in deps
    # Validated package names stay plain in structuredContent.
    for dep in ("charset_normalizer", "urllib3", "certifi", "idna"):
        assert UNTRUSTED_OPEN not in dep
        assert dep in deps

    presented = present_tool_result("stack", result)
    text = presented.content[0].text if hasattr(presented, "content") else presented["content"][0]["text"]
    assert "Repository: `psf/requests`" in text
    assert UNTRUSTED_OPEN not in text
    assert UNTRUSTED_CLOSE not in text
    assert "[untrusted]" not in text
    assert "charset_normalizer" in text
    assert "urllib3" in text
    assert "key_dependencies" in text
    assert "pyproject.toml" in text
    assert "External repository data" in text or "external GitHub" in text.lower()


def test_inventory_fetch_failures_surface_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    tree = [{"path": "pyproject.toml", "type": "blob", "size": 100}]

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/repos/psf/requests":
            return httpx.Response(
                200,
                json={
                    "full_name": "psf/requests",
                    "default_branch": "main",
                    "language": "Python",
                    "private": False,
                    "size": 10,
                    "topics": [],
                },
            )
        if path == "/repos/psf/requests/git/trees/main":
            return httpx.Response(200, json={"tree": tree, "truncated": False})
        if path == "/repos/psf/requests/languages":
            return httpx.Response(200, json={"Python": 1})
        if "/contents/" in path:
            return httpx.Response(403, json={"message": "API rate limit exceeded"})
        return httpx.Response(404, json={"message": "not found"})

    monkeypatch.setattr(
        _common,
        "client_from_session",
        lambda token=None: GitHubClient(token="t", transport=httpx.MockTransport(handler)),
    )
    state.reset_sessions_for_tests()
    result = inventory_tech_stack("psf", "requests")
    assert result["summary"].get("ok") is False
    assert result["summary"].get("partial") is True
    assert result["summary"].get("inventory_unavailable") is True
    assert result.get("errors"), "expected fetch errors"
    assert not result["summary"].get("key_dependencies")
    # No "commit your manifests" finding when every fetch failed.
    titles = [f.get("title") for f in result.get("findings") or []]
    assert not any("No dependency manifests detected" in str(t) for t in titles)
    assert not any("could not be fetched" in str(t).lower() for t in titles)

    presented = present_tool_result("stack", result)
    text = presented.content[0].text if hasattr(presented, "content") else presented["content"][0]["text"]
    assert "### Errors" in text
    assert "Failed to fetch" in text or "rate limit" in text.lower() or "403" in text or "could not be fetched" in text.lower()
    assert "unavailable" in text.lower()
    assert "Remediation" in text or "retry" in text.lower()
    assert "none detected" not in text.lower()
    assert "incomplete" in text.lower()
    is_error = getattr(presented, "isError", None)
    if is_error is None and isinstance(presented, dict):
        is_error = presented.get("isError")
    assert is_error is True


def test_marker_leak_absent_across_tools(mock_requests_github) -> None:
    """Presentation for inventory must never show [untrusted] wrappers."""
    result = inventory_tech_stack("psf", "requests")
    # Even if a caller marked a value, presentation peels markers.
    poisoned: dict[str, Any] = {
        "tool": "inventory_tech_stack",
        "summary": {
            **result["summary"],
            "full_name": f"{UNTRUSTED_OPEN}psf/requests{UNTRUSTED_CLOSE}",
        },
        "findings": [
            {
                "severity": "info",
                "title": f"{UNTRUSTED_OPEN}Docker packaging detected{UNTRUSTED_CLOSE}",
                "resource": f"{UNTRUSTED_OPEN}Dockerfile{UNTRUSTED_CLOSE}",
            }
        ],
        "findings_count": 1,
        "errors": [],
    }
    presented = present_tool_result("stack", poisoned)
    text = presented.content[0].text if hasattr(presented, "content") else presented["content"][0]["text"]
    assert "[untrusted]" not in text
    assert "psf/requests" in text
    assert "Docker packaging detected" in text
