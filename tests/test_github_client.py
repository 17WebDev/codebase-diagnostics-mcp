"""Tests for the read-only GitHub client."""

from __future__ import annotations

import base64

import httpx
import pytest

from codebase_diagnostics_mcp.github_client import GitHubClient, GitHubError, parse_owner_repo


def test_parse_owner_repo_accepts_slug_and_url():
    assert parse_owner_repo("acme/widgets") == ("acme", "widgets")
    assert parse_owner_repo("https://github.com/acme/widgets") == ("acme", "widgets")


def test_parse_owner_repo_rejects_invalid():
    with pytest.raises(GitHubError):
        parse_owner_repo("not-a-repo")


def test_parse_owner_repo_rejects_dot_and_dotdot():
    from codebase_diagnostics_mcp.github_client import validate_owner_repo, validate_ref

    for bad in ("../widgets", "acme/..", "./.", "../.."):
        with pytest.raises(GitHubError) as exc:
            parse_owner_repo(bad)
        assert ".." not in str(exc.value) or "Invalid" in str(exc.value)
        # Never reflect the raw attacker-controlled identifier.
        assert bad not in str(exc.value)

    with pytest.raises(GitHubError):
        validate_owner_repo("..", "widgets")
    with pytest.raises(GitHubError):
        validate_owner_repo("acme", ".")

    with pytest.raises(GitHubError) as ref_exc:
        validate_ref("feat/../../etc/passwd", required=True)
    assert "passwd" not in str(ref_exc.value)
    assert "<script>" not in str(ref_exc.value)


def test_get_repo_and_tree_and_file():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/repos/acme/widgets":
            return httpx.Response(200, json={"full_name": "acme/widgets", "default_branch": "main"})
        if request.url.path.startswith("/repos/acme/widgets/git/trees/"):
            return httpx.Response(
                200,
                json={
                    "tree": [
                        {"path": "README.md", "type": "blob", "size": 10},
                        {"path": "package.json", "type": "blob", "size": 20},
                    ]
                },
            )
        if request.url.path == "/repos/acme/widgets/contents/README.md":
            content = base64.b64encode(b"# hi").decode()
            return httpx.Response(
                200,
                json={"type": "file", "encoding": "base64", "content": content, "path": "README.md"},
            )
        return httpx.Response(404, json={"message": "nope"})

    client = GitHubClient(token="t", transport=httpx.MockTransport(handler))
    repo = client.get_repo("acme", "widgets")
    assert repo["full_name"] == "acme/widgets"
    tree = client.list_tree("acme", "widgets")
    assert len(tree) == 2
    assert client.get_file_content("acme", "widgets", "README.md") == "# hi"
    manifests = client.list_dependency_manifests(tree)
    assert "package.json" in manifests


def test_auth_errors():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"message": "bad credentials"})

    client = GitHubClient(token="bad", transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError) as exc:
        client.get_repo("acme", "widgets")
    assert exc.value.status_code == 401


def test_client_never_mutates_via_get_only_helper():
    """Sanity: public helper surface used by tools is GET-oriented."""
    methods = [m for m in dir(GitHubClient) if not m.startswith("_")]
    forbidden = {"post", "put", "patch", "delete", "create", "update"}
    assert not forbidden.intersection(methods)
