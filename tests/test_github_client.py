"""Tests for the read-only GitHub client."""

from __future__ import annotations

import base64

import httpx
import pytest

from codebase_diagnostics_mcp.github_client import (
    GitHubClient,
    GitHubError,
    is_valid_owner_name,
    is_valid_repo_name,
    parse_owner_repo,
    repo_api_path,
    validate_owner_repo,
    validate_ref,
)


def test_parse_owner_repo_accepts_slug_and_url():
    assert parse_owner_repo("acme/widgets") == ("acme", "widgets")
    assert parse_owner_repo("https://github.com/acme/widgets") == ("acme", "widgets")


def test_parse_owner_repo_rejects_invalid():
    with pytest.raises(GitHubError):
        parse_owner_repo("not-a-repo")


def test_parse_owner_repo_rejects_dot_and_dotdot():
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


def test_repo_names_accept_leading_dot_and_trailing_hyphen_or_dot():
    """Regression: names main accepted (.github, trailing - / .) must still work."""
    for repo in (".github", ".hidden", "widgets-", "widgets.", "my_repo", "a", "repo.name"):
        assert is_valid_repo_name(repo), repo
        assert validate_owner_repo("acme", repo) == ("acme", repo)

    for bad in (".", "..", "", "has/slash", "has\\slash", "has space", "has\nnewline", "x" * 101, "\u200bhidden"):
        assert not is_valid_repo_name(bad), bad

    # Owners allow underscores / trailing hyphens; dots stay refused.
    assert is_valid_owner_name("acme")
    assert is_valid_owner_name("17WebDev")
    assert not is_valid_owner_name(".github")
    with pytest.raises(GitHubError):
        validate_owner_repo(".github", "widgets")


def test_owner_names_accept_underscore_and_hyphen_variants():
    """Regression: owners main accepts (EMU underscores, trailing/doubled hyphens)."""
    forty = "a" * 40
    accepted = ("octo_acme", "Octo_Acme", "octo-", "octo--acme", forty)
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        return httpx.Response(
            200,
            json={"full_name": request.url.path.removeprefix("/repos/"), "default_branch": "main"},
        )

    client = GitHubClient(token="t", transport=httpx.MockTransport(handler))
    for owner in accepted:
        assert is_valid_owner_name(owner), owner
        assert validate_owner_repo(owner, "widgets") == (owner, "widgets")
        client.get_repo(owner, "widgets")
        assert seen[-1] == f"/repos/{owner}/widgets"

    refused = (
        ".",
        "..",
        "octo.acme",
        "octo_acme\n",
        "octo/acme",
        "octo%2facme",
        "",
        "x" * 101,
    )
    for owner in refused:
        before = len(seen)
        assert not is_valid_owner_name(owner), owner
        with pytest.raises(GitHubError):
            validate_owner_repo(owner, "widgets")
        with pytest.raises(GitHubError):
            client.get_repo(owner, "widgets")
        assert len(seen) == before  # 0 GitHub requests for refused names


def test_github_url_path_traversal_impossible():
    """Every built /repos URL encodes segments so traversal cannot occur."""
    from codebase_diagnostics_mcp.github_client import contents_api_path

    path = repo_api_path("acme", "widgets", "..", "etc")
    assert path == "/repos/acme/widgets/%2E%2E/etc"
    assert "/../" not in path
    contents = contents_api_path("acme", "widgets", "../../etc/passwd")
    assert contents.startswith("/repos/acme/widgets/contents/")
    assert "../" not in contents
    assert "%2E%2E" in contents
    # Structural slash-dot-dot traversal must not appear in the encoded wire path.
    assert "/%2E%2E/%2E%2E/" in contents

    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        if request.url.path == "/repos/acme/widgets":
            return httpx.Response(200, json={"full_name": "acme/widgets", "default_branch": "main"})
        if "/git/trees/" in request.url.path:
            return httpx.Response(200, json={"tree": []})
        if "/contents/" in request.url.path:
            assert "/repos/acme/widgets/contents/" in request.url.path
            assert "../" not in request.url.path
            content = base64.b64encode(b"x").decode()
            return httpx.Response(
                200,
                json={"type": "file", "encoding": "base64", "content": content},
            )
        if request.url.path.endswith(("/languages", "/commits", "/pulls", "/contributors", "/releases")):
            return httpx.Response(200, json=[] if not request.url.path.endswith("/languages") else {})
        if request.url.path.endswith("/actions/workflows"):
            return httpx.Response(200, json={"workflows": []})
        return httpx.Response(404, json={"message": "nope"})

    client = GitHubClient(token="t", transport=httpx.MockTransport(handler))
    client.get_repo("acme", "widgets")
    client.list_languages("acme", "widgets")
    client.list_tree("acme", "widgets", ref="main")
    # Traversal segments are rejected before any HTTP call.
    with pytest.raises(GitHubError):
        client.get_file_content("acme", "widgets", "../../etc/passwd", ref="main")
    with pytest.raises(GitHubError):
        client.get_file_content("acme", "widgets", "src/../../../etc/passwd", ref="main")
    client.get_file_content("acme", "widgets", "src/app.py", ref="main")
    client.list_commits("acme", "widgets", ref="main", max_pages=1)
    client.list_pulls("acme", "widgets", max_pages=1)
    client.list_contributors("acme", "widgets")
    client.list_workflows("acme", "widgets")
    client.list_releases("acme", "widgets")
    assert all(p.startswith("/repos/acme/widgets") for p in seen)
    assert not any(".." in p for p in seen)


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
