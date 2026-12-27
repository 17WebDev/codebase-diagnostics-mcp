"""Read-only GitHub REST client for codebase diagnostics.

Only GET requests are issued. Never creates, updates, or deletes repository
resources. Auth via ``token`` argument, session-bound GitHub OAuth subject
(``github:<user_id>``), or ``GITHUB_TOKEN`` / ``GH_TOKEN`` environment variables
in local/non-hosted mode only (disabled when ``MCP_REMOTE_MODE`` is set).
"""

from __future__ import annotations

import base64
import os
import re
from typing import Any
from urllib.parse import quote

import httpx

DEFAULT_API_BASE = "https://api.github.com"
USER_AGENT = "codebase-diagnostics-mcp/0.1.0"

# Paths that commonly indicate dependency / infra manifests.
MANIFEST_BASENAMES = frozenset(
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
        "go.sum",
        "Cargo.toml",
        "Cargo.lock",
        "Gemfile",
        "Gemfile.lock",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "composer.json",
        "composer.lock",
        "Dockerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
        "render.yaml",
        "netlify.toml",
        "vercel.json",
        "wrangler.toml",
        "serverless.yml",
        "serverless.yaml",
        "LICENSE",
        "LICENSE.md",
        "LICENSE.txt",
        "COPYING",
    }
)

MANIFEST_SUFFIXES = (
    ".tf",
    ".tfvars",
    ".hcl",
)

INFRA_PATH_HINTS = (
    ".github/workflows/",
    "terraform/",
    "infra/",
    "infrastructure/",
    "deploy/",
    "k8s/",
    "kubernetes/",
    "helm/",
    "charts/",
    ".circleci/",
    "Jenkinsfile",
)

OWNER_REPO_RE = re.compile(r"^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)$")


class GitHubError(RuntimeError):
    """GitHub API or client configuration error."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def parse_owner_repo(value: str) -> tuple[str, str]:
    text = (value or "").strip().removeprefix("https://github.com/").removeprefix("http://github.com/")
    text = text.strip("/")
    match = OWNER_REPO_RE.match(text)
    if not match:
        raise GitHubError(f"Invalid repository identifier: {value!r}. Expected owner/repo.")
    return match.group(1), match.group(2)


def resolve_token(token: str | None = None, *, identity: str | None = None) -> str | None:
    """Resolve a GitHub token without logging or returning secrets to callers beyond use.

    Preference: explicit ``token`` → session-bound GitHub OAuth token for a
    GitHub-only ``identity`` (``github:<user_id>``) → ``GITHUB_TOKEN`` /
    ``GH_TOKEN`` env (local CLI / non-hosted only).

    In hosted remote mode (``MCP_REMOTE_MODE``) the process-wide env fallback is
    disabled so unauthenticated or email-only users cannot inherit a server-level
    GitHub token.
    """
    if token and str(token).strip():
        return str(token).strip()
    if identity:
        try:
            from .github_oauth import get_github_token_for_identity

            oauth_token = get_github_token_for_identity(identity)
            if oauth_token:
                return oauth_token
        except Exception:
            pass
    from .state import is_remote_mode

    if is_remote_mode():
        return None
    for name in ("GITHUB_TOKEN", "GH_TOKEN"):
        raw = os.environ.get(name, "").strip()
        if raw:
            return raw
    return None


class GitHubClient:
    """Minimal read-only GitHub REST client."""

    def __init__(
        self,
        token: str | None = None,
        *,
        api_base: str = DEFAULT_API_BASE,
        timeout: float = 30.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.token = resolve_token(token)
        self.api_base = api_base.rstrip("/")
        self.timeout = timeout
        self._transport = transport
        self._client: httpx.Client | None = None

    def __enter__(self) -> GitHubClient:
        self._client = self._build_client()
        return self

    def __exit__(self, *exc: object) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def _build_client(self) -> httpx.Client:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": USER_AGENT,
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        kwargs: dict[str, Any] = {"headers": headers, "timeout": self.timeout, "base_url": self.api_base}
        if self._transport is not None:
            kwargs["transport"] = self._transport
        return httpx.Client(**kwargs)

    def _http(self) -> httpx.Client:
        if self._client is None:
            self._client = self._build_client()
        return self._client

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def get(self, path: str, *, params: dict[str, Any] | None = None) -> Any:
        if not path.startswith("/"):
            path = "/" + path
        resp = self._http().get(path, params=params)
        if resp.status_code == 401:
            raise GitHubError("GitHub authentication failed (401). Provide a valid read-only token.", status_code=401)
        if resp.status_code == 403:
            raise GitHubError("GitHub access forbidden (403). Check token scopes / rate limits.", status_code=403)
        if resp.status_code == 404:
            raise GitHubError(f"GitHub resource not found: {path}", status_code=404)
        if resp.status_code >= 400:
            raise GitHubError(f"GitHub API error {resp.status_code} for {path}: {resp.text[:300]}", status_code=resp.status_code)
        if resp.status_code == 204 or not resp.content:
            return None
        return resp.json()

    def get_repo(self, owner: str, repo: str) -> dict[str, Any]:
        return self.get(f"/repos/{owner}/{repo}")

    def list_languages(self, owner: str, repo: str) -> dict[str, int]:
        data = self.get(f"/repos/{owner}/{repo}/languages") or {}
        return {str(k): int(v) for k, v in data.items()}

    def list_tree(self, owner: str, repo: str, *, ref: str | None = None, recursive: bool = True) -> list[dict[str, Any]]:
        repo_meta = self.get_repo(owner, repo)
        sha = ref or repo_meta.get("default_branch") or "HEAD"
        params = {"recursive": "1"} if recursive else None
        data = self.get(f"/repos/{owner}/{repo}/git/trees/{quote(str(sha), safe='')}", params=params) or {}
        tree = data.get("tree") or []
        return [t for t in tree if isinstance(t, dict)]

    def get_file_content(self, owner: str, repo: str, path: str, *, ref: str | None = None) -> str:
        params = {"ref": ref} if ref else None
        data = self.get(f"/repos/{owner}/{repo}/contents/{quote(path, safe='/')}", params=params)
        if not isinstance(data, dict):
            raise GitHubError(f"Unexpected contents response for {path}")
        if data.get("type") != "file":
            raise GitHubError(f"Path is not a file: {path}")
        encoding = data.get("encoding")
        content = data.get("content") or ""
        if encoding == "base64":
            raw = base64.b64decode(content)
            return raw.decode("utf-8", errors="replace")
        return str(content)

    def list_commits(
        self,
        owner: str,
        repo: str,
        *,
        ref: str | None = None,
        per_page: int = 100,
        max_pages: int = 3,
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        params: dict[str, Any] = {"per_page": min(100, per_page)}
        if ref:
            params["sha"] = ref
        page = 1
        while page <= max_pages:
            params["page"] = page
            batch = self.get(f"/repos/{owner}/{repo}/commits", params=params) or []
            if not isinstance(batch, list) or not batch:
                break
            out.extend(batch)
            if len(batch) < params["per_page"]:
                break
            page += 1
        return out

    def list_pulls(
        self,
        owner: str,
        repo: str,
        *,
        state: str = "all",
        per_page: int = 100,
        max_pages: int = 3,
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        params: dict[str, Any] = {"state": state, "per_page": min(100, per_page), "sort": "updated", "direction": "desc"}
        page = 1
        while page <= max_pages:
            params["page"] = page
            batch = self.get(f"/repos/{owner}/{repo}/pulls", params=params) or []
            if not isinstance(batch, list) or not batch:
                break
            out.extend(batch)
            if len(batch) < params["per_page"]:
                break
            page += 1
        return out

    def list_contributors(self, owner: str, repo: str, *, per_page: int = 100) -> list[dict[str, Any]]:
        data = self.get(f"/repos/{owner}/{repo}/contributors", params={"per_page": min(100, per_page), "anon": "true"}) or []
        return data if isinstance(data, list) else []

    def list_workflows(self, owner: str, repo: str) -> list[dict[str, Any]]:
        data = self.get(f"/repos/{owner}/{repo}/actions/workflows", params={"per_page": 100}) or {}
        workflows = data.get("workflows") if isinstance(data, dict) else None
        return workflows if isinstance(workflows, list) else []

    def list_releases(self, owner: str, repo: str, *, per_page: int = 30) -> list[dict[str, Any]]:
        data = self.get(f"/repos/{owner}/{repo}/releases", params={"per_page": min(100, per_page)}) or []
        return data if isinstance(data, list) else []

    def list_dependency_manifests(self, tree: list[dict[str, Any]]) -> list[str]:
        paths: list[str] = []
        for item in tree:
            if item.get("type") != "blob":
                continue
            path = str(item.get("path") or "")
            if not path:
                continue
            base = path.rsplit("/", 1)[-1]
            if base in MANIFEST_BASENAMES or path.endswith(MANIFEST_SUFFIXES):
                paths.append(path)
                continue
            if any(hint in path for hint in INFRA_PATH_HINTS):
                if base.endswith((".yml", ".yaml", ".json", ".toml", ".tf")) or base == "Jenkinsfile":
                    paths.append(path)
        return sorted(set(paths))

    def graphql(self, query: str, variables: dict[str, Any] | None = None) -> dict[str, Any]:
        """Optional GraphQL read. Still uses POST to /graphql but query-only payloads."""
        payload = {"query": query, "variables": variables or {}}
        resp = self._http().post("/graphql", json=payload)
        if resp.status_code >= 400:
            raise GitHubError(f"GitHub GraphQL error {resp.status_code}: {resp.text[:300]}", status_code=resp.status_code)
        data = resp.json()
        if isinstance(data, dict) and data.get("errors"):
            raise GitHubError(f"GitHub GraphQL errors: {data['errors']!r}")
        return data if isinstance(data, dict) else {}


def client_from_session(token: str | None = None) -> GitHubClient:
    """Build a client using explicit token, session OAuth identity, connection, or env."""
    from . import state

    sess = state.get_session()
    # Token lookup uses the namespaced OAuth subject only (github:<id>).
    # Never fall back to oauth_email — email-form identities must not resolve
    # stored GitHub OAuth tokens even when the addresses match.
    identity = sess.oauth_sub
    conn = sess.connection
    if token:
        return GitHubClient(token)
    # Prefer session-bound GitHub OAuth token for hosted MCP users.
    if identity:
        resolved = resolve_token(None, identity=identity)
        if resolved:
            return GitHubClient(resolved)
    if isinstance(conn, dict) and conn.get("token"):
        return GitHubClient(str(conn["token"]))
    if isinstance(conn, GitHubClient):
        return conn
    return GitHubClient()
