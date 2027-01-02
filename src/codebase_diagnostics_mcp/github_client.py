"""Read-only GitHub REST client for codebase diagnostics.

Only GET requests are issued. Never creates, updates, or deletes repository
resources. Auth via explicit ``token``, a token saved on the session
connection, session-bound GitHub OAuth subject (``github:<user_id>``),
``GITHUB_TOKEN`` / ``GH_TOKEN`` in local/non-hosted mode only, or (remote
mode only) ``HOSTED_GITHUB_PUBLIC_TOKEN`` when none of the above apply.
``GITHUB_TOKEN`` / ``GH_TOKEN`` stay disabled when ``MCP_REMOTE_MODE`` is set.

User OAuth tokens (``gho_…``, including ``repo``-scoped grants) are further
guarded: non-GET methods are refused even though GitHub's ``repo`` scope is
write-capable.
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

# GitHub user-to-server OAuth access tokens use this prefix.
_USER_OAUTH_TOKEN_PREFIX = "gho_"


def looks_like_user_oauth_token(token: str | None) -> bool:
    return bool(token) and str(token).strip().startswith(_USER_OAUTH_TOKEN_PREFIX)

# Paths that commonly indicate dependency / infra manifests.
MANIFEST_BASENAMES = frozenset(
    {
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "npm-shrinkwrap.json",
        "requirements.txt",
        "requirements-dev.txt",
        "Pipfile",
        "Pipfile.lock",
        "poetry.lock",
        "uv.lock",
        "pdm.lock",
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
        "compose.yml",
        "compose.yaml",
        "render.yaml",
        "netlify.toml",
        "vercel.json",
        "wrangler.toml",
        "serverless.yml",
        "serverless.yaml",
        # LICENSE / README / COPYING are intentionally excluded: they are prose,
        # not dependency manifests, and substring scans false-positive on words
        # like "express" (MIT "EXPRESS OR IMPLIED").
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
# Repo names: letters, digits, '.', '-', '_' — leading '.' and trailing '-' / '.' / '_' OK.
# Still reject standalone '.' / '..' in is_valid_repo_name.
REPO_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
# Owners: ASCII letters, digits, hyphens, underscores only (EMU / legacy accounts).
# Dots, slashes, percent, whitespace, and non-ASCII stay refused via full-string match.
OWNER_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,100}$")
# Back-compat alias used by older call sites / tests.
OWNER_REPO_NAME_RE = REPO_NAME_RE
REPO_NAME_MAX_LEN = 100
OWNER_NAME_MAX_LEN = 100
# Git refs: branch / tag / sha — no control chars or path traversal segments.
REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,255}$")


class GitHubError(RuntimeError):
    """GitHub API or client configuration error."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def _safe_error_fragment(value: str, *, max_len: int = 64) -> str:
    """Length-cap and strip controls so error text never echoes raw attacker input."""
    from .untrusted import sanitize_untrusted

    return sanitize_untrusted(value, max_len=max_len, mark=False) or "(redacted)"


def _name_has_forbidden_chars(text: str) -> bool:
    """True when name has slash, whitespace, controls, or other hidden characters."""
    if "/" in text or "\\" in text:
        return True
    if any(ch.isspace() for ch in text):
        return True
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        return True
    # Zero-width / bidi / soft-hyphen / BOM — never valid in GitHub names.
    if any(
        ch in text
        for ch in (
            "\u00ad",
            "\u200b",
            "\u200c",
            "\u200d",
            "\u200e",
            "\u200f",
            "\u202a",
            "\u202b",
            "\u202c",
            "\u202d",
            "\u202e",
            "\u2060",
            "\ufeff",
        )
    ):
        return True
    return False


def is_valid_repo_name(name: str) -> bool:
    """True for a GitHub repository name (allows ``.github``, trailing ``-`` / ``.``)."""
    text = "" if name is None else str(name)
    if not text or len(text) > REPO_NAME_MAX_LEN:
        return False
    # Do not strip-to-fix: leading/trailing/embedded whitespace must refuse.
    if text != text.strip():
        return False
    if text in {".", ".."}:
        return False
    if _name_has_forbidden_chars(text):
        return False
    return bool(REPO_NAME_RE.match(text))


def is_valid_owner_name(name: str) -> bool:
    """True for a GitHub owner login (letters, digits, ``_``, ``-``; 1–100 chars).

    Underscores (enterprise-managed users) and trailing/doubled hyphens are
    allowed; GitHub returns not-found for names that do not exist. Dots stay
    refused. Full-string match so a trailing newline cannot slip through.
    """
    text = "" if name is None else str(name)
    if not text or len(text) > OWNER_NAME_MAX_LEN:
        return False
    # Do not strip-to-fix: trailing/leading whitespace (incl. newlines) must refuse.
    if text != text.strip():
        return False
    if text in {".", ".."}:
        return False
    if _name_has_forbidden_chars(text):
        return False
    if "%" in text:
        return False
    return bool(OWNER_NAME_RE.fullmatch(text))


def is_valid_owner_or_repo_name(name: str) -> bool:
    """True when ``name`` is valid as either an owner or a repository name."""
    return is_valid_owner_name(name) or is_valid_repo_name(name)


def validate_owner_repo(owner: str, repo: str) -> tuple[str, str]:
    owner_s = "" if owner is None else str(owner)
    repo_s = "" if repo is None else str(repo)
    if not is_valid_owner_name(owner_s) or not is_valid_repo_name(repo_s):
        raise GitHubError("Invalid repository owner or name. Expected owner/repo.")
    return owner_s, repo_s


def _encode_path_segment(segment: str) -> str:
    """Percent-encode one path segment, including ``.`` (quote leaves dots bare).

    Encoding dots ensures ``..`` / ``.`` cannot traverse when an HTTP stack
    normalizes the request path.
    """
    return quote(str(segment), safe="").replace(".", "%2E")


def repo_api_path(owner: str, repo: str, *parts: str) -> str:
    """Build a ``/repos/{owner}/{repo}/…`` path with each segment URL-encoded.

    Each ``parts`` value is a single segment (``/`` becomes ``%2F``). Encoding
    dots blocks ``..`` traversal if an HTTP stack normalizes the path.
    """
    segments = ["/repos", _encode_path_segment(owner), _encode_path_segment(repo)]
    for part in parts:
        if part is None or part == "":
            continue
        segments.append(_encode_path_segment(part))
    return "/".join(segments)


def contents_api_path(owner: str, repo: str, path: str) -> str:
    """Build ``/repos/{owner}/{repo}/contents/{path}`` with per-segment encoding."""
    base = repo_api_path(owner, repo, "contents")
    pieces = [_encode_path_segment(p) for p in str(path).split("/") if p != ""]
    if not pieces:
        return base
    return base + "/" + "/".join(pieces)


def validate_repo_file_path(path: str) -> str:
    """Validate a repository-relative file path; reject traversal segments."""
    text = "" if path is None else str(path)
    if not text or text != text.strip():
        raise GitHubError("Invalid file path.")
    if text.startswith("/") or text.startswith("\\"):
        raise GitHubError("Invalid file path.")
    parts = text.split("/")
    if any(p in {"", ".", ".."} for p in parts):
        raise GitHubError("Invalid file path.")
    if any(_name_has_forbidden_chars(p) for p in parts if p):
        raise GitHubError("Invalid file path.")
    return text


def validate_ref(ref: str | None, *, required: bool = False) -> str | None:
    if ref is None:
        if required:
            raise GitHubError("Invalid git ref.")
        return None
    text = str(ref).strip()
    if not text:
        if required:
            raise GitHubError("Invalid git ref.")
        return None
    if text in {".", ".."} or ".." in text.split("/"):
        raise GitHubError("Invalid git ref.")
    if not REF_RE.match(text):
        raise GitHubError("Invalid git ref.")
    return text


def parse_owner_repo(value: str) -> tuple[str, str]:
    text = (value or "").strip().removeprefix("https://github.com/").removeprefix("http://github.com/")
    text = text.strip("/")
    match = OWNER_REPO_RE.match(text)
    if not match:
        raise GitHubError("Invalid repository identifier. Expected owner/repo.")
    return validate_owner_repo(match.group(1), match.group(2))


def resolve_token(token: str | None = None, *, identity: str | None = None) -> str | None:
    """Resolve a GitHub token without logging or returning secrets to callers beyond use.

    Preference for this helper: explicit ``token`` → session-bound GitHub OAuth
    token for a GitHub-only ``identity`` (``github:<user_id>``) → (remote mode
    only) ``HOSTED_GITHUB_PUBLIC_TOKEN`` → ``GITHUB_TOKEN`` / ``GH_TOKEN`` env
    (local CLI / non-hosted only).

    ``client_from_session`` inserts a session-saved connection token after the
    explicit tool ``token`` and before OAuth / hosted fallbacks.

    In hosted remote mode (``MCP_REMOTE_MODE``), ``GITHUB_TOKEN`` / ``GH_TOKEN``
    stay disabled so users cannot inherit a general server-level token. The
    separate ``HOSTED_GITHUB_PUBLIC_TOKEN`` env (fine-grained PAT, public repos
    read-only) is the only process-wide fallback and must never be logged or
    echoed in errors.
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
        hosted = os.environ.get("HOSTED_GITHUB_PUBLIC_TOKEN", "").strip()
        return hosted or None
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
        user_oauth: bool = False,
        suggest_github_signin: bool = False,
    ) -> None:
        self.token = resolve_token(token)
        self.api_base = api_base.rstrip("/")
        self.timeout = timeout
        self._transport = transport
        self._client: httpx.Client | None = None
        # User OAuth tokens must never be used for non-GET methods.
        self.user_oauth = bool(user_oauth) or looks_like_user_oauth_token(self.token)
        # Email / public-PAT paths suggest GitHub sign-in on private-repo 404s.
        self.suggest_github_signin = bool(suggest_github_signin)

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

    def _refuse_non_get_for_user_oauth(self, method: str) -> None:
        if self.user_oauth and str(method).upper() != "GET":
            raise GitHubError(
                "Refusing non-GET GitHub API call while using a user OAuth token "
                "(server is read-only).",
                status_code=405,
            )

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def get(self, path: str, *, params: dict[str, Any] | None = None) -> Any:
        if not path.startswith("/"):
            path = "/" + path
        self._refuse_non_get_for_user_oauth("GET")
        resp = self._http().get(path, params=params)
        if resp.status_code == 401:
            raise GitHubError("GitHub authentication failed (401). Provide a valid read-only token.", status_code=401)
        if resp.status_code == 403:
            raise GitHubError("GitHub access forbidden (403). Check token scopes / rate limits.", status_code=403)
        if resp.status_code == 404:
            # Private repos look like 404 without access (hosted public PAT, email
            # sign-in, or missing install). Email users are pointed at GitHub sign-in.
            if self.suggest_github_signin:
                raise GitHubError(
                    "GitHub resource not found (404). If this is a private repository, "
                    "sign in with GitHub or pass a read-only token.",
                    status_code=404,
                )
            raise GitHubError(
                "GitHub resource not found (404). If this is a private repository, "
                "pass a read-only token that has access to it.",
                status_code=404,
            )
        if resp.status_code >= 400:
            raise GitHubError(
                f"GitHub API error {resp.status_code}: {_safe_error_fragment(resp.text, max_len=120)}",
                status_code=resp.status_code,
            )
        if resp.status_code == 204 or not resp.content:
            return None
        return resp.json()

    def get_repo(self, owner: str, repo: str) -> dict[str, Any]:
        owner, repo = validate_owner_repo(owner, repo)
        return self.get(repo_api_path(owner, repo))

    def list_languages(self, owner: str, repo: str) -> dict[str, int]:
        owner, repo = validate_owner_repo(owner, repo)
        data = self.get(repo_api_path(owner, repo, "languages")) or {}
        return {str(k): int(v) for k, v in data.items()}

    def list_tree(self, owner: str, repo: str, *, ref: str | None = None, recursive: bool = True) -> list[dict[str, Any]]:
        owner, repo = validate_owner_repo(owner, repo)
        repo_meta = self.get_repo(owner, repo)
        sha = validate_ref(ref)
        if sha is None:
            try:
                sha = validate_ref(repo_meta.get("default_branch"))
            except GitHubError:
                sha = None
        sha = sha or "HEAD"
        params = {"recursive": "1"} if recursive else None
        data = self.get(repo_api_path(owner, repo, "git", "trees", str(sha)), params=params) or {}
        tree = data.get("tree") or []
        return [t for t in tree if isinstance(t, dict)]

    def get_file_content(self, owner: str, repo: str, path: str, *, ref: str | None = None) -> str:
        owner, repo = validate_owner_repo(owner, repo)
        path = validate_repo_file_path(path)
        ref = validate_ref(ref)
        params = {"ref": ref} if ref else None
        data = self.get(contents_api_path(owner, repo, path), params=params)
        if not isinstance(data, dict):
            raise GitHubError("Unexpected contents response for path.")
        if data.get("type") != "file":
            raise GitHubError("Path is not a file.")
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
        owner, repo = validate_owner_repo(owner, repo)
        out: list[dict[str, Any]] = []
        params: dict[str, Any] = {"per_page": min(100, per_page)}
        safe_ref = validate_ref(ref)
        if safe_ref:
            params["sha"] = safe_ref
        page = 1
        while page <= max_pages:
            params["page"] = page
            batch = self.get(repo_api_path(owner, repo, "commits"), params=params) or []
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
        owner, repo = validate_owner_repo(owner, repo)
        out: list[dict[str, Any]] = []
        params: dict[str, Any] = {"state": state, "per_page": min(100, per_page), "sort": "updated", "direction": "desc"}
        page = 1
        while page <= max_pages:
            params["page"] = page
            batch = self.get(repo_api_path(owner, repo, "pulls"), params=params) or []
            if not isinstance(batch, list) or not batch:
                break
            out.extend(batch)
            if len(batch) < params["per_page"]:
                break
            page += 1
        return out

    def list_contributors(self, owner: str, repo: str, *, per_page: int = 100) -> list[dict[str, Any]]:
        owner, repo = validate_owner_repo(owner, repo)
        data = self.get(
            repo_api_path(owner, repo, "contributors"),
            params={"per_page": min(100, per_page), "anon": "true"},
        ) or []
        return data if isinstance(data, list) else []

    def list_workflows(self, owner: str, repo: str) -> list[dict[str, Any]]:
        owner, repo = validate_owner_repo(owner, repo)
        data = self.get(
            repo_api_path(owner, repo, "actions", "workflows"),
            params={"per_page": 100},
        ) or {}
        workflows = data.get("workflows") if isinstance(data, dict) else None
        return workflows if isinstance(workflows, list) else []

    def list_releases(self, owner: str, repo: str, *, per_page: int = 30) -> list[dict[str, Any]]:
        owner, repo = validate_owner_repo(owner, repo)
        data = self.get(
            repo_api_path(owner, repo, "releases"),
            params={"per_page": min(100, per_page)},
        ) or []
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
            base_l = base.lower()
            if base in MANIFEST_BASENAMES or path.endswith(MANIFEST_SUFFIXES):
                paths.append(path)
                continue
            # requirements*.txt variants (requirements-test.txt, requirements_dev.txt, …)
            if base_l.startswith("requirements") and base_l.endswith(".txt"):
                paths.append(path)
                continue
            if any(hint in path for hint in INFRA_PATH_HINTS):
                if base.endswith((".yml", ".yaml", ".json", ".toml", ".tf")) or base == "Jenkinsfile":
                    paths.append(path)
        return sorted(set(paths))

    def graphql(self, query: str, variables: dict[str, Any] | None = None) -> dict[str, Any]:
        """Optional GraphQL read. Still uses POST to /graphql but query-only payloads."""
        self._refuse_non_get_for_user_oauth("POST")
        payload = {"query": query, "variables": variables or {}}
        resp = self._http().post("/graphql", json=payload)
        if resp.status_code >= 400:
            raise GitHubError(f"GitHub GraphQL error {resp.status_code}: {resp.text[:300]}", status_code=resp.status_code)
        data = resp.json()
        if isinstance(data, dict) and data.get("errors"):
            raise GitHubError(f"GitHub GraphQL errors: {data['errors']!r}")
        return data if isinstance(data, dict) else {}


def client_from_session(token: str | None = None) -> GitHubClient:
    """Build a client using explicit, session-saved, OAuth, hosted, or env token.

    Order: explicit tool ``token`` → session-saved connection token → GitHub
    OAuth identity token (``repo``-scoped) → ``HOSTED_GITHUB_PUBLIC_TOKEN``
    (remote only) / ``GITHUB_TOKEN`` / ``GH_TOKEN`` (local only).
    """
    from . import state

    sess = state.get_session()
    # Token lookup uses the stable principal only (github:<id>).
    # Session binding uses oauth_sub (sid:…); never use sid or oauth_email for
    # the GitHub token store — email-form identities must not resolve stored
    # GitHub OAuth tokens even when the addresses match.
    identity = sess.oauth_principal or (
        sess.oauth_sub if state.is_github_oauth_subject(sess.oauth_sub) else None
    )
    email_principal = bool(identity) and str(identity).startswith("email:")
    github_principal = bool(identity) and state.is_github_oauth_subject(identity)
    conn = sess.connection
    if token:
        return GitHubClient(token, suggest_github_signin=email_principal)
    # A token saved on the session (e.g. from a prior tool call) beats OAuth and
    # the hosted public-repo fallback so a one-shot private-capable token sticks.
    if isinstance(conn, dict):
        saved = conn.get("token")
        if saved and str(saved).strip():
            kind = str(conn.get("token_kind") or "").strip().lower()
            return GitHubClient(
                str(saved).strip(),
                user_oauth=kind == "user_oauth" or looks_like_user_oauth_token(str(saved)),
                suggest_github_signin=False,
            )
    if isinstance(conn, GitHubClient) and conn.token:
        return conn
    if identity:
        # Only treat a real stored OAuth grant as user_oauth. resolve_token() would
        # fall through to HOSTED_GITHUB_PUBLIC_TOKEN for email / legacy identity-only
        # grants — that must not be marked as a user OAuth token.
        try:
            from .github_oauth import get_github_token_for_identity

            oauth_tok = get_github_token_for_identity(identity)
        except Exception:
            oauth_tok = None
        if oauth_tok:
            return GitHubClient(oauth_tok, user_oauth=True, suggest_github_signin=False)
    # Hosted public PAT / unauthenticated: email users (and GitHub users who still
    # need to re-consent for ``repo``) get sign-in guidance on private 404s.
    suggest = email_principal or github_principal or not identity
    return GitHubClient(suggest_github_signin=suggest and state.is_remote_mode())
