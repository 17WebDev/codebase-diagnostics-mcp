"""Per-session scan state shared by diagnostic tools.

Each MCP session (one stdio process, or one Streamable HTTP ``mcp-session-id``)
gets its own SessionState so concurrent remote users never see or overwrite
each other's GitHub connection, inventory, or findings. Sessions idle longer
than ``MCP_SESSION_TTL_SECONDS`` (default 1800) are dropped.

In remote / OAuth mode each session is bound to the authenticated OAuth *sign-in*
(``sid``). Email is never proof of ownership: a fresh email sign-in that only
types the same address gets a different ``sid`` and cannot reuse another
sign-in's session. Stable ``sub`` (``github:<id>`` / ``email:<addr>``) is kept
separately for GitHub token lookup and display — never as the session lock.

State lives only in memory.
"""

from __future__ import annotations

import os
import secrets
import threading
import time
from collections.abc import Iterator, MutableMapping
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any

from .models import Finding, ToolResult
from .security import (
    DEFAULT_MAX_DOWNLOADS,
    DEFAULT_MAX_SESSIONS,
    BoundedLRU,
    _env_int,
)

DEFAULT_SESSION_KEY = "local-stdio"


class SessionAccessDenied(PermissionError):
    """Caller OAuth identity does not match the session's bound identity."""


def is_remote_mode() -> bool:
    """True when the server runs as a hosted remote MCP (Streamable HTTP)."""
    return os.environ.get("MCP_REMOTE_MODE", "").strip().lower() in {"1", "true", "yes", "on"}


def _env_seconds(name: str, default: float) -> float:
    try:
        return max(60.0, float(os.environ.get(name, str(default))))
    except ValueError:
        return default


def session_ttl_seconds() -> float:
    return _env_seconds("MCP_SESSION_TTL_SECONDS", 1800.0)


def download_ttl_seconds() -> float:
    return _env_seconds("MCP_DOWNLOAD_TTL_SECONDS", 900.0)


@dataclass
class SessionState:
    results: dict[str, ToolResult] = field(default_factory=dict)
    inventory: dict[str, Any] = field(default_factory=dict)
    connection: Any = None
    last_access: float = field(default_factory=time.monotonic)
    # Unique per access-token issuance — the only session-binding key.
    oauth_sub: str | None = None
    oauth_email: str | None = None
    # Stable principal (github:<id> / email:<addr>) for token-store lookup only.
    oauth_principal: str | None = None
    # Optional bound repository identity for the session.
    repo_full_name: str | None = None


@dataclass
class Download:
    data: bytes
    filename: str
    content_type: str
    expires_at: float


_sessions: BoundedLRU[str, SessionState] = BoundedLRU(
    _env_int("MCP_MAX_SESSIONS", DEFAULT_MAX_SESSIONS)
)
_downloads: BoundedLRU[str, Download] = BoundedLRU(
    _env_int("MCP_MAX_DOWNLOADS", DEFAULT_MAX_DOWNLOADS)
)
_lock = threading.RLock()
_current_key: ContextVar[str] = ContextVar("codebase_diagnostics_session_key", default=DEFAULT_SESSION_KEY)


def set_current_session(key: str) -> None:
    _current_key.set(key or DEFAULT_SESSION_KEY)


def current_session_key() -> str:
    return _current_key.get()


def _cleanup_locked(now: float) -> None:
    ttl = session_ttl_seconds()
    for key in [k for k, s in _sessions.items() if now - s.last_access > ttl]:
        del _sessions[key]
    for tok in [t for t, d in _downloads.items() if d.expires_at <= now]:
        del _downloads[tok]


def cleanup_expired() -> None:
    with _lock:
        _cleanup_locked(time.monotonic())


def get_session(key: str | None = None) -> SessionState:
    key = key or current_session_key()
    now = time.monotonic()
    with _lock:
        _cleanup_locked(now)
        sess = _sessions.get(key)
        if sess is None:
            sess = _sessions[key] = SessionState()
        sess.last_access = now
        return sess


def peek_session(key: str) -> SessionState | None:
    now = time.monotonic()
    with _lock:
        _cleanup_locked(now)
        return _sessions.get(key)


def drop_session(key: str) -> None:
    with _lock:
        _sessions.pop(key, None)


def session_count() -> int:
    with _lock:
        _cleanup_locked(time.monotonic())
        return len(_sessions)


def reset_sessions_for_tests() -> None:
    with _lock:
        _sessions.clear()
        _downloads.clear()
        _sessions.get_or_set_maxsize(_env_int("MCP_MAX_SESSIONS", DEFAULT_MAX_SESSIONS))
        _downloads.get_or_set_maxsize(_env_int("MCP_MAX_DOWNLOADS", DEFAULT_MAX_DOWNLOADS))
    set_current_session(DEFAULT_SESSION_KEY)


def sessions_store_for_tests() -> BoundedLRU[str, SessionState]:
    return _sessions


def downloads_store_for_tests() -> BoundedLRU[str, Download]:
    return _downloads


def github_oauth_subject(github_id: int | str) -> str:
    """Stable GitHub-only subject used for token storage (not session binding)."""
    return f"github:{int(github_id)}"


def email_oauth_subject(email: str) -> str:
    """Unverified email-form subject namespace (never collides with GitHub subjects)."""
    return f"email:{(email or '').strip().lower()}"


def new_oauth_sid() -> str:
    """Cryptographically unique sign-in id used as the MCP session binding key."""
    return f"sid:{secrets.token_urlsafe(18)}"


def is_oauth_sid(identity: str | None) -> bool:
    if not identity:
        return False
    value = str(identity).strip()
    return value.startswith("sid:") and len(value) > 8


def is_github_oauth_subject(identity: str | None) -> bool:
    if not identity:
        return False
    value = str(identity).strip().lower()
    if not value.startswith("github:"):
        return False
    rest = value[7:]
    return bool(rest) and rest.isdigit()


def is_email_oauth_subject(identity: str | None) -> bool:
    if not identity:
        return False
    value = str(identity).strip().lower()
    return value.startswith("email:") and "@" in value[6:]


def oauth_principal_key(*, sub: str | None = None, email: str | None = None) -> str | None:
    """Stable principal for display / GitHub token-store lookup (never session binding)."""
    if sub is not None:
        value = str(sub).strip().lower()
        if value:
            if is_oauth_sid(value):
                pass  # fall through to email
            elif is_github_oauth_subject(value) or is_email_oauth_subject(value):
                return value
            elif "@" in value and not value.startswith("sid:"):
                return email_oauth_subject(value)
            elif value.startswith("github:") or value.startswith("email:"):
                return value
    if email is not None:
        value = str(email).strip().lower()
        if value:
            return email_oauth_subject(value)
    return None


def oauth_identity_key(
    *,
    sid: str | None = None,
    sub: str | None = None,
    email: str | None = None,
) -> str | None:
    """Resolve the session-binding identity.

    Binding requires a per-token ``sid`` (including synthesized ``sid:legacy:…``
    for pre-fix tokens). Stable ``sub`` / email alone are never enough.
    """
    if sid is not None:
        value = str(sid).strip()
        if is_oauth_sid(value):
            return value
        if value:
            # Accept raw token sid bytes by namespacing.
            return value if value.startswith("sid:") else f"sid:{value}"
    _ = (sub, email)  # retained in signature for call-site compatibility
    return None


def bind_or_verify_oauth(
    key: str,
    *,
    sid: str | None = None,
    sub: str | None = None,
    email: str | None = None,
) -> SessionState:
    identity = oauth_identity_key(sid=sid, sub=sub, email=email)
    principal = oauth_principal_key(sub=sub, email=email)
    authenticated = bool((sid or "").strip() or (sub or "").strip() or (email or "").strip())
    # Fail closed: an authenticated caller must always have a bindable sign-in id.
    # Never leave an authenticated session unbound (legacy takeover regression).
    if authenticated and identity is None:
        raise SessionAccessDenied(
            "Authenticated OAuth token is missing a bindable sign-in id."
        )
    sess = get_session(key)
    with _lock:
        if sess.oauth_sub:
            if identity is None:
                raise SessionAccessDenied(
                    "This MCP session is bound to an authenticated OAuth sign-in; "
                    "a matching Bearer token is required."
                )
            if identity != sess.oauth_sub:
                raise SessionAccessDenied(
                    "OAuth sign-in does not match the sign-in bound to this MCP session."
                )
            return sess
        if identity is not None:
            sess.oauth_sub = identity
            sess.oauth_principal = principal
            # Keep a display/contact email separately; never use it as the binding key.
            display_email = (email or "").strip().lower()
            if display_email and "@" in display_email and not display_email.startswith("email:"):
                sess.oauth_email = display_email
            elif principal and is_email_oauth_subject(principal):
                sess.oauth_email = principal[6:]
            else:
                sess.oauth_email = display_email or None
            return sess
        # Unauthenticated local/stdio path only — no OAuth material provided.
        return sess


class _SessionDictProxy(MutableMapping):
    def __init__(self, attr: str) -> None:
        self._attr = attr

    def _d(self) -> dict:
        return getattr(get_session(), self._attr)

    def __getitem__(self, key):
        return self._d()[key]

    def __setitem__(self, key, value) -> None:
        self._d()[key] = value

    def __delitem__(self, key) -> None:
        del self._d()[key]

    def __iter__(self) -> Iterator:
        return iter(list(self._d()))

    def __len__(self) -> int:
        return len(self._d())

    def __repr__(self) -> str:
        return f"<session {current_session_key()!r} {self._attr}: {self._d()!r}>"


RESULTS: MutableMapping[str, ToolResult] = _SessionDictProxy("results")
INVENTORY: MutableMapping[str, Any] = _SessionDictProxy("inventory")


def save_result(result: ToolResult) -> None:
    RESULTS[result.tool] = result


def all_findings() -> list[Finding]:
    out: list[Finding] = []
    for res in list(RESULTS.values()):
        out.extend(res.findings)
    return out


def store_download(data: bytes, filename: str, content_type: str = "text/html") -> tuple[str, float]:
    token = secrets.token_urlsafe(32)
    ttl = download_ttl_seconds()
    with _lock:
        _cleanup_locked(time.monotonic())
        _downloads[token] = Download(
            data=data,
            filename=filename,
            content_type=content_type,
            expires_at=time.monotonic() + ttl,
        )
    return token, ttl


def get_download(token: str) -> Download | None:
    with _lock:
        _cleanup_locked(time.monotonic())
        return _downloads.get(token)
