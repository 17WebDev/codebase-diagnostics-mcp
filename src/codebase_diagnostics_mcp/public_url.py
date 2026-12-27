"""Public base URL resolution for OAuth discovery and MCP resource metadata.

Never falls back to the AWS Diagnostics host (``mcp.oneseventech.com``).
Preference order:
1. ``MCP_PUBLIC_BASE_URL`` env (explicit deploy override)
2. Request-derived URL (``X-Forwarded-Proto`` / ``X-Forwarded-Host`` / ``Host``),
   but only when the host is trusted (see ``is_trusted_public_host``)
3. Dedicated Codebase Diagnostics default (outside a request context)

``X-Forwarded-Host`` is never blindly trusted: spoofed values such as
``evil.example`` are ignored unless allowlisted via ``MCP_ALLOWED_HOSTS`` or
the built-in trusted patterns (``*.onrender.com``, ``*.mcp.oneseventech.com``,
``localhost``, ``127.0.0.1``).
"""

from __future__ import annotations

import os
from contextvars import ContextVar
from typing import Any
from urllib.parse import urlparse

# Dedicated Codebase Diagnostics MCP default — NOT the AWS Diagnostics host.
DEFAULT_PUBLIC_BASE_URL = "https://codebase-diagnostics-mcp.onrender.com"
AWS_DIAGNOSTICS_HOST = "mcp.oneseventech.com"

# Built-in host trust patterns for request-derived public URLs.
# Explicit ``MCP_ALLOWED_HOSTS`` and the host from ``MCP_PUBLIC_BASE_URL`` /
# ``DEFAULT_PUBLIC_BASE_URL`` are always added on top.
_DEFAULT_TRUSTED_HOST_PATTERNS: tuple[str, ...] = (
    "*.onrender.com",
    "*.mcp.oneseventech.com",
    "localhost",
    "localhost:*",
    "127.0.0.1",
    "127.0.0.1:*",
    "[::1]",
    "[::1]:*",
)

_request_base: ContextVar[str | None] = ContextVar("codebase_mcp_public_base", default=None)


def _normalize_base(url: str) -> str:
    text = (url or "").strip().rstrip("/")
    if not text:
        return ""
    if "://" not in text:
        text = "https://" + text
    parsed = urlparse(text)
    scheme = (parsed.scheme or "https").lower()
    if scheme not in {"http", "https"}:
        return ""
    host = (parsed.hostname or "").lower()
    if not host:
        return ""
    # Refuse to advertise the AWS Diagnostics MCP host for this product.
    if host == AWS_DIAGNOSTICS_HOST:
        return ""
    netloc = host
    if parsed.port and not (
        (scheme == "https" and parsed.port == 443) or (scheme == "http" and parsed.port == 80)
    ):
        netloc = f"{host}:{parsed.port}"
    return f"{scheme}://{netloc}"


def _split_host_port(value: str) -> tuple[str, str | None]:
    """Return ``(hostname, port_or_None)`` from a Host / pattern string."""
    text = (value or "").strip().lower()
    if not text:
        return "", None
    if text.startswith("["):
        # IPv6 literal: [::1] or [::1]:443
        end = text.find("]")
        if end == -1:
            return text, None
        host = text[: end + 1]
        rest = text[end + 1 :]
        if rest.startswith(":") and rest[1:]:
            return host, rest[1:]
        return host, None
    if text.count(":") == 1:
        host, port = text.rsplit(":", 1)
        return host, port or None
    return text, None


def _hostname_only(value: str) -> str:
    host, _port = _split_host_port(value)
    # Strip brackets from IPv6 for suffix matching consistency where needed.
    if host.startswith("[") and host.endswith("]"):
        return host
    return host


def _pattern_matches_host(pattern: str, host_header: str) -> bool:
    """Match ``host_header`` against an allowlist pattern (supports ``*.`` and ``:*``)."""
    pat = (pattern or "").strip().lower()
    host = (host_header or "").strip().lower()
    if not pat or not host:
        return False

    pat_host, pat_port = _split_host_port(pat)
    host_name, host_port = _split_host_port(host)
    if not pat_host or not host_name:
        return False

    if pat_port == "*":
        port_ok = True
    elif pat_port is None:
        # Hostname-only pattern: any port (or none) is fine.
        port_ok = True
    else:
        port_ok = host_port == pat_port
    if not port_ok:
        return False

    if pat_host.startswith("*."):
        suffix = pat_host[1:]  # ".onrender.com"
        # Require a real subdomain label: "foo.onrender.com" OK, "onrender.com" not.
        return host_name.endswith(suffix) and host_name != suffix.lstrip(".")
    return host_name == pat_host


def trusted_host_patterns() -> list[str]:
    """Effective allowlist patterns for request-derived public hosts."""
    patterns: list[str] = list(_DEFAULT_TRUSTED_HOST_PATTERNS)

    # Always trust the configured / default public host itself.
    for candidate in (os.environ.get("MCP_PUBLIC_BASE_URL", ""), DEFAULT_PUBLIC_BASE_URL):
        normalized = _normalize_base(candidate)
        if not normalized:
            continue
        parsed = urlparse(normalized)
        host = (parsed.hostname or "").lower()
        if not host:
            continue
        patterns.append(host)
        if parsed.port:
            patterns.append(f"{host}:{parsed.port}")
        else:
            patterns.append(f"{host}:*")

    raw_allowed = os.environ.get("MCP_ALLOWED_HOSTS", "")
    for part in raw_allowed.split(","):
        item = part.strip()
        if item:
            patterns.append(item.lower())

    # Preserve order, drop duplicates.
    return list(dict.fromkeys(patterns))


def is_trusted_public_host(host_header: str) -> bool:
    """Return True when ``host_header`` may be used in OAuth / resource URLs."""
    host = (host_header or "").strip()
    if not host:
        return False
    hostname = _hostname_only(host)
    if hostname == AWS_DIAGNOSTICS_HOST or hostname.lstrip("[]") == AWS_DIAGNOSTICS_HOST:
        return False
    return any(_pattern_matches_host(pattern, host) for pattern in trusted_host_patterns())


def set_request_public_base(base: str | None) -> None:
    """Bind a request-scoped public base (or clear with None)."""
    cleaned = _normalize_base(base) if base else ""
    _request_base.set(cleaned or None)


def clear_request_public_base() -> None:
    _request_base.set(None)


def request_public_base() -> str | None:
    return _request_base.get()


def derive_public_base_from_request(request: Any) -> str:
    """Build https://host from forwarded headers or the ASGI request URL.

    Untrusted ``X-Forwarded-Host`` / ``Host`` values are ignored so clients
    cannot spoof OAuth discovery or ``WWW-Authenticate`` resource metadata.
    """
    try:
        headers = request.headers
    except Exception:
        headers = {}

    def _header(name: str) -> str:
        try:
            return str(headers.get(name) or headers.get(name.title()) or "").strip()
        except Exception:
            return ""

    proto = _header("x-forwarded-proto").split(",")[0].strip().lower()
    forwarded_host = _header("x-forwarded-host").split(",")[0].strip()
    direct_host = _header("host")

    host = ""
    if forwarded_host and is_trusted_public_host(forwarded_host):
        host = forwarded_host
    elif direct_host and is_trusted_public_host(direct_host):
        host = direct_host

    if not proto:
        try:
            proto = str(getattr(request.url, "scheme", "") or "").lower()
        except Exception:
            proto = ""

    if not host:
        try:
            netloc = str(getattr(request.url, "netloc", "") or "")
            if netloc and is_trusted_public_host(netloc):
                host = netloc
        except Exception:
            host = ""

    if not proto:
        proto = "https"
    if not host:
        # Last resort: Starlette base_url — still must be trusted.
        try:
            base = str(request.base_url).rstrip("/")
            normalized = _normalize_base(base)
            if normalized:
                parsed = urlparse(normalized)
                candidate = parsed.netloc
                if candidate and is_trusted_public_host(candidate):
                    return normalized
        except Exception:
            pass
        return ""
    return _normalize_base(f"{proto}://{host}")


def bind_request_public_base(request: Any) -> str:
    """Derive + store request public base; return the effective base for this request.

    Always prefers ``MCP_PUBLIC_BASE_URL`` when configured. Otherwise uses a
    validated request-derived host, then the Codebase Diagnostics default.
    """
    env = env_public_base_url()
    if env:
        set_request_public_base(env)
        return env
    derived = derive_public_base_from_request(request)
    if derived:
        set_request_public_base(derived)
        return derived
    base = public_base_url()
    set_request_public_base(base)
    return base


def env_public_base_url() -> str:
    return _normalize_base(os.environ.get("MCP_PUBLIC_BASE_URL", ""))


def public_base_url() -> str:
    """Resolve the public base URL without ever returning the AWS Diagnostics host."""
    env = env_public_base_url()
    if env:
        return env
    scoped = request_public_base()
    if scoped:
        return scoped
    return DEFAULT_PUBLIC_BASE_URL
