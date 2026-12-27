"""Public base URL resolution for OAuth discovery and MCP resource metadata.

Never falls back to the AWS Diagnostics host (``mcp.oneseventech.com``).
Preference order:
1. ``MCP_PUBLIC_BASE_URL`` env (explicit deploy override)
2. Request-derived URL (``X-Forwarded-Proto`` / ``X-Forwarded-Host`` / ``Host``)
3. Dedicated Codebase Diagnostics default (outside a request context)
"""

from __future__ import annotations

from contextvars import ContextVar
from typing import Any
from urllib.parse import urlparse

# Dedicated Codebase Diagnostics MCP default — NOT the AWS Diagnostics host.
DEFAULT_PUBLIC_BASE_URL = "https://codebase-diagnostics-mcp.onrender.com"
AWS_DIAGNOSTICS_HOST = "mcp.oneseventech.com"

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


def set_request_public_base(base: str | None) -> None:
    """Bind a request-scoped public base (or clear with None)."""
    cleaned = _normalize_base(base) if base else ""
    _request_base.set(cleaned or None)


def clear_request_public_base() -> None:
    _request_base.set(None)


def request_public_base() -> str | None:
    return _request_base.get()


def derive_public_base_from_request(request: Any) -> str:
    """Build https://host from forwarded headers or the ASGI request URL."""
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
    host = _header("x-forwarded-host").split(",")[0].strip()
    if not host:
        host = _header("host")
    if not proto:
        try:
            proto = str(getattr(request.url, "scheme", "") or "").lower()
        except Exception:
            proto = ""
    if not host:
        try:
            host = str(getattr(request.url, "netloc", "") or "")
        except Exception:
            host = ""
    if not proto:
        proto = "https"
    if not host:
        # Last resort: Starlette base_url
        try:
            base = str(request.base_url).rstrip("/")
            return _normalize_base(base)
        except Exception:
            return ""
    return _normalize_base(f"{proto}://{host}")


def bind_request_public_base(request: Any) -> str:
    """Derive + store request public base; return the effective base for this request."""
    derived = derive_public_base_from_request(request)
    if derived:
        set_request_public_base(derived)
        return derived
    return public_base_url()


def env_public_base_url() -> str:
    import os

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
