"""Privacy-safe logging for signup, access, and unhandled errors.

Never log MCP keys/tokens (even partly), emails, companies, or personalized
URLs. Access logs use known route templates only. Redaction must never raise
or alter HTTP responses — failures fall closed to a placeholder.
"""

from __future__ import annotations

import json
import logging
import re
import secrets
import sys
import time
import traceback
from typing import Any, Callable
from urllib.parse import unquote

# Placeholder when redaction/path mapping fails closed.
REDACTED_PATH = "[redacted-path]"
REDACTED_VALUE = "[redacted]"

# Known hosted routes → stable templates (no path params / query / user text).
_ROUTE_TEMPLATES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^/health/?$"), "/health"),
    (re.compile(r"^/api/keys/?$"), "/api/keys"),
    (re.compile(r"^/mcp/?$"), "/mcp"),
    (re.compile(r"^/mcp/"), "/mcp"),
    (re.compile(r"^/oauth/register/?$"), "/oauth/register"),
    (re.compile(r"^/oauth/authorize/?$"), "/oauth/authorize"),
    (re.compile(r"^/oauth/token/?$"), "/oauth/token"),
    (re.compile(r"^/oauth/github/start/?$"), "/oauth/github/start"),
    (re.compile(r"^/oauth/github/callback/?$"), "/oauth/github/callback"),
    (re.compile(r"^/\.well-known/oauth-protected-resource/?$"), "/.well-known/oauth-protected-resource"),
    (re.compile(r"^/\.well-known/oauth-authorization-server/?$"), "/.well-known/oauth-authorization-server"),
    (re.compile(r"^/\.well-known/openai-apps-challenge/?$"), "/.well-known/openai-apps-challenge"),
    (re.compile(r"^/reports/[^/]+/?$"), "/reports/{name}"),
)

_SENSITIVE_QUERY_RE = re.compile(
    r"([?&](?:key|api_key|apikey|token|access_token|id_token|refresh_token|"
    r"code|password|secret|authorization|auth|client_secret|session|session_id|"
    r"csrf|csrf_token|code_challenge|code_verifier)=)([^&\s\"']+)",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)
_OST_KEY_RE = re.compile(r"\bost_[A-Za-z0-9_-]{8,}\b")
_GHO_TOKEN_RE = re.compile(r"\bgho_[A-Za-z0-9_]{10,}\b")
_BEARER_RE = re.compile(r"(Bearer\s+)(\S+)", re.IGNORECASE)

_NOISY_LOGGERS = (
    "httpx",
    "httpcore",
    "mcp",
    "mcp.server",
    "mcp.client",
    "codebase_diagnostics_mcp.github_client",
)

_installed = False


def new_event_id() -> str:
    return secrets.token_urlsafe(12)


def privacy_log_event(payload: dict[str, Any]) -> None:
    """Emit one structured JSON log line (callers must omit key/email/company)."""
    try:
        line = json.dumps({"ts": time.time(), **payload}, default=str, separators=(",", ":"))
        print(line, file=sys.stdout, flush=True)
    except Exception:
        print(
            json.dumps(
                {
                    "ts": time.time(),
                    "event": "privacy_log_emit_failed",
                    "event_id": new_event_id(),
                    "outcome": "error",
                },
                separators=(",", ":"),
            ),
            file=sys.stdout,
            flush=True,
        )


def _safe_decode_path(raw: str) -> str:
    """Decode percent-encoding once or twice; never raise."""
    try:
        text = raw or ""
        once = unquote(text)
        twice = unquote(once)
        return twice
    except Exception:
        return REDACTED_PATH


def route_template_for_path(path: str | None) -> str:
    """Map a request path to a known route template (fail closed)."""
    try:
        raw = (path or "").strip() or "/"
        # Drop query/fragment without urlsplit (malformed URLs must not raise).
        raw = raw.split("?", 1)[0].split("#", 1)[0]
        decoded = _safe_decode_path(raw)
        if not decoded.startswith("/"):
            decoded = "/" + decoded
        for pattern, template in _ROUTE_TEMPLATES:
            if pattern.match(decoded):
                return template
        return REDACTED_PATH
    except Exception:
        return REDACTED_PATH


def redact_sensitive_text(text: str) -> str:
    """Best-effort redaction; never raises — returns placeholder on failure."""
    try:
        if not text:
            return text
        out = _SENSITIVE_QUERY_RE.sub(r"\1" + REDACTED_VALUE, text)
        out = _OST_KEY_RE.sub(REDACTED_VALUE, out)
        out = _GHO_TOKEN_RE.sub(REDACTED_VALUE, out)
        out = _BEARER_RE.sub(r"\1" + REDACTED_VALUE, out)
        out = _EMAIL_RE.sub("[redacted-email]", out)
        return out
    except Exception:
        return REDACTED_VALUE


def attribution_present_flag(attribution: Any) -> bool:
    """True when attribution has any field — never log the values themselves."""
    try:
        if attribution is None:
            return False
        has_any = getattr(attribution, "has_any", None)
        if callable(has_any):
            return bool(has_any())
        return bool(attribution)
    except Exception:
        return False


def _strip_query_from_access_target(target: str) -> str:
    """Map an access-log path (often including ``?query``) to a route template.

    Always drops the entire query string — never selectively redact named params
    (``state``, unknown email/name/company fields, etc. must not appear).
    """
    try:
        return route_template_for_path(target)
    except Exception:
        return REDACTED_PATH


class AccessLogPrivacyFilter(logging.Filter):
    """Rewrite uvicorn access targets to route templates; drop all query strings."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            args = record.args
            # uvicorn: '%s - "%s %s HTTP/%s" %d' → args[2] is path?query
            # Never mutate record.msg (it is a printf template containing '/%s').
            if isinstance(args, tuple) and len(args) >= 3 and isinstance(args[2], str):
                record.args = (*args[:2], _strip_query_from_access_target(args[2]), *args[3:])
            elif isinstance(args, tuple):
                # Defensive: any arg that looks like a path-with-query.
                record.args = tuple(
                    _strip_query_from_access_target(a)
                    if isinstance(a, str) and ("?" in a) and (a.startswith("/") or "://" in a)
                    else a
                    for a in args
                )
        except Exception:
            try:
                # Keep a valid access-log shape if rewriting fails.
                if isinstance(record.args, tuple) and len(record.args) >= 3:
                    record.args = (*record.args[:2], REDACTED_PATH, *record.args[3:])
            except Exception:
                pass
        return True


class RedactSensitiveLogFilter(logging.Filter):
    """Redact keys/emails/tokens in arbitrary log records; never raise."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            if isinstance(record.msg, str):
                record.msg = redact_sensitive_text(record.msg)
            if record.args:
                if isinstance(record.args, dict):
                    record.args = {
                        k: redact_sensitive_text(v) if isinstance(v, str) else v
                        for k, v in record.args.items()
                    }
                elif isinstance(record.args, tuple):
                    record.args = tuple(
                        redact_sensitive_text(a) if isinstance(a, str) else a
                        for a in record.args
                    )
            if record.exc_info and record.exc_info[1] is not None:
                etype, _exc, tb = record.exc_info
                # Keep type + traceback frames; replace message so values never appear.
                try:
                    record.exc_info = (etype, etype(REDACTED_VALUE), tb)
                except Exception:
                    record.exc_info = (etype, None, tb)
                record.exc_text = None
        except Exception:
            try:
                record.msg = REDACTED_VALUE
                record.args = ()
            except Exception:
                pass
        return True


def _looks_like_url(value: Any) -> bool:
    try:
        text = value if isinstance(value, str) else str(value)
        return "://" in text
    except Exception:
        return False


class HttpxPrivacyFilter(logging.Filter):
    """Strip query strings and secrets from httpx/httpcore INFO lines."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            if isinstance(record.msg, str):
                record.msg = redact_sensitive_text(record.msg)
                # Replace full request-target with route template when present.
                record.msg = re.sub(
                    r"(https?://[^\s\"']+)",
                    lambda m: _safe_url_for_log(m.group(1)),
                    record.msg,
                )
            if isinstance(record.args, tuple):
                # httpx passes httpx.URL objects (not plain str) in log args.
                cleaned: list[Any] = []
                for a in record.args:
                    if _looks_like_url(a):
                        cleaned.append(_safe_url_for_log(str(a)))
                    elif isinstance(a, str):
                        cleaned.append(redact_sensitive_text(a))
                    else:
                        cleaned.append(a)
                record.args = tuple(cleaned)
        except Exception:
            try:
                record.msg = REDACTED_VALUE
                record.args = ()
            except Exception:
                pass
        return True


def _safe_url_for_log(url: str) -> str:
    try:
        # scheme://host/path?query → scheme://host + route template
        no_q = url.split("?", 1)[0].split("#", 1)[0]
        if "://" in no_q:
            after = no_q.split("://", 1)[1]
            host, _, path = after.partition("/")
            path = "/" + path if path or no_q.endswith("/") else "/"
            return f"{no_q.split('://', 1)[0]}://{host}{route_template_for_path(path)}"
        return route_template_for_path(url)
    except Exception:
        return REDACTED_PATH


def _code_locations_from_exc(
    exc: BaseException | None,
    *,
    tb: Any = None,
    limit: int = 8,
) -> list[str]:
    """file:lineno frames only — no locals, no exception message."""
    try:
        stack = tb if tb is not None else (exc.__traceback__ if exc is not None else None)
        frames = traceback.extract_tb(stack)
        out: list[str] = []
        for fr in frames[-limit:]:
            out.append(f"{fr.filename}:{fr.lineno}:{fr.name}")
        return out
    except Exception:
        return []


def log_unhandled_exception(
    *,
    route: str,
    exc: BaseException,
    event_id: str | None = None,
) -> None:
    """Log an unhandled error without messages, emails, keys, or tokens."""
    privacy_log_event(
        {
            "event": "unhandled_exception",
            "event_id": event_id or new_event_id(),
            "route": route_template_for_path(route),
            "outcome": "error",
            "exception_type": type(exc).__name__,
            "code_locations": _code_locations_from_exc(exc),
        }
    )
    logging.getLogger(__name__).warning(
        "unhandled_exception event_id=%s route=%s exception_type=%s",
        event_id or new_event_id(),
        route_template_for_path(route),
        type(exc).__name__,
    )


def install_privacy_log_filters() -> None:
    """Idempotently install access/redaction filters and raise noisy logger floors."""
    global _installed
    if _installed:
        return
    access = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, AccessLogPrivacyFilter) for f in access.filters):
        access.addFilter(AccessLogPrivacyFilter())
    # Emit PII-free exception events before message redaction mutates exc_info.
    err = logging.getLogger("uvicorn.error")
    if not any(isinstance(f, UnhandledExceptionPrivacyFilter) for f in err.filters):
        err.addFilter(UnhandledExceptionPrivacyFilter())
    redact = RedactSensitiveLogFilter()
    root = logging.getLogger()
    if not any(isinstance(f, RedactSensitiveLogFilter) for f in root.filters):
        root.addFilter(redact)
    for name in ("uvicorn", "uvicorn.error", "asyncio"):
        log = logging.getLogger(name)
        if not any(isinstance(f, RedactSensitiveLogFilter) for f in log.filters):
            log.addFilter(redact)
    httpx_filt = HttpxPrivacyFilter()
    for name in ("httpx", "httpcore"):
        log = logging.getLogger(name)
        if not any(isinstance(f, HttpxPrivacyFilter) for f in log.filters):
            log.addFilter(httpx_filt)
        # INFO allowed; DEBUG (with bodies/URLs) is not.
        if log.level == logging.NOTSET or log.level < logging.INFO:
            log.setLevel(logging.INFO)
    for name in _NOISY_LOGGERS:
        log = logging.getLogger(name)
        # Floor at INFO regardless of configured root/uvicorn debug level.
        if log.level == logging.NOTSET or log.level < logging.INFO:
            log.setLevel(logging.INFO)
    _installed = True


def reset_privacy_log_for_tests() -> None:
    """Remove filters installed by this module (tests only)."""
    global _installed
    for name in ("", "uvicorn", "uvicorn.access", "uvicorn.error", "asyncio", "httpx", "httpcore"):
        log = logging.getLogger(name) if name else logging.getLogger()
        log.filters = [
            f
            for f in log.filters
            if not isinstance(
                f,
                (
                    AccessLogPrivacyFilter,
                    RedactSensitiveLogFilter,
                    HttpxPrivacyFilter,
                    UnhandledExceptionPrivacyFilter,
                ),
            )
        ]
    _installed = False


class UnhandledExceptionPrivacyFilter(logging.Filter):
    """When uvicorn.error logs an exception, emit a PII-free privacy event.

    Also neutralize the exception message before the record reaches handlers.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            if record.exc_info and record.exc_info[0] is not None:
                etype, exc, tb = record.exc_info
                route = REDACTED_PATH
                # Best-effort: uvicorn often puts the request path in the message.
                try:
                    msg = record.getMessage()
                    m = re.search(r"(GET|POST|PUT|PATCH|DELETE)\s+(\S+)", msg)
                    if m:
                        route = route_template_for_path(m.group(2))
                except Exception:
                    route = REDACTED_PATH
                event_id = new_event_id()
                privacy_log_event(
                    {
                        "event": "unhandled_exception",
                        "event_id": event_id,
                        "route": route,
                        "outcome": "error",
                        "exception_type": getattr(etype, "__name__", str(etype)),
                        "code_locations": _code_locations_from_exc(exc, tb=tb),
                    }
                )
                try:
                    record.exc_info = (etype, etype(REDACTED_VALUE), tb)
                except Exception:
                    record.exc_info = (etype, None, tb)
                record.exc_text = None
                if isinstance(record.msg, str):
                    record.msg = redact_sensitive_text(record.msg)
        except Exception:
            try:
                record.msg = REDACTED_VALUE
                record.args = ()
                record.exc_info = None
                record.exc_text = None
            except Exception:
                pass
        return True


class PrivacyExceptionMiddleware:
    """ASGI middleware: log unhandled exceptions without PII; respond 500 safely.

    Prefer installing via ``Starlette(..., middleware=[Middleware(...)])`` so
    this sits *inside* ServerErrorMiddleware and actually sees endpoint
    exceptions. An outer ASGI wrap still helps for apps that re-raise.
    """

    def __init__(self, app: Callable) -> None:
        self.app = app

    async def __call__(self, scope, receive, send):  # noqa: ANN001
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path") or "/"
        event_id = new_event_id()
        try:
            await self.app(scope, receive, send)
        except Exception as exc:
            log_unhandled_exception(route=path, exc=exc, event_id=event_id)
            try:
                body = b'{"error":"internal_error"}'
                await send(
                    {
                        "type": "http.response.start",
                        "status": 500,
                        "headers": [
                            (b"content-type", b"application/json"),
                            (b"content-length", str(len(body)).encode("ascii")),
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": body})
            except Exception:
                pass
