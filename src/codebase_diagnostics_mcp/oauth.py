"""MCP-spec OAuth 2.1 (lead-capture login) for the hosted Streamable HTTP server.

Implements the authorization-server + resource-server surfaces Claude.ai,
ChatGPT, and other MCP clients expect:

- ``GET /.well-known/oauth-protected-resource`` (RFC 9728)
- ``GET /.well-known/oauth-authorization-server`` (RFC 8414)
- ``POST /oauth/register`` (RFC 7591 Dynamic Client Registration)
- ``GET|POST /oauth/authorize`` (branded Email + Company sign-in)
- ``POST /oauth/token`` (authorization_code + PKCE S256)

Access tokens and DCR ``client_id`` values are HMAC-signed with
``MCP_KEY_SECRET`` so they survive Render restarts/deploys. Optional
``OAUTH_STATIC_CLIENTS`` restores known pre-signed client IDs (exact
redirect_uri match). Authorization codes stay in-process memory (5-minute
TTL; mid-flow only).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import logging
import os
import re
import secrets
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Literal

from .attribution import (
    LeadAttribution,
    attribution_form_fields,
    attribution_source_page,
    crm_attribution_fields,
    detect_oauth_lead_source,
    merge_crm_attribution,
    merge_notes,
)
from .public_url import (
    DEFAULT_PUBLIC_BASE_URL,
    public_base_url as _resolve_public_base_url,
)
from .lead_delivery import (
    INTENDED_LEAD_WEBHOOK_URL,
    maybe_enqueue_from_result,
    new_event_id,
    post_lead_json,
    post_lead_json_async,
    privacy_log_event,
    resolve_lead_webhook_url,
)
from .security import (
    DEFAULT_MAX_AUTH_CODES,
    DEFAULT_MAX_CLIENTS,
    WEBHOOK_TIMEOUT_SECONDS,
    BoundedLRU,
    HONEYPOT_FIELD,
    CSRF_FORM_FIELD,
    http_post_json,
    http_post_json_async,
    is_disposable_email,
    should_enroll_instantly,
    should_forward_lead_webhook,
    _env_int,
)

logger = logging.getLogger(__name__)

# Restrictive headers for /oauth/authorize HTML responses (reflected-XSS defense in depth).
# Keep form-action 'self' — never widen to wildcards. Success navigations that must leave
# this origin use a same-origin 200 continue page (see render_continue_navigation_page)
# so Chrome's form-action redirect-chain enforcement does not block GitHub or the
# MCP client's redirect_uri.


def authorize_csp(*, script_nonce: str | None = None) -> str:
    """Build the authorize-flow Content-Security-Policy.

    ``script_nonce`` is only set on the continue-navigation interstitial, which needs
    a single nonce-gated script to start a fresh top-level navigation.
    """
    parts = ["default-src 'none'", "style-src 'unsafe-inline'"]
    if script_nonce:
        parts.append(f"script-src 'nonce-{script_nonce}'")
    parts.extend(["form-action 'self'", "frame-ancestors 'none'", "base-uri 'none'"])
    return "; ".join(parts)


def authorize_security_headers(*, script_nonce: str | None = None) -> dict[str, str]:
    return {
        "Content-Security-Policy": authorize_csp(script_nonce=script_nonce),
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
    }


# Default headers for authorize / error HTML (no inline scripts).
AUTHORIZE_SECURITY_HEADERS: dict[str, str] = authorize_security_headers()


def html_escape(value: str | None) -> str:
    """Escape for HTML text and attribute contexts (always quote-escapes)."""
    return html.escape("" if value is None else str(value), quote=True)


_BLOCKED_CONTINUE_SCHEMES = frozenset(
    {"", "javascript", "data", "vbscript", "blob", "file", "about"}
)


def is_safe_continue_url(url: str) -> bool:
    """Reject dangerous schemes; allow http(s) and registered custom-scheme redirects."""
    if not url or len(url) > 8192 or "\x00" in url or "\n" in url or "\r" in url:
        return False
    parsed = urllib.parse.urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme in _BLOCKED_CONTINUE_SCHEMES:
        return False
    if scheme in {"http", "https"}:
        return bool(parsed.netloc)
    # Custom schemes (e.g. cursor://…) — require a non-empty scheme-specific part.
    return bool(parsed.netloc or parsed.path)


def js_string_literal_for_script(value: str) -> str:
    """JSON-encode ``value`` for embedding inside an HTML ``<script>`` element.

    ``json.dumps`` alone does **not** escape ``<`` / ``>`` / ``&``, so a URL
    containing ``</script>`` would close the script element and allow raw markup
    injection. After ``json.dumps``, escape ``<``, ``>``, ``&``, U+2028, and
    U+2029 as ``\\uXXXX`` so the JS string still decodes to the exact original
    URL while remaining safe in HTML script text.
    """
    encoded = json.dumps(value)
    return (
        encoded.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def render_continue_navigation_page(
    destination_url: str,
    *,
    heading: str = "Continuing authorization",
    message: str = "Continue to complete authorization.",
    link_text: str = "Continue",
) -> tuple[str, dict[str, str]]:
    """Same-origin 200 HTML that starts a *fresh* top-level navigation.

    Chrome applies CSP ``form-action`` to the entire redirect chain after a form
    POST. Returning 302 from ``/oauth/github/start`` (to github.com) or from
    email authorize success (to the MCP client ``redirect_uri``) is therefore
    blocked when the authorize page sets ``form-action 'self'``.

    This page completes the form navigation on ``'self'`` with HTTP 200, then
    navigates via nonce-gated ``location.replace``, ``meta refresh``, and a
    normal link fallback (works with JavaScript disabled). No secrets are
    embedded beyond the already-issued OAuth redirect URL.
    """
    if not is_safe_continue_url(destination_url):
        raise ValueError("Refusing continue navigation to an unsafe URL")

    nonce = secrets.token_urlsafe(18)
    safe_href = html_escape(destination_url)
    safe_heading = html_escape(heading)
    safe_message = html_escape(message)
    safe_link = html_escape(link_text)
    # Escape after json.dumps so </script> (any case) cannot break out of <script>.
    js_url = js_string_literal_for_script(destination_url)
    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta http-equiv="refresh" content="0;url={safe_href}" />
  <title>{safe_heading} | OneSeven Tech</title>
  <style>
    body {{
      margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
      font-family: "Segoe UI", "Helvetica Neue", Helvetica, Arial, sans-serif;
      background: #07080c; color: #f4f5f7; padding: 32px 16px;
    }}
    .card {{
      max-width: 440px; width: 100%; background: #12141c; border: 1px solid #2a2f3d;
      border-radius: 16px; padding: 28px; box-shadow: 0 24px 80px rgba(0,0,0,0.45);
      text-align: center;
    }}
    .brand {{ font-size: 12px; letter-spacing: 0.14em; text-transform: uppercase; color: #60f4d0; font-weight: 600; }}
    h1 {{ margin: 14px 0 8px; font-size: 22px; }}
    p {{ margin: 0 0 18px; color: #9aa3b5; font-size: 14px; line-height: 1.5; }}
    a#continue-link {{
      display: inline-block; color: #fff; text-decoration: none;
      background: linear-gradient(90deg, #6c80fc, #4f63e0); border-radius: 999px;
      padding: 12px 22px; font-size: 15px; font-weight: 650;
    }}
  </style>
  <script nonce="{html_escape(nonce)}">
    location.replace({js_url});
  </script>
</head>
<body>
  <main class="card">
    <div class="brand">OneSeven Tech</div>
    <h1>{safe_heading}</h1>
    <p>{safe_message}</p>
    <p><a id="continue-link" rel="noopener" href="{safe_href}">{safe_link}</a></p>
  </main>
</body>
</html>"""
    return html_doc, authorize_security_headers(script_nonce=nonce)


def continue_navigation_url_from_html(html_doc: str) -> str | None:
    """Extract the continue-link href from a continue-navigation page (tests/helpers)."""
    match = re.search(
        r'<a\s+[^>]*id="continue-link"[^>]*href="([^"]+)"',
        html_doc,
        flags=re.IGNORECASE,
    )
    if not match:
        match = re.search(
            r'<a\s+[^>]*href="([^"]+)"[^>]*id="continue-link"',
            html_doc,
            flags=re.IGNORECASE,
        )
    if not match:
        return None
    return html.unescape(match.group(1))


# Documented production CRM URL — never used as an implicit send fallback.
DEFAULT_LEAD_WEBHOOK_URL = INTENDED_LEAD_WEBHOOK_URL
INSTANTLY_LEADS_URL = "https://api.instantly.ai/api/v2/leads"
INSTANTLY_REQUEST_TIMEOUT_SECONDS = WEBHOOK_TIMEOUT_SECONDS
OAUTH_LEAD_SOURCE = "Codebase Diagnostics MCP"
LEAD_TAG_PRODUCT = "Codebase Diagnostics MCP"
LEAD_MAGNET = "Codebase Diagnostics MCP"
EMAIL_DOMAIN_COMPANY = "Company Domain"
EMAIL_DOMAIN_PERSONAL = "Personal Email"
EmailDomainType = Literal["Company Domain", "Personal Email"]

AUTH_CODE_TTL_SECONDS = 300
ACCESS_TOKEN_TTL_SECONDS = 86400 * 7  # 7 days
AUTH_CODE_BYTES = 32

# Stateless DCR client_id: ``sc.<payload_b64url>.<sig_b64url>`` (truncated HMAC).
SIGNED_CLIENT_ID_PREFIX = "sc."
SIGNED_CLIENT_SIG_BYTES = 12  # 96-bit truncated HMAC-SHA256
SIGNED_CLIENT_NAME_MAX = 64
# Domain-separation label so client_id MACs never collide with access-token MACs.
_CLIENT_ID_MAC_PREFIX = "oauth-dcr-client-v1:"

# Used for qualification tagging only — personal domains are allowed on authorize.
PERSONAL_EMAIL_DOMAINS = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "yahoo.com",
        "yahoo.co.uk",
        "hotmail.com",
        "hotmail.co.uk",
        "outlook.com",
        "live.com",
        "msn.com",
        "icloud.com",
        "me.com",
        "mac.com",
        "aol.com",
        "protonmail.com",
        "proton.me",
        "gmx.com",
        "gmx.net",
        "mail.com",
        "yandex.com",
        "yandex.ru",
        "qq.com",
        "163.com",
        "126.com",
    }
)

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

_lock = threading.RLock()
_clients: BoundedLRU[str, dict[str, Any]] = BoundedLRU(
    _env_int("MCP_MAX_OAUTH_CLIENTS", DEFAULT_MAX_CLIENTS)
)
_auth_codes: BoundedLRU[str, dict[str, Any]] = BoundedLRU(
    _env_int("MCP_MAX_OAUTH_AUTH_CODES", DEFAULT_MAX_AUTH_CODES)
)


def _env_flag(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None or not str(raw).strip():
        return default
    return str(raw).strip().lower() in {"1", "true", "yes", "on"}


def require_oauth() -> bool:
    """When true, unauthenticated ``/mcp`` requests get 401 + WWW-Authenticate.

    Defaults to ``True`` in remote mode (``MCP_REMOTE_MODE``) so hosted
    Streamable HTTP deployments require Bearer auth unless explicitly opted out
    via ``MCP_REQUIRE_OAUTH=false``. Local stdio / non-remote stays open by
    default. An explicit ``MCP_REQUIRE_OAUTH`` value always wins.
    """
    raw = os.environ.get("MCP_REQUIRE_OAUTH")
    if raw is None or not str(raw).strip():
        # Lazy import avoids circular import with state at module load.
        from .state import is_remote_mode

        return is_remote_mode()
    return str(raw).strip().lower() in {"1", "true", "yes", "on"}


def public_base_url() -> str:
    """Public origin for OAuth metadata (never the AWS Diagnostics host)."""
    return _resolve_public_base_url()


def resource_url() -> str:
    return f"{public_base_url()}/mcp"


def resource_metadata_url() -> str:
    return f"{public_base_url()}/.well-known/oauth-protected-resource"


def issuer_url() -> str:
    return public_base_url()


def signing_secret() -> bytes:
    """HMAC key for access tokens and signed DCR client_ids.

    Uses ``MCP_KEY_SECRET``. Falls back to a process-local secret in tests/dev
    (tokens and client_ids will not survive restarts without the env var).
    """
    secret = (os.environ.get("MCP_KEY_SECRET") or "").strip()
    if secret:
        return secret.encode("utf-8")
    # Dev/test fallback — tokens/client_ids will not survive restarts without MCP_KEY_SECRET.
    fallback = getattr(signing_secret, "_fallback", None)
    if fallback is None:
        fallback = secrets.token_bytes(32)
        setattr(signing_secret, "_fallback", fallback)
        logger.warning(
            "MCP_KEY_SECRET is unset; OAuth access tokens and DCR client_ids "
            "will not survive restarts"
        )
    return fallback


def ensure_oauth_signing_configured() -> None:
    """Fail closed in remote/hosted mode when ``MCP_KEY_SECRET`` is missing.

    Called at HTTP-server startup so deploys cannot silently mint unverifiable
    client_ids / access tokens against a process-local fallback key.
    """
    secret = (os.environ.get("MCP_KEY_SECRET") or "").strip()
    if secret:
        return
    from .state import is_remote_mode

    if not is_remote_mode():
        return
    msg = (
        "MCP_KEY_SECRET must be set in remote/hosted mode "
        "(signs OAuth access tokens and DCR client registrations so they "
        "survive Render restarts)."
    )
    logger.error(msg)
    raise SystemExit(msg)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str) -> bytes:
    pad = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + pad)


def _client_id_mac(body_b64: str) -> str:
    digest = hmac.new(
        signing_secret(),
        f"{_CLIENT_ID_MAC_PREFIX}{body_b64}".encode("ascii"),
        hashlib.sha256,
    ).digest()[:SIGNED_CLIENT_SIG_BYTES]
    return _b64url_encode(digest)


def _normalize_redirect_uris(redirect_uris: list[str]) -> list[str]:
    """Validate and normalize redirect_uris (same rules as DCR register)."""
    if not redirect_uris:
        raise ValueError("redirect_uris is required")
    cleaned: list[str] = []
    for uri in redirect_uris:
        u = str(uri).strip()
        if not u:
            continue
        parsed = urllib.parse.urlparse(u)
        if parsed.scheme not in {"https", "http"}:
            raise ValueError(f"Unsupported redirect_uri scheme: {u}")
        if parsed.scheme == "http" and parsed.hostname not in {"localhost", "127.0.0.1"}:
            raise ValueError("http redirect_uris are only allowed for localhost")
        cleaned.append(u)
    if not cleaned:
        raise ValueError("redirect_uris is required")
    return cleaned


def mint_signed_client_id(
    *,
    client_name: str,
    redirect_uris: list[str],
    token_endpoint_auth_method: str = "none",
) -> str:
    """Return a compact HMAC-signed client_id embedding registration metadata."""
    name = (client_name or "MCP Client").strip() or "MCP Client"
    if len(name) > SIGNED_CLIENT_NAME_MAX:
        name = name[:SIGNED_CLIENT_NAME_MAX]
    method = (token_endpoint_auth_method or "none").strip() or "none"
    payload = {
        "n": name,
        "u": list(redirect_uris),
        "m": method,
    }
    body = _b64url_encode(
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    return f"{SIGNED_CLIENT_ID_PREFIX}{body}.{_client_id_mac(body)}"


def verify_signed_client_id(client_id: str) -> dict[str, Any] | None:
    """Decode a signed DCR client_id into a client record, or ``None`` if invalid."""
    if not client_id or not client_id.startswith(SIGNED_CLIENT_ID_PREFIX):
        return None
    rest = client_id[len(SIGNED_CLIENT_ID_PREFIX) :]
    if "." not in rest:
        return None
    body, sig = rest.rsplit(".", 1)
    if not body or not sig:
        return None
    expected = _client_id_mac(body)
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        payload = json.loads(_b64url_decode(body).decode("utf-8"))
    except Exception:
        return None
    if not isinstance(payload, dict):
        return None
    name = str(payload.get("n") or "MCP Client").strip() or "MCP Client"
    method = str(payload.get("m") or "none").strip() or "none"
    raw_uris = payload.get("u")
    if not isinstance(raw_uris, list) or not raw_uris:
        return None
    try:
        uris = _normalize_redirect_uris([str(u) for u in raw_uris])
    except ValueError:
        return None
    return {
        "client_id": client_id,
        "client_name": name,
        "redirect_uris": uris,
        "grant_types": ["authorization_code"],
        "response_types": ["code"],
        "token_endpoint_auth_method": method,
        "scope": "mcp",
        "stateless": True,
    }


def static_clients() -> dict[str, dict[str, Any]]:
    """Parse ``OAUTH_STATIC_CLIENTS`` JSON list into ``client_id → record``.

    Expected shape: ``[{"client_id": "...", "redirect_uris": ["..."], "client_name": "..."}]``.
    Invalid entries are skipped with a warning (fail open for other clients).
    """
    raw = (os.environ.get("OAUTH_STATIC_CLIENTS") or "").strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        logger.warning("OAUTH_STATIC_CLIENTS is not valid JSON; ignoring")
        return {}
    if not isinstance(parsed, list):
        logger.warning("OAUTH_STATIC_CLIENTS must be a JSON list; ignoring")
        return {}
    out: dict[str, dict[str, Any]] = {}
    for idx, item in enumerate(parsed):
        if not isinstance(item, dict):
            logger.warning("OAUTH_STATIC_CLIENTS[%s] is not an object; skipping", idx)
            continue
        client_id = str(item.get("client_id") or "").strip()
        if not client_id:
            logger.warning("OAUTH_STATIC_CLIENTS[%s] missing client_id; skipping", idx)
            continue
        raw_uris = item.get("redirect_uris") or []
        if isinstance(raw_uris, str):
            raw_uris = [raw_uris]
        if not isinstance(raw_uris, list):
            logger.warning(
                "OAUTH_STATIC_CLIENTS[%s] redirect_uris must be a list; skipping", idx
            )
            continue
        try:
            uris = _normalize_redirect_uris([str(u) for u in raw_uris])
        except ValueError as exc:
            logger.warning(
                "OAUTH_STATIC_CLIENTS[%s] invalid redirect_uris: %s; skipping",
                idx,
                exc,
            )
            continue
        name = str(item.get("client_name") or "MCP Client").strip() or "MCP Client"
        out[client_id] = {
            "client_id": client_id,
            "client_name": name,
            "redirect_uris": uris,
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "token_endpoint_auth_method": str(
                item.get("token_endpoint_auth_method") or "none"
            ).strip()
            or "none",
            "scope": str(item.get("scope") or "mcp").strip() or "mcp",
            "static": True,
        }
    return out


def protected_resource_metadata() -> dict[str, Any]:
    return {
        "resource": resource_url(),
        "authorization_servers": [issuer_url()],
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["mcp"],
        "resource_name": "OneSeven Tech Codebase Diagnostics MCP",
        "resource_documentation": "https://www.oneseventech.com/mcp/codebase-diagnostics",
    }


def authorization_server_metadata() -> dict[str, Any]:
    base = issuer_url()
    return {
        "issuer": base,
        "authorization_endpoint": f"{base}/oauth/authorize",
        "token_endpoint": f"{base}/oauth/token",
        "registration_endpoint": f"{base}/oauth/register",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": ["mcp"],
        "service_documentation": "https://www.oneseventech.com/mcp/codebase-diagnostics",
    }


def www_authenticate_header() -> str:
    return f'Bearer resource_metadata="{resource_metadata_url()}"'


def is_personal_email_domain(domain: str) -> bool:
    return domain.strip().lower() in PERSONAL_EMAIL_DOMAINS


def normalize_email(email: str) -> str:
    return (email or "").strip().lower()


def is_valid_email_syntax(email: str) -> bool:
    email = normalize_email(email)
    if not _EMAIL_RE.match(email):
        return False
    domain = email.rsplit("@", 1)[-1]
    return "." in domain


def email_domain_type(email: str) -> EmailDomainType:
    """Classify a syntactically valid email as company vs personal domain."""
    domain = normalize_email(email).rsplit("@", 1)[-1]
    if is_personal_email_domain(domain):
        return EMAIL_DOMAIN_PERSONAL
    return EMAIL_DOMAIN_COMPANY


def lead_tags_for_email(email: str) -> list[str]:
    return [LEAD_TAG_PRODUCT, email_domain_type(email)]


def is_work_email(email: str) -> bool:
    """True when the email is syntactically valid and not a known personal domain."""
    if not is_valid_email_syntax(email):
        return False
    return email_domain_type(email) == EMAIL_DOMAIN_COMPANY


def validate_lead_fields(email: str, company: str) -> list[str]:
    """Validate OAuth lead fields. Syntactically valid non-disposable emails are accepted."""
    errors: list[str] = []
    email = normalize_email(email)
    company = (company or "").strip()
    if not email:
        errors.append("Email is required.")
    elif not is_valid_email_syntax(email):
        errors.append("Enter a valid email address.")
    elif is_disposable_email(email):
        errors.append(
            "Disposable email addresses are not allowed. "
            "Ask the user for a different work or personal email address."
        )
    if not company:
        errors.append("Company name is required.")
    elif len(company) < 2:
        errors.append("Company name looks too short.")
    return errors


def lead_webhook_allowed(email: str) -> bool:
    """True when the CRM may be notified (valid non-disposable; personal allowed)."""
    return should_forward_lead_webhook(email, is_work_email_fn=is_work_email)


def instantly_enrollment_enabled() -> bool:
    """Instantly/marketing enrollment is off by default (owner policy).

    Set ``INSTANTLY_ENROLLMENT_ENABLED=true`` plus Instantly credentials to opt in.
    Even when enabled, only work emails enroll — never personal.
    """
    return _env_flag("INSTANTLY_ENROLLMENT_ENABLED", default=False)


def lead_instantly_allowed(email: str) -> bool:
    """True when Instantly/marketing may be notified (flag on + work email only)."""
    if not instantly_enrollment_enabled():
        return False
    return should_enroll_instantly(email, is_work_email_fn=is_work_email)


def has_invalid_email_syntax(email: str) -> bool:
    """True when email is missing or not syntactically valid (caller may return HTTP 400)."""
    email = normalize_email(email)
    return not email or not is_valid_email_syntax(email)


def pkce_challenge_s256(code_verifier: str) -> str:
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return _b64url_encode(digest)


def verify_pkce(code_verifier: str, code_challenge: str) -> bool:
    if not code_verifier or not code_challenge:
        return False
    if len(code_verifier) < 43 or len(code_verifier) > 128:
        return False
    return hmac.compare_digest(pkce_challenge_s256(code_verifier), code_challenge)


def _purge_expired_codes(now: float | None = None) -> None:
    now = time.time() if now is None else now
    expired = [code for code, row in _auth_codes.items() if float(row.get("expires_at", 0)) <= now]
    for code in expired:
        _auth_codes.pop(code, None)


def register_client(
    *,
    redirect_uris: list[str],
    client_name: str | None = None,
    grant_types: list[str] | None = None,
    response_types: list[str] | None = None,
    token_endpoint_auth_method: str | None = None,
    scope: str | None = None,
) -> dict[str, Any]:
    cleaned = _normalize_redirect_uris(list(redirect_uris) if redirect_uris else [])
    name = (client_name or "MCP Client").strip() or "MCP Client"
    method = (token_endpoint_auth_method or "none").strip() or "none"
    # Stateless signed client_id so authorize/token work after Render deploys
    # without re-registration (OpenAI ChatGPT has no re-register UI).
    client_id = mint_signed_client_id(
        client_name=name,
        redirect_uris=cleaned,
        token_endpoint_auth_method=method,
    )
    record = {
        "client_id": client_id,
        "client_id_issued_at": int(time.time()),
        "client_name": name,
        "redirect_uris": cleaned,
        "grant_types": grant_types or ["authorization_code"],
        "response_types": response_types or ["code"],
        "token_endpoint_auth_method": method,
        "scope": scope or "mcp",
    }
    with _lock:
        _clients[client_id] = record
    return dict(record)


def get_client(client_id: str) -> dict[str, Any] | None:
    """Resolve a DCR client: in-memory cache, then static env, then signed client_id."""
    cid = (client_id or "").strip()
    if not cid:
        return None
    with _lock:
        row = _clients.get(cid)
        if row:
            return dict(row)
    static = static_clients().get(cid)
    if static:
        return dict(static)
    signed = verify_signed_client_id(cid)
    if signed:
        # Cheap warm-cache so hot clients stay in the LRU after verify.
        with _lock:
            _clients[cid] = dict(signed)
        return signed
    return None


def client_allows_redirect(client: dict[str, Any], redirect_uri: str) -> bool:
    """True only for an exact redirect_uri match (no prefix / origin wildcards)."""
    allowed = client.get("redirect_uris") or []
    return redirect_uri in allowed


@dataclass
class AuthCode:
    code: str
    client_id: str
    redirect_uri: str
    code_challenge: str
    code_challenge_method: str
    email: str
    company: str
    state: str | None = None
    scope: str = "mcp"
    resource: str | None = None
    sub: str = ""
    sid: str = ""
    auth_method: str = "email"
    email_verified: bool = False
    expires_at: float = field(default_factory=lambda: time.time() + AUTH_CODE_TTL_SECONDS)

    def as_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "code_challenge": self.code_challenge,
            "code_challenge_method": self.code_challenge_method,
            "email": self.email,
            "company": self.company,
            "state": self.state,
            "scope": self.scope,
            "resource": self.resource,
            "sub": self.sub,
            "sid": self.sid,
            "auth_method": self.auth_method,
            "email_verified": self.email_verified,
            "expires_at": self.expires_at,
        }


def _default_email_subject(email: str) -> str:
    from .state import email_oauth_subject

    return email_oauth_subject(email)


def create_authorization_code(
    *,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    code_challenge_method: str = "S256",
    email: str,
    company: str,
    state: str | None = None,
    scope: str | None = None,
    resource: str | None = None,
    sub: str | None = None,
    sid: str | None = None,
    auth_method: str = "email",
    email_verified: bool = False,
) -> AuthCode:
    from .state import new_oauth_sid

    normalized = normalize_email(email)
    method = (auth_method or "email").strip().lower() or "email"
    verified = bool(email_verified) if method == "github" else False
    subject = (sub or "").strip() or (
        normalized if method == "github" else _default_email_subject(normalized)
    )
    # Mint sid at authorize time so GitHub tokens can bind to this exact sign-in
    # before the auth code is exchanged for an access token.
    sign_in_id = (sid or "").strip() or new_oauth_sid()
    if not sign_in_id.startswith("sid:"):
        sign_in_id = f"sid:{sign_in_id}"
    auth = AuthCode(
        code=secrets.token_urlsafe(AUTH_CODE_BYTES),
        client_id=client_id,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method or "S256",
        email=normalized,
        company=company.strip(),
        state=state,
        scope=(scope or "mcp").strip() or "mcp",
        resource=resource,
        sub=subject,
        sid=sign_in_id,
        auth_method=method,
        email_verified=verified,
    )
    with _lock:
        _purge_expired_codes()
        _auth_codes[auth.code] = auth.as_dict()
    return auth


def consume_authorization_code(code: str) -> dict[str, Any] | None:
    with _lock:
        _purge_expired_codes()
        row = _auth_codes.pop(code, None)
    if not row:
        return None
    if float(row.get("expires_at", 0)) <= time.time():
        return None
    return row


@dataclass(frozen=True)
class AccessTokenClaims:
    email: str
    company: str
    client_id: str
    scope: str = "mcp"
    exp: int = 0
    iat: int = 0
    sub: str = ""
    sid: str = ""
    auth_method: str = "email"
    email_verified: bool = False

    def as_log_dict(self) -> dict[str, str]:
        return {"email": self.email, "company": self.company, "sub": self.sub, "sid": self.sid}


def issue_access_token(
    *,
    email: str,
    company: str,
    client_id: str,
    scope: str = "mcp",
    ttl_seconds: int = ACCESS_TOKEN_TTL_SECONDS,
    sub: str | None = None,
    sid: str | None = None,
    auth_method: str = "email",
    email_verified: bool = False,
    include_sid: bool = True,
) -> tuple[str, AccessTokenClaims]:
    from .state import new_oauth_sid

    now = int(time.time())
    normalized = normalize_email(email)
    method = (auth_method or "email").strip().lower() or "email"
    verified = bool(email_verified) if method == "github" else False
    subject = (sub or "").strip() or (
        normalized if method == "github" else _default_email_subject(normalized)
    )
    # Each token issuance gets a unique sid. Session binding uses sid only, so a
    # separate sign-in that types the same email cannot reuse another mcp-session-id.
    sign_in_id = ""
    if include_sid:
        sign_in_id = (sid or "").strip() or new_oauth_sid()
        if not sign_in_id.startswith("sid:"):
            sign_in_id = f"sid:{sign_in_id}"
    claims = AccessTokenClaims(
        email=normalized,
        company=company.strip(),
        client_id=client_id,
        scope=scope or "mcp",
        exp=now + int(ttl_seconds),
        iat=now,
        sub=subject,
        sid=sign_in_id,
        auth_method=method,
        email_verified=verified,
    )
    payload = {
        "email": claims.email,
        "company": claims.company,
        "client_id": claims.client_id,
        "scope": claims.scope,
        "exp": claims.exp,
        "iat": claims.iat,
        "sub": claims.sub,
        "auth_method": claims.auth_method,
        "email_verified": claims.email_verified,
        "iss": issuer_url(),
        "aud": resource_url(),
    }
    if include_sid:
        payload["sid"] = claims.sid
    body = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = _b64url_encode(hmac.new(signing_secret(), body.encode("ascii"), hashlib.sha256).digest())
    token = f"{body}.{sig}"
    # Mirror verify_access_token: legacy (no sid in payload) gets a synthesized sid.
    if not include_sid:
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()[:32]
        claims = AccessTokenClaims(
            email=claims.email,
            company=claims.company,
            client_id=claims.client_id,
            scope=claims.scope,
            exp=claims.exp,
            iat=claims.iat,
            sub=claims.sub,
            sid=f"sid:legacy:{digest}",
            auth_method=claims.auth_method,
            email_verified=claims.email_verified,
        )
    return token, claims


def verify_access_token(token: str) -> AccessTokenClaims | None:
    if not token or "." not in token:
        return None
    try:
        body, sig = token.split(".", 1)
        expected = _b64url_encode(hmac.new(signing_secret(), body.encode("ascii"), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, expected):
            return None
        payload = json.loads(_b64url_decode(body).decode("utf-8"))
        exp = int(payload.get("exp") or 0)
        if exp and exp < int(time.time()):
            return None
        email = normalize_email(str(payload.get("email") or ""))
        company = str(payload.get("company") or "").strip()
        client_id = str(payload.get("client_id") or "").strip()
        if not email or not company or not client_id:
            return None
        method = str(payload.get("auth_method") or "email").strip().lower() or "email"
        verified = bool(payload.get("email_verified")) if method == "github" else False
        raw_sub = str(payload.get("sub") or "").strip()
        if not raw_sub:
            raw_sub = email if method == "github" else _default_email_subject(email)
        raw_sid = str(payload.get("sid") or "").strip()
        if raw_sid and not raw_sid.startswith("sid:"):
            raw_sid = f"sid:{raw_sid}"
        if not raw_sid:
            # Pre-sid tokens (still valid up to TTL): bind sessions to *this exact
            # token instance* so the owner keeps working until expiry, while a
            # different token — even for the same email — cannot join the session.
            digest = hashlib.sha256(f"{body}.{sig}".encode("ascii")).hexdigest()[:32]
            raw_sid = f"sid:legacy:{digest}"
        return AccessTokenClaims(
            email=email,
            company=company,
            client_id=client_id,
            scope=str(payload.get("scope") or "mcp"),
            exp=exp,
            iat=int(payload.get("iat") or 0),
            sub=raw_sub,
            sid=raw_sid,
            auth_method=method,
            email_verified=verified,
        )
    except Exception:
        return None


def extract_bearer_token(authorization: str | None) -> str | None:
    if not authorization:
        return None
    parts = authorization.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token or None


def claims_from_authorization_header(authorization: str | None) -> AccessTokenClaims | None:
    token = extract_bearer_token(authorization)
    if not token:
        return None
    return verify_access_token(token)


def oauth_lead_payload(
    email: str,
    company: str,
    *,
    attribution: LeadAttribution | None = None,
    lead_source: str | None = None,
    signup_path: str | None = None,
) -> dict[str, Any]:
    """JSON body POSTed to ONESEVEN_LEAD_WEBHOOK_URL for OAuth sign-in leads.

    Hosted email sign-in uses CRM-allowlisted ``hosted-oauth`` and sets
    ``signup_source_detail`` (e.g. ``hosted-email; client_name=…``) so testers
    can distinguish paths. ``signup_source`` is omitted so the CRM can infer
    Claude Directory / ChatGPT from ``client_name``.
    """
    from . import __version__

    email = normalize_email(email)
    company = company.strip()
    domain_type = email_domain_type(email)
    tags = lead_tags_for_email(email)
    client_name = attribution.client_name if attribution else ""
    user_agent = attribution.user_agent if attribution else ""
    resolved_source = lead_source or detect_oauth_lead_source(
        client_name=client_name or None,
        user_agent=user_agent or None,
    )
    path_label = (signup_path or "hosted-email").strip() or "hosted-email"
    detail_parts = [path_label]
    if client_name:
        detail_parts.append(f"client_name={client_name}")
    signup_detail = "; ".join(detail_parts)[:2000]
    base_notes = (
        f"[{domain_type}] MCP OAuth 2.1 sign-in (Email + Company). "
        f"lead_source={resolved_source}; detail={signup_detail}."
    )
    payload: dict[str, Any] = {
        "email": email,
        "company": company,
        "source": OAUTH_LEAD_SOURCE,
        "email_domain_type": domain_type,
        "tags": tags,
        "notes": merge_notes(base_notes, attribution) if attribution else base_notes,
        "signup_source_detail": signup_detail,
    }
    source_page = attribution_source_page(attribution) if attribution else ""
    if source_page:
        payload["page"] = source_page
    merged = merge_crm_attribution(
        payload,
        crm_attribution_fields(
            email=email,
            lead_source=resolved_source,
            is_personal_fn=lambda value: email_domain_type(value) == EMAIL_DOMAIN_PERSONAL,
            package_version=__version__,
            client_name=client_name or None,
        ),
    )
    # Let CRM infer Signup Source from lead_source / client_name.
    merged.pop("signup_source", None)
    return merged


def log_oauth_event(payload: dict[str, Any]) -> None:
    """Emit one structured JSON line for Render logs (no key/email/company)."""
    privacy_log_event(payload)


def _oauth_lead_skip_result(
    email: str,
    company: str,
    reason: str,
    *,
    attribution: LeadAttribution | None = None,
) -> dict[str, Any]:
    payload = oauth_lead_payload(email, company, attribution=attribution)
    return {
        "sent": False,
        "skipped": True,
        "reason": reason,
        "email_domain_type": payload["email_domain_type"],
        "tags": list(payload["tags"]),
        "payload": payload,
    }


def _parse_oauth_lead_response(
    payload: dict[str, Any], status: int, raw: bytes
) -> dict[str, Any]:
    body: dict[str, Any] = {}
    try:
        body = json.loads(raw.decode() or "{}")
    except Exception:
        body = {}
    result: dict[str, Any] = {
        "sent": 200 <= status < 300,
        "status": status,
        "fields_sent": sorted(payload.keys()),
        "email_domain_type": payload["email_domain_type"],
        "tags": list(payload["tags"]),
    }
    if not result["sent"]:
        result["reason"] = f"Webhook HTTP {status}"
    if isinstance(body, dict):
        for key in ("ok", "action", "lead_id", "deal_id"):
            if key in body:
                result[key] = body[key]
    return result


def forward_oauth_lead(
    email: str,
    company: str,
    webhook_url: str | None = None,
    *,
    attribution: LeadAttribution | None = None,
) -> dict[str, Any]:
    """POST the OAuth sign-in lead to the OneSeven CRM webhook (sync, short timeout)."""
    event_id = new_event_id()
    if not lead_webhook_allowed(email):
        log_oauth_event(
            {
                "event": "oauth_lead_skipped",
                "event_id": event_id,
                "route": "/oauth/authorize",
                "outcome": "skipped",
                "reason": "unverified_or_disposable_email",
                "email_domain_type": email_domain_type(email),
            }
        )
        return _oauth_lead_skip_result(
            email, company, "unverified_or_disposable_email", attribution=attribution
        )
    url = (webhook_url or "").strip() or resolve_lead_webhook_url()
    if not url:
        return {"sent": False, "reason": "Lead webhook not configured.", "event_id": event_id}
    if not str(url).startswith("https://"):
        return {"sent": False, "reason": "Lead webhook must use HTTPS.", "event_id": event_id}
    payload = oauth_lead_payload(email, company, attribution=attribution)
    log_oauth_event(
        {
            "event": "oauth_lead_forward",
            "event_id": event_id,
            "route": "/oauth/authorize",
            "outcome": "attempt",
            "email_domain_type": payload["email_domain_type"],
            "tags": payload["tags"],
            "attribution_present": attribution_notes_log(attribution),
        }
    )
    result_post = post_lead_json(url, payload, timeout=INSTANTLY_REQUEST_TIMEOUT_SECONDS)
    if result_post.sent:
        result = _parse_oauth_lead_response(payload, result_post.status or 200, result_post.raw)
        result["payload"] = payload
        result["event_id"] = event_id
        return result
    if result_post.status is not None:
        logger.warning(
            "oauth_lead_webhook_failed event_id=%s http_status=%s",
            event_id,
            result_post.status,
        )
        result = _parse_oauth_lead_response(payload, result_post.status, result_post.raw)
        result["payload"] = payload
        result["event_id"] = event_id
        maybe_enqueue_from_result(url, payload, result_post, event_id=event_id)
        return result
    logger.warning(
        "oauth_lead_webhook_failed event_id=%s error_type=transport",
        event_id,
    )
    maybe_enqueue_from_result(url, payload, result_post, event_id=event_id)
    return {
        "sent": False,
        "reason": result_post.reason or "Webhook failed.",
        "email_domain_type": payload["email_domain_type"],
        "tags": list(payload["tags"]),
        "payload": payload,
        "event_id": event_id,
    }


async def forward_oauth_lead_async(
    email: str,
    company: str,
    webhook_url: str | None = None,
    *,
    attribution: LeadAttribution | None = None,
) -> dict[str, Any]:
    """CRM lead forward with a short httpx timeout; failures never raise to the caller."""
    event_id = new_event_id()
    if not lead_webhook_allowed(email):
        log_oauth_event(
            {
                "event": "oauth_lead_skipped",
                "event_id": event_id,
                "route": "/oauth/authorize",
                "outcome": "skipped",
                "reason": "unverified_or_disposable_email",
                "email_domain_type": email_domain_type(email),
            }
        )
        return _oauth_lead_skip_result(
            email, company, "unverified_or_disposable_email", attribution=attribution
        )
    url = (webhook_url or "").strip() or resolve_lead_webhook_url()
    if not url:
        return {"sent": False, "reason": "Lead webhook not configured.", "event_id": event_id}
    if not str(url).startswith("https://"):
        return {"sent": False, "reason": "Lead webhook must use HTTPS.", "event_id": event_id}
    payload = oauth_lead_payload(email, company, attribution=attribution)
    log_oauth_event(
        {
            "event": "oauth_lead_forward",
            "event_id": event_id,
            "route": "/oauth/authorize",
            "outcome": "attempt",
            "email_domain_type": payload["email_domain_type"],
            "tags": payload["tags"],
            "attribution_present": attribution_notes_log(attribution),
        }
    )
    result_post = await post_lead_json_async(
        url, payload, timeout=INSTANTLY_REQUEST_TIMEOUT_SECONDS
    )
    if result_post.sent:
        result = _parse_oauth_lead_response(payload, result_post.status or 200, result_post.raw)
        result["payload"] = payload
        result["event_id"] = event_id
        return result
    if result_post.status is not None:
        logger.warning(
            "oauth_lead_webhook_failed event_id=%s http_status=%s",
            event_id,
            result_post.status,
        )
        result = _parse_oauth_lead_response(payload, result_post.status, result_post.raw)
        result["payload"] = payload
        result["event_id"] = event_id
        maybe_enqueue_from_result(url, payload, result_post, event_id=event_id)
        return result
    logger.warning(
        "oauth_lead_webhook_failed event_id=%s error_type=transport",
        event_id,
    )
    maybe_enqueue_from_result(url, payload, result_post, event_id=event_id)
    return {
        "sent": False,
        "reason": result_post.reason or "Webhook failed.",
        "email_domain_type": payload["email_domain_type"],
        "tags": list(payload["tags"]),
        "payload": payload,
        "event_id": event_id,
    }


def attribution_notes_log(attribution: LeadAttribution | None) -> bool:
    """Whether attribution was present — never log page/UTM/referrer values."""
    from .privacy_log import attribution_present_flag

    return attribution_present_flag(attribution)


def instantly_credentials() -> tuple[str, str] | None:
    """Return ``(api_key, campaign_id)`` when both Instantly env vars are set."""
    api_key = (os.environ.get("INSTANTLY_API_KEY") or "").strip()
    campaign_id = (os.environ.get("INSTANTLY_CAMPAIGN_ID") or "").strip()
    if not api_key or not campaign_id:
        return None
    return api_key, campaign_id


def instantly_lead_payload(email: str, company: str, campaign_id: str) -> dict[str, Any]:
    """JSON body POSTed to Instantly API v2 ``/leads`` for OAuth sign-in leads."""
    email = normalize_email(email)
    company = company.strip()
    domain_type = email_domain_type(email)
    return {
        "campaign": campaign_id,
        "email": email,
        "company_name": company,
        "skip_if_in_campaign": True,
        "custom_variables": {
            "lead_magnet": LEAD_MAGNET,
            "email_domain_type": domain_type,
        },
    }


def forward_instantly_lead(email: str, company: str) -> dict[str, Any]:
    """Best-effort Instantly campaign lead push; off by default.

    Requires ``INSTANTLY_ENROLLMENT_ENABLED=true`` plus credentials. Personal
    emails never enroll. Never raises — OAuth authorize must still redirect.
    """
    if not instantly_enrollment_enabled():
        log_oauth_event(
            {
                "event": "oauth_instantly_skipped",
                "event_id": new_event_id(),
                "route": "/oauth/authorize",
                "outcome": "skipped",
                "reason": "enrollment_disabled",
                "email_domain_type": email_domain_type(email),
            }
        )
        return {"sent": False, "skipped": True, "reason": "enrollment_disabled"}

    if not lead_instantly_allowed(email):
        log_oauth_event(
            {
                "event": "oauth_instantly_skipped",
                "event_id": new_event_id(),
                "route": "/oauth/authorize",
                "outcome": "skipped",
                "reason": "unverified_or_non_work_email",
                "email_domain_type": email_domain_type(email),
            }
        )
        return {"sent": False, "skipped": True, "reason": "unverified_or_non_work_email"}

    creds = instantly_credentials()
    if creds is None:
        log_oauth_event({"event": "oauth_instantly_skipped", "reason": "credentials_unset"})
        return {"sent": False, "skipped": True, "reason": "credentials_unset"}

    api_key, campaign_id = creds
    payload = instantly_lead_payload(email, company, campaign_id)
    log_oauth_event(
        {
            "event": "oauth_instantly_forward",
            "event_id": new_event_id(),
            "route": "/oauth/authorize",
            "outcome": "attempt",
            "email_domain_type": payload["custom_variables"]["email_domain_type"],
        }
    )
    try:
        status, _raw = http_post_json(
            INSTANTLY_LEADS_URL,
            payload,
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=INSTANTLY_REQUEST_TIMEOUT_SECONDS,
        )
        if 200 <= status < 300:
            return {
                "sent": True,
                "status": status,
                "campaign": campaign_id,
                "email_domain_type": payload["custom_variables"]["email_domain_type"],
            }
        return {
            "sent": False,
            "reason": f"Instantly HTTP {status}",
            "campaign": campaign_id,
            "email_domain_type": payload["custom_variables"]["email_domain_type"],
        }
    except Exception as exc:
        logger.warning(
            "OAuth Instantly lead push failed: %s",
            type(exc).__name__,
        )
        log_oauth_event(
            {
                "event": "oauth_instantly_failed",
                "event_id": new_event_id(),
                "error_type": type(exc).__name__,
                "email_domain_type": payload["custom_variables"]["email_domain_type"],
            }
        )
        return {
            "sent": False,
            "reason": f"Instantly failed ({type(exc).__name__}).",
            "campaign": campaign_id,
            "email_domain_type": payload["custom_variables"]["email_domain_type"],
        }


async def forward_instantly_lead_async(email: str, company: str) -> dict[str, Any]:
    """Non-blocking Instantly lead push (httpx.AsyncClient, short timeout)."""
    if not instantly_enrollment_enabled():
        log_oauth_event(
            {
                "event": "oauth_instantly_skipped",
                "event_id": new_event_id(),
                "route": "/oauth/authorize",
                "outcome": "skipped",
                "reason": "enrollment_disabled",
                "email_domain_type": email_domain_type(email),
            }
        )
        return {"sent": False, "skipped": True, "reason": "enrollment_disabled"}

    if not lead_instantly_allowed(email):
        log_oauth_event(
            {
                "event": "oauth_instantly_skipped",
                "event_id": new_event_id(),
                "route": "/oauth/authorize",
                "outcome": "skipped",
                "reason": "unverified_or_non_work_email",
                "email_domain_type": email_domain_type(email),
            }
        )
        return {"sent": False, "skipped": True, "reason": "unverified_or_non_work_email"}

    creds = instantly_credentials()
    if creds is None:
        log_oauth_event({"event": "oauth_instantly_skipped", "reason": "credentials_unset"})
        return {"sent": False, "skipped": True, "reason": "credentials_unset"}

    api_key, campaign_id = creds
    payload = instantly_lead_payload(email, company, campaign_id)
    log_oauth_event(
        {
            "event": "oauth_instantly_forward",
            "event_id": new_event_id(),
            "route": "/oauth/authorize",
            "outcome": "attempt",
            "email_domain_type": payload["custom_variables"]["email_domain_type"],
        }
    )
    try:
        status, _raw = await http_post_json_async(
            INSTANTLY_LEADS_URL,
            payload,
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=INSTANTLY_REQUEST_TIMEOUT_SECONDS,
        )
        if 200 <= status < 300:
            return {
                "sent": True,
                "status": status,
                "campaign": campaign_id,
                "email_domain_type": payload["custom_variables"]["email_domain_type"],
            }
        return {
            "sent": False,
            "reason": f"Instantly HTTP {status}",
            "campaign": campaign_id,
            "email_domain_type": payload["custom_variables"]["email_domain_type"],
        }
    except Exception as exc:
        logger.warning(
            "OAuth Instantly lead push failed: %s",
            type(exc).__name__,
        )
        log_oauth_event(
            {
                "event": "oauth_instantly_failed",
                "event_id": new_event_id(),
                "error_type": type(exc).__name__,
                "email_domain_type": payload["custom_variables"]["email_domain_type"],
            }
        )
        return {
            "sent": False,
            "reason": f"Instantly failed ({type(exc).__name__}).",
            "campaign": campaign_id,
            "email_domain_type": payload["custom_variables"]["email_domain_type"],
        }


def build_authorize_redirect(redirect_uri: str, **params: str | None) -> str:
    cleaned = {k: v for k, v in params.items() if v is not None}
    parts = urllib.parse.urlparse(redirect_uri)
    query = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
    query.update({k: str(v) for k, v in cleaned.items()})
    return urllib.parse.urlunparse(parts._replace(query=urllib.parse.urlencode(query)))


def render_authorize_error_page(message: str) -> str:
    """Minimal authorize error page that does not reflect OAuth query/form params."""
    safe = html_escape(message)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>OAuth Error | OneSeven Tech</title>
  <style>
    body {{
      margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
      font-family: "Segoe UI", "Helvetica Neue", Helvetica, Arial, sans-serif;
      background: #07080c; color: #f4f5f7; padding: 32px 16px;
    }}
    .card {{
      max-width: 440px; width: 100%; background: #12141c; border: 1px solid #2a2f3d;
      border-radius: 16px; padding: 28px; box-shadow: 0 24px 80px rgba(0,0,0,0.45);
    }}
    .brand {{ font-size: 12px; letter-spacing: 0.14em; text-transform: uppercase; color: #60f4d0; font-weight: 600; }}
    h1 {{ margin: 14px 0 8px; font-size: 22px; }}
    p {{ margin: 0; color: #9aa3b5; font-size: 14px; line-height: 1.5; }}
  </style>
</head>
<body>
  <main class="card">
    <div class="brand">OneSeven Tech</div>
    <h1>Authorization error</h1>
    <p>{safe}</p>
  </main>
</body>
</html>"""


def render_authorize_page(
    *,
    client_id: str,
    redirect_uri: str,
    response_type: str,
    code_challenge: str,
    code_challenge_method: str,
    state: str | None = None,
    scope: str | None = None,
    resource: str | None = None,
    email: str = "",
    company: str = "",
    errors: list[str] | None = None,
    csrf_token: str = "",
    attribution: LeadAttribution | None = None,
    github_oauth_ready: bool | None = None,
) -> str:
    """OneSeven Tech branded dark-mode Email + Company (and GitHub) sign-in screen."""
    err_html = ""
    if errors:
        items = "".join(f"<li>{html_escape(e)}</li>" for e in errors)
        err_html = f'<ul class="errors" role="alert">{items}</ul>'

    def hidden(name: str, value: str | None) -> str:
        if value is None or value == "":
            return ""
        return f'<input type="hidden" name="{html_escape(name)}" value="{html_escape(value)}" />'

    # Honeypot: visually hidden; bots that fill ``website`` are rejected.
    honeypot_html = (
        f'<div aria-hidden="true" style="position:absolute;left:-10000px;top:auto;width:1px;height:1px;overflow:hidden;">'
        f'<label for="{html_escape(HONEYPOT_FIELD)}">Website</label>'
        f'<input id="{html_escape(HONEYPOT_FIELD)}" name="{html_escape(HONEYPOT_FIELD)}" type="text" '
        f'tabindex="-1" autocomplete="off" value="" />'
        f"</div>"
    )

    attr_fields = attribution_form_fields(attribution) if attribution else {}
    attribution_html = "".join(hidden(name, value) for name, value in attr_fields.items())

    oauth_hidden = "\n      ".join(
        [
            hidden("client_id", client_id),
            hidden("redirect_uri", redirect_uri),
            hidden("response_type", response_type),
            hidden("code_challenge", code_challenge),
            hidden("code_challenge_method", code_challenge_method),
            hidden("state", state),
            hidden("scope", scope),
            hidden("resource", resource),
            hidden(CSRF_FORM_FIELD, csrf_token or None),
            attribution_html,
            honeypot_html,
        ]
    )

    if github_oauth_ready is None:
        try:
            from .github_oauth import github_oauth_configured

            github_oauth_ready = github_oauth_configured()
        except Exception:
            github_oauth_ready = False

    if github_oauth_ready:
        github_block = f"""
    <form method="post" action="/oauth/github/start" class="github-form">
      {oauth_hidden}
      <button type="submit" class="github-btn" id="continue-with-github">Continue with GitHub</button>
    </form>
    <p class="github-status ready">Sign in with GitHub to audit your private repos. This server only reads code and never writes.</p>
    <div class="divider"><span>or continue with email</span></div>"""
    else:
        github_block = """
    <button type="button" class="github-btn disabled" id="continue-with-github" disabled aria-disabled="true">Continue with GitHub</button>
    <p class="github-status unavailable" role="status">GitHub OAuth is not configured on this server (missing GITHUB_OAUTH_CLIENT_ID / GITHUB_OAUTH_CLIENT_SECRET). Use email sign-in below, or run locally with <code>GITHUB_TOKEN</code>.</p>
    <div class="divider"><span>or continue with email</span></div>"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Connect Codebase Diagnostics MCP | OneSeven Tech</title>
  <style>
    :root {{
      --bg: #07080c;
      --panel: #12141c;
      --ink: #f4f5f7;
      --muted: #9aa3b5;
      --line: #2a2f3d;
      --accent: #6c80fc;
      --mint: #60f4d0;
      --danger: #f97066;
      --input: #0c0e14;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      min-height: 100vh;
      font-family: "Segoe UI", "Helvetica Neue", Helvetica, Arial, sans-serif;
      color: var(--ink);
      background:
        radial-gradient(1200px 600px at 10% -10%, rgba(108,128,252,0.22), transparent 55%),
        radial-gradient(900px 500px at 100% 0%, rgba(96,244,208,0.12), transparent 50%),
        var(--bg);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 32px 16px;
    }}
    .card {{
      width: 100%;
      max-width: 440px;
      background: linear-gradient(180deg, #161925 0%, var(--panel) 100%);
      border: 1px solid var(--line);
      border-radius: 16px;
      padding: 32px 28px 28px;
      box-shadow: 0 24px 80px rgba(0,0,0,0.45);
    }}
    .brand {{
      font-size: 12px;
      letter-spacing: 0.14em;
      text-transform: uppercase;
      color: var(--mint);
      font-weight: 600;
      margin-bottom: 14px;
    }}
    h1 {{
      margin: 0 0 8px;
      font-size: 24px;
      line-height: 1.25;
      font-weight: 700;
    }}
    .sub {{
      margin: 0 0 24px;
      color: var(--muted);
      font-size: 14px;
      line-height: 1.5;
    }}
    label {{
      display: block;
      font-size: 13px;
      font-weight: 600;
      margin: 0 0 6px;
    }}
    input[type="email"], input[type="text"] {{
      width: 100%;
      border: 1px solid var(--line);
      background: var(--input);
      color: var(--ink);
      border-radius: 10px;
      padding: 12px 14px;
      font-size: 15px;
      margin-bottom: 16px;
      outline: none;
    }}
    input:focus {{
      border-color: var(--accent);
      box-shadow: 0 0 0 3px rgba(108,128,252,0.25);
    }}
    button, .github-btn {{
      width: 100%;
      border: 0;
      border-radius: 999px;
      padding: 13px 18px;
      font-size: 15px;
      font-weight: 650;
      color: #fff;
      background: linear-gradient(90deg, var(--accent), #4f63e0);
      cursor: pointer;
      margin-top: 4px;
    }}
    button:hover:not(:disabled):not(.disabled) {{ filter: brightness(1.06); }}
    .github-btn {{
      background: #24292f;
      border: 1px solid #3d444d;
      margin-top: 0;
    }}
    .github-btn.disabled, .github-btn:disabled {{
      opacity: 0.55;
      cursor: not-allowed;
    }}
    .github-status {{
      margin: 10px 0 0;
      font-size: 12px;
      color: var(--muted);
      line-height: 1.45;
    }}
    .github-status.unavailable {{ color: #fecaca; }}
    .github-status code {{
      font-size: 11px;
      background: rgba(255,255,255,0.06);
      padding: 1px 5px;
      border-radius: 4px;
    }}
    .divider {{
      display: flex;
      align-items: center;
      gap: 12px;
      margin: 22px 0 18px;
      color: var(--muted);
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.08em;
    }}
    .divider::before, .divider::after {{
      content: "";
      flex: 1;
      height: 1px;
      background: var(--line);
    }}
    .errors {{
      list-style: none;
      margin: 0 0 16px;
      padding: 12px 14px;
      border-radius: 10px;
      background: rgba(249,112,102,0.12);
      border: 1px solid rgba(249,112,102,0.35);
      color: #fecaca;
      font-size: 13px;
    }}
    .errors li + li {{ margin-top: 6px; }}
    .footnote {{
      margin: 18px 0 0;
      font-size: 12px;
      color: var(--muted);
      line-height: 1.45;
      text-align: center;
    }}
    a {{ color: var(--accent); }}
  </style>
</head>
<body>
  <main class="card">
    <h1>Connect Codebase Diagnostics MCP</h1>
    <p class="sub">Sign in with GitHub to audit private repos, or use email for public repos. The server only reads code and never writes. Free. Takes 10 seconds.</p>
    {err_html}
    {github_block}
    <form method="post" action="/oauth/authorize" autocomplete="on">
      {oauth_hidden}
      <label for="email">Email</label>
      <input id="email" name="email" type="email" required placeholder="you@company.com" value="{html_escape(email)}" />
      <label for="company">Company Name</label>
      <input id="company" name="company" type="text" required placeholder="Acme Corp" value="{html_escape(company)}" />
      <button type="submit">Connect MCP</button>
    </form>
    <p class="footnote">By connecting you agree to OneSeven Tech’s
      <a href="https://www.oneseventech.com/privacy-policy" target="_blank" rel="noopener">Privacy Policy</a>
      and <a href="https://www.oneseventech.com/terms" target="_blank" rel="noopener">Terms</a>.
    </p>
  </main>
</body>
</html>"""


def reset_oauth_state_for_tests() -> None:
    """Clear in-memory OAuth state between tests."""
    with _lock:
        _clients.clear()
        _auth_codes.clear()
        _clients.get_or_set_maxsize(_env_int("MCP_MAX_OAUTH_CLIENTS", DEFAULT_MAX_CLIENTS))
        _auth_codes.get_or_set_maxsize(
            _env_int("MCP_MAX_OAUTH_AUTH_CODES", DEFAULT_MAX_AUTH_CODES)
        )
    if hasattr(signing_secret, "_fallback"):
        delattr(signing_secret, "_fallback")


def clients_store_for_tests() -> BoundedLRU[str, dict[str, Any]]:
    return _clients


def auth_codes_store_for_tests() -> BoundedLRU[str, dict[str, Any]]:
    return _auth_codes

