"""Email-for-key lead capture and per-key MCP usage tracking.

``POST /api/keys`` issues ``ost_…`` keys for the product page lead form.
New responses advertise the plain ``/mcp`` URL and tell users to sign in
(OAuth Email + Company or GitHub). Keys remain in the JSON for API
compatibility and for optional usage attribution via legacy ``?key=`` links
or ``Authorization: Bearer ost_…`` — they are not an access gate under
required OAuth.

Legacy ``/mcp?key=…`` links keep working while ``MCP_ACCEPT_QUERY_KEYS`` is
enabled (default). Set ``MCP_ACCEPT_QUERY_KEYS=false`` later to stop reading
query keys without removing the code path. Tool usage is logged as one JSON
line per event — never with tool arguments.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re
import secrets
import threading
import time
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)

from .attribution import (
    LEAD_SOURCE_WEBSITE_EMAIL_FOR_KEY,
    LeadAttribution,
    attribution_source_page,
    crm_attribution_fields,
    merge_crm_attribution,
    merge_notes,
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
    DEFAULT_MAX_ISSUED_KEYS,
    DEFAULT_MAX_SESSION_TO_KEY,
    WEBHOOK_TIMEOUT_SECONDS,
    BoundedLRU,
    is_disposable_email,
    keys_honeypot_status,
    should_forward_lead_webhook,
    _env_int,
)

# Documented production CRM URL — never used as an implicit send fallback.
DEFAULT_LEAD_WEBHOOK_URL = INTENDED_LEAD_WEBHOOK_URL
LEAD_SOURCE = "Codebase Diagnostics MCP"
LEAD_FORWARD_TIMEOUT_SECONDS = WEBHOOK_TIMEOUT_SECONDS
# Fields allowed on the CRM JSON body — never include tokens, secrets, or keys.
LEAD_PAYLOAD_ALLOWED_KEYS = frozenset(
    {
        "email",
        "company",
        "name",
        "source",
        "page",
        "notes",
        "lead_source",
        "email_type",
        "email_domain_type",
        "idempotency_key",
        "is_internal_test",
        "product",
        "mcp_product",
        "lead_category",
        "package_version",
        "client_name",
        "signup_source",
        "signup_source_detail",
        "tags",
    }
)

# Reject common personal / free-mail domains for work-email lead capture.
PERSONAL_EMAIL_DOMAINS = frozenset({
    "gmail.com",
    "googlemail.com",
    "yahoo.com",
    "yahoo.co.uk",
    "hotmail.com",
    "outlook.com",
    "live.com",
    "msn.com",
    "icloud.com",
    "me.com",
    "mac.com",
    "aol.com",
    "protonmail.com",
    "proton.me",
    "mail.com",
    "gmx.com",
    "yandex.com",
    "qq.com",
})

DEFAULT_CORS_ORIGINS = (
    "https://www.oneseventech.com",
    "https://oneseventech.com",
    "*.framer.app",
)

# Dedicated Codebase Diagnostics default — never the AWS Diagnostics host.
DEFAULT_MCP_URL = "https://codebase-diagnostics-mcp.onrender.com/mcp"
MAX_KEYS_BODY_BYTES = 8_192
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

_lock = threading.RLock()
_issued: BoundedLRU[str, "IssuedKey"] = BoundedLRU(
    _env_int("MCP_MAX_ISSUED_KEYS", DEFAULT_MAX_ISSUED_KEYS)
)
_session_to_key: BoundedLRU[str, str] = BoundedLRU(
    _env_int("MCP_MAX_SESSION_TO_KEY", DEFAULT_MAX_SESSION_TO_KEY)
)
_current_key: ContextVar[str | None] = ContextVar("mcp_api_key", default=None)


@dataclass
class IssuedKey:
    key: str
    email: str
    company: str
    page: str = ""
    qa: bool = False
    created_at: float = field(default_factory=time.time)
    lead_forwarded: bool = False


def mcp_public_url() -> str:
    from .public_url import AWS_DIAGNOSTICS_HOST, public_base_url

    base = public_base_url().rstrip("/")
    # Guard: never advertise the AWS Diagnostics MCP host for this product.
    if AWS_DIAGNOSTICS_HOST in base:
        base = DEFAULT_MCP_URL.rsplit("/mcp", 1)[0]
    return base if base.endswith("/mcp") else f"{base}/mcp"


def cors_origin_patterns() -> list[str]:
    raw = os.environ.get("MCP_KEY_CORS_ORIGINS", "").strip()
    if raw:
        return [p.strip() for p in raw.split(",") if p.strip()]
    return list(DEFAULT_CORS_ORIGINS)


def origin_allowed(origin: str | None) -> bool:
    if not origin:
        return False
    origin = origin.strip().rstrip("/")
    for pattern in cors_origin_patterns():
        pattern = pattern.strip().rstrip("/")
        if pattern.startswith("*."):
            # e.g. *.framer.app → https://anything.framer.app
            suffix = pattern[1:]  # .framer.app
            try:
                from urllib.parse import urlparse

                parsed = urlparse(origin)
                host = (parsed.hostname or "").lower()
                if parsed.scheme != "https":
                    continue
                if host.endswith(suffix) and host != suffix.lstrip("."):
                    return True
            except Exception:
                continue
        elif origin.lower() == pattern.lower():
            return True
    return False


def cors_headers(origin: str | None) -> dict[str, str]:
    if not origin_allowed(origin):
        return {}
    return {
        "Access-Control-Allow-Origin": origin or "",
        "Access-Control-Allow-Methods": "POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Accept, X-CSRF-Token",
        "Access-Control-Max-Age": "86400",
        "Vary": "Origin",
    }


def is_personal_email(email: str) -> bool:
    parts = email.strip().lower().rsplit("@", 1)
    if len(parts) != 2:
        return True
    return parts[1] in PERSONAL_EMAIL_DOMAINS


def email_domain_type_label(email: str) -> str:
    """Company vs personal classification for privacy-safe logs (never the address)."""
    email = (email or "").strip().lower()
    if not email or not EMAIL_RE.match(email):
        return "Invalid"
    if is_disposable_email(email):
        return "Disposable"
    if is_personal_email(email):
        return "Personal Email"
    return "Company Domain"


def is_work_email(email: str) -> bool:
    email = (email or "").strip().lower()
    if not email or not EMAIL_RE.match(email):
        return False
    if is_personal_email(email) or is_disposable_email(email):
        return False
    return True


def validate_signup(email: str | None, company: str | None) -> str | None:
    """Return an error message, or None if valid.

    Personal emails are accepted (forwarded to CRM; Instantly is never used on
    this path). Disposable addresses are rejected.
    """
    email = (email or "").strip()
    company = (company or "").strip()
    if not company:
        return "Company is required."
    if not email or not EMAIL_RE.match(email):
        return "A valid email is required."
    if is_disposable_email(email):
        return "Disposable email addresses are not allowed."
    return None


def _generate_token(email: str, company: str) -> str:
    secret = os.environ.get("MCP_KEY_SECRET", "").strip()
    nonce = secrets.token_urlsafe(18)
    if secret:
        digest = hmac.new(
            secret.encode("utf-8"),
            f"{email.lower()}|{company}|{nonce}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:24]
        return f"{nonce}_{digest}"
    return secrets.token_urlsafe(24)


def issue_key(
    *,
    email: str,
    company: str,
    page: str = "",
    hp: str = "",
    forward: bool = True,
) -> dict[str, Any]:
    """Validate, issue a key, optionally forward the lead, and log the event.

    When ``forward`` is False the key is still issued; the HTTP layer can run
    ``forward_lead_async`` without blocking the event loop on sync urllib.
    """
    hp_status = keys_honeypot_status(hp)
    if hp_status == "reject":
        return {"ok": False, "error": "Rejected.", "status": 400}

    err = validate_signup(email, company)
    if err:
        return {"ok": False, "error": err, "status": 400}

    email = email.strip()
    company = company.strip()
    page = (page or "").strip()
    qa = hp_status == "qa"

    key = f"ost_{_generate_token(email, company)}"
    # Plain connector URL only — never put the key (or email/company) in the URL.
    mcp_url = mcp_public_url()
    claude_instructions = (
        "In Claude.ai, go to Settings -> Connectors -> Add custom connector and paste "
        f"{mcp_url}. When prompted, sign in with your work email and company name, "
        "or Continue with GitHub (private repos). The server only reads code and never writes."
    )

    lead_forwarded = False
    forward_error: str | None = None
    if forward and not qa and should_forward_lead_webhook(email, is_work_email_fn=is_work_email):
        # CRM accepts personal + work; Instantly is not used on this path.
        fwd = forward_lead(email=email, company=company, page=page)
        lead_forwarded = bool(fwd.get("sent"))
        if not lead_forwarded:
            forward_error = fwd.get("reason")

    record = IssuedKey(
        key=key,
        email=email,
        company=company,
        page=page,
        qa=qa,
        lead_forwarded=lead_forwarded,
    )
    with _lock:
        _issued[key] = record

    # Never log the key, email, company, or personalized mcp_url.
    privacy_log_event({
        "event": "mcp_key_issued",
        "event_id": new_event_id(),
        "route": "/api/keys",
        "outcome": "issued",
        "email_domain_type": email_domain_type_label(email),
        "qa": qa,
        "lead_forwarded": lead_forwarded,
        **({"forward_error": forward_error} if forward_error else {}),
    })

    return {
        "ok": True,
        "key": key,
        "mcp_url": mcp_url,
        "claude_instructions": claude_instructions,
        "lead_forwarded": lead_forwarded,
        "qa": qa,
        "status": 200,
    }


def mark_lead_forwarded(key: str, forwarded: bool) -> None:
    with _lock:
        record = _issued.get(key)
        if record is not None:
            record.lead_forwarded = forwarded


def email_key_lead_payload(
    *,
    email: str,
    company: str,
    page: str = "",
    attribution: LeadAttribution | None = None,
) -> dict[str, Any]:
    """JSON body POSTed to ONESEVEN_LEAD_WEBHOOK_URL for email-for-key leads.

    Includes email, company name, and source identifying Codebase Diagnostics.
    Never includes MCP keys, OAuth secrets, or other credentials.
    """
    from . import __version__

    email_n = (email or "").strip().lower()
    payload: dict[str, Any] = {
        "email": email_n,
        "company": company,
        "source": LEAD_SOURCE,
    }
    source_page = page or (attribution_source_page(attribution) if attribution else "")
    if source_page:
        payload["page"] = source_page
    notes = merge_notes("", attribution) if attribution else ""
    if notes:
        payload["notes"] = notes
    client_name = attribution.client_name if attribution else ""
    return merge_crm_attribution(
        payload,
        crm_attribution_fields(
            email=email_n,
            lead_source=LEAD_SOURCE_WEBSITE_EMAIL_FOR_KEY,
            is_personal_fn=is_personal_email,
            package_version=__version__,
            client_name=client_name or None,
        ),
    )


def _log_lead_forward_failure(
    *,
    event_id: str,
    status: int | None = None,
    exc_type: str | None = None,
) -> None:
    """Log CRM forward failures without email, company, or other personal data."""
    if exc_type:
        logger.warning(
            "lead_webhook_failed event_id=%s error_type=%s", event_id, exc_type
        )
    elif status is not None:
        logger.warning(
            "lead_webhook_failed event_id=%s http_status=%s", event_id, status
        )
    else:
        logger.warning("lead_webhook_failed event_id=%s", event_id)


def forward_lead(
    *,
    email: str,
    company: str,
    page: str = "",
    attribution: LeadAttribution | None = None,
) -> dict[str, Any]:
    """POST one email-for-key lead to the CRM (sync, short timeout). Failures never raise."""
    event_id = new_event_id()
    if not should_forward_lead_webhook(email, is_work_email_fn=is_work_email):
        return {"sent": False, "skipped": True, "reason": "unverified_or_disposable_email"}
    url = resolve_lead_webhook_url()
    if url is None:
        return {"sent": False, "reason": "Lead webhook not configured.", "event_id": event_id}
    if not str(url).startswith("https://"):
        return {"sent": False, "reason": "Lead webhook must use HTTPS.", "event_id": event_id}
    payload = email_key_lead_payload(
        email=email, company=company, page=page, attribution=attribution
    )
    result = post_lead_json(url, payload, timeout=LEAD_FORWARD_TIMEOUT_SECONDS)
    if result.sent:
        return {"sent": True, "status": result.status, "payload": payload, "event_id": event_id}
    if result.status is not None:
        _log_lead_forward_failure(event_id=event_id, status=result.status)
    else:
        _log_lead_forward_failure(event_id=event_id, exc_type="transport")
    maybe_enqueue_from_result(url, payload, result, event_id=event_id)
    return {
        "sent": False,
        "reason": result.reason or "Webhook failed.",
        "payload": payload,
        "event_id": event_id,
    }


async def forward_lead_async(
    *,
    email: str,
    company: str,
    page: str = "",
    attribution: LeadAttribution | None = None,
) -> dict[str, Any]:
    """CRM forward for /api/keys with a short timeout; never raises into the signup path."""
    event_id = new_event_id()
    if not should_forward_lead_webhook(email, is_work_email_fn=is_work_email):
        return {"sent": False, "skipped": True, "reason": "unverified_or_disposable_email"}
    url = resolve_lead_webhook_url()
    if url is None:
        return {"sent": False, "reason": "Lead webhook not configured.", "event_id": event_id}
    if not str(url).startswith("https://"):
        return {"sent": False, "reason": "Lead webhook must use HTTPS.", "event_id": event_id}
    payload = email_key_lead_payload(
        email=email, company=company, page=page, attribution=attribution
    )
    result = await post_lead_json_async(url, payload, timeout=LEAD_FORWARD_TIMEOUT_SECONDS)
    if result.sent:
        return {"sent": True, "status": result.status, "payload": payload, "event_id": event_id}
    if result.status is not None:
        _log_lead_forward_failure(event_id=event_id, status=result.status)
    else:
        _log_lead_forward_failure(event_id=event_id, exc_type="transport")
    maybe_enqueue_from_result(url, payload, result, event_id=event_id)
    return {
        "sent": False,
        "reason": result.reason or "Webhook failed.",
        "payload": payload,
        "event_id": event_id,
    }


def get_key(key: str | None) -> IssuedKey | None:
    if not key:
        return None
    with _lock:
        return _issued.get(key)


def remember_session_key(session_id: str | None, key: str | None) -> None:
    if not session_id or not key:
        return
    with _lock:
        _session_to_key[session_id] = key


def key_for_session(session_id: str | None) -> str | None:
    if not session_id:
        return None
    with _lock:
        return _session_to_key.get(session_id)


def set_current_key(key: str | None) -> None:
    _current_key.set(key)


def current_key() -> str | None:
    return _current_key.get()


def accept_query_keys() -> bool:
    """Whether ``/mcp?key=ost_…`` still associates usage (default: yes).

    Set ``MCP_ACCEPT_QUERY_KEYS=false`` (or ``0`` / ``no`` / ``off``) to stop
    reading keys from the query string after users have been notified. Bearer
    ``ost_…`` headers are unaffected. Default is on so existing saved links
    keep working.
    """
    raw = os.environ.get("MCP_ACCEPT_QUERY_KEYS", "true").strip().lower()
    return raw not in {"0", "false", "no", "off"}


def extract_key_from_request(request: Any) -> str | None:
    """Read ``?key=`` (when accepted) or ``Authorization: Bearer ost_…``."""
    if accept_query_keys():
        try:
            qp = request.query_params.get("key")
            if qp and str(qp).startswith("ost_"):
                return str(qp).strip()
        except Exception:
            pass
    try:
        auth = request.headers.get("authorization") or request.headers.get("Authorization") or ""
    except Exception:
        auth = ""
    if isinstance(auth, str) and auth.lower().startswith("bearer "):
        token = auth[7:].strip()
        if token.startswith("ost_"):
            return token
    return None


def bind_request_key(request: Any, session_id: str | None = None) -> str | None:
    """Extract, remember, and set the current API key for this request/session."""
    key = extract_key_from_request(request)
    if not key and session_id:
        key = key_for_session(session_id)
    if key and session_id:
        remember_session_key(session_id, key)
    set_current_key(key)
    return key


def log_tool_usage(tool: str) -> None:
    """Log one JSON line for a tool call when a known key is in play.

    Never logs args, the key, email, company, or personalized URLs.
    """
    key = current_key()
    if not key:
        return
    record = get_key(key)
    privacy_log_event({
        "event": "mcp_tool_usage",
        "event_id": new_event_id(),
        "route": "/mcp",
        "outcome": "tool_call",
        "tool": tool,
        "email_domain_type": email_domain_type_label(record.email) if record else None,
        "qa": record.qa if record else None,
    })


def log_event(payload: dict[str, Any]) -> None:
    """Structured JSON log helper — callers must not pass key/email/company."""
    privacy_log_event(payload)


def reset_for_tests() -> None:
    """Clear in-memory key state (tests only)."""
    with _lock:
        _issued.clear()
        _session_to_key.clear()
        _issued.get_or_set_maxsize(_env_int("MCP_MAX_ISSUED_KEYS", DEFAULT_MAX_ISSUED_KEYS))
        _session_to_key.get_or_set_maxsize(
            _env_int("MCP_MAX_SESSION_TO_KEY", DEFAULT_MAX_SESSION_TO_KEY)
        )
    set_current_key(None)


def issued_store_for_tests() -> BoundedLRU[str, IssuedKey]:
    return _issued


def session_to_key_store_for_tests() -> BoundedLRU[str, str]:
    return _session_to_key
