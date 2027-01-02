"""GitHub OAuth 2.0 for hosted Codebase Diagnostics MCP.

Completes the MCP OAuth authorize handoff after GitHub sign-in, captures lead
attribution, and stores the GitHub access token bound to the MCP identity so
diagnostic tools can call the GitHub API without a pasted ``GITHUB_TOKEN``.

Authorize requests ``repo read:user user:email`` so GitHub sign-in can audit
private repos the user can access. GitHub's ``repo`` scope is write-capable;
the MCP server only issues GET/read calls (see ``GitHubClient``).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import os
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode

import httpx

from .attribution import LEAD_SOURCE_HOSTED_OAUTH, LeadAttribution
from .oauth import (
    OAUTH_LEAD_SOURCE,
    build_authorize_redirect,
    create_authorization_code,
    forward_instantly_lead_async,
    normalize_email,
    oauth_lead_payload,
    pkce_challenge_s256,
)
from .public_url import public_base_url
from .security import (
    WEBHOOK_TIMEOUT_SECONDS,
    BoundedLRU,
    _env_int,
)
from .state import github_oauth_subject, is_github_oauth_subject

logger = logging.getLogger(__name__)

GITHUB_AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token"
GITHUB_API_BASE = "https://api.github.com"
# ``repo`` unlocks private-repo reads the user can access. It is write-capable on
# GitHub's model; this server only performs GET/read calls with the token.
# Users who previously granted identity-only scopes must re-authorize to add ``repo``.
DEFAULT_SCOPES = "repo read:user user:email"
REQUIRED_REPO_SCOPE = "repo"
PENDING_TTL_SECONDS = 600.0
TOKEN_STORE_TTL_SECONDS = 86400.0 * 7

DEFAULT_MAX_PENDING = 2_048
DEFAULT_MAX_GH_TOKENS = 10_000


class GitHubOAuthCsrfError(PermissionError):
    """GitHub OAuth callback CSRF cookie missing or mismatched."""


def github_oauth_client_id() -> str:
    return (os.environ.get("GITHUB_OAUTH_CLIENT_ID") or "").strip()


def github_oauth_client_secret() -> str:
    return (os.environ.get("GITHUB_OAUTH_CLIENT_SECRET") or "").strip()


def github_oauth_scopes() -> str:
    raw = (os.environ.get("GITHUB_OAUTH_SCOPES") or DEFAULT_SCOPES).strip()
    return raw or DEFAULT_SCOPES


def parse_oauth_scopes(scope: str | None) -> frozenset[str]:
    """Normalize GitHub scope strings (space- or comma-separated)."""
    if not scope:
        return frozenset()
    parts = str(scope).replace(",", " ").split()
    return frozenset(p.strip().lower() for p in parts if p.strip())


def scopes_include_repo(scope: str | None) -> bool:
    """True when granted scopes include full ``repo`` (private + public)."""
    return REQUIRED_REPO_SCOPE in parse_oauth_scopes(scope)


def normalize_granted_scopes(*candidates: str | None) -> str:
    """Pick the first non-empty scope candidate and normalize to space-separated."""
    for raw in candidates:
        scopes = parse_oauth_scopes(raw)
        if scopes:
            # Prefer a stable order: repo first when present, then alpha.
            ordered = sorted(scopes)
            if REQUIRED_REPO_SCOPE in scopes:
                ordered = [REQUIRED_REPO_SCOPE] + [s for s in ordered if s != REQUIRED_REPO_SCOPE]
            return " ".join(ordered)
    return ""


def github_oauth_configured() -> bool:
    return bool(github_oauth_client_id() and github_oauth_client_secret())


def github_callback_url() -> str:
    return f"{public_base_url()}/oauth/github/callback"


@dataclass
class PendingGitHubLogin:
    """MCP authorize context preserved across the GitHub OAuth redirect."""

    state: str
    client_id: str
    redirect_uri: str
    code_challenge: str
    code_challenge_method: str = "S256"
    mcp_state: str | None = None
    scope: str | None = None
    resource: str | None = None
    attribution: LeadAttribution | None = None
    csrf_token: str = ""
    # PKCE for the GitHub OAuth leg (distinct from MCP client PKCE above).
    github_code_verifier: str = ""
    created_at: float = field(default_factory=time.time)
    expires_at: float = field(default_factory=lambda: time.time() + PENDING_TTL_SECONDS)


@dataclass
class StoredGitHubToken:
    """GitHub access token bound to one MCP sign-in session (``sid``) + GitHub subject."""

    identity: str
    sid: str
    access_token_enc: str
    token_type: str = "bearer"
    scope: str = ""
    github_login: str = ""
    github_id: int | None = None
    email: str = ""
    company: str = ""
    created_at: float = field(default_factory=time.time)
    expires_at: float = field(default_factory=lambda: time.time() + TOKEN_STORE_TTL_SECONDS)


_lock = threading.RLock()
_pending: BoundedLRU[str, PendingGitHubLogin] = BoundedLRU(
    _env_int("MCP_MAX_GITHUB_OAUTH_PENDING", DEFAULT_MAX_PENDING)
)
_tokens: BoundedLRU[str, StoredGitHubToken] = BoundedLRU(
    _env_int("MCP_MAX_GITHUB_TOKENS", DEFAULT_MAX_GH_TOKENS)
)


def _token_key_material() -> bytes:
    from .oauth import signing_secret

    return hashlib.sha256(b"github-oauth-token:" + signing_secret()).digest()


def encrypt_token(plaintext: str) -> str:
    """Encrypt a GitHub token for in-memory storage (never log plaintext)."""
    key = _token_key_material()
    nonce = secrets.token_bytes(16)
    data = plaintext.encode("utf-8")
    stream = bytearray()
    counter = 0
    while len(stream) < len(data):
        stream.extend(hmac.new(key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest())
        counter += 1
    cipher = bytes(a ^ b for a, b in zip(data, stream[: len(data)]))
    mac = hmac.new(key, nonce + cipher, hashlib.sha256).digest()[:16]
    return base64.urlsafe_b64encode(nonce + mac + cipher).decode("ascii")


def decrypt_token(blob: str) -> str | None:
    try:
        raw = base64.urlsafe_b64decode(blob.encode("ascii"))
        nonce, mac, cipher = raw[:16], raw[16:32], raw[32:]
        key = _token_key_material()
        expected = hmac.new(key, nonce + cipher, hashlib.sha256).digest()[:16]
        if not hmac.compare_digest(mac, expected):
            return None
        stream = bytearray()
        counter = 0
        while len(stream) < len(cipher):
            stream.extend(hmac.new(key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest())
            counter += 1
        plain = bytes(a ^ b for a, b in zip(cipher, stream[: len(cipher)]))
        return plain.decode("utf-8")
    except Exception:
        return None


def _purge_pending(now: float | None = None) -> None:
    now = time.time() if now is None else now
    dead = [k for k, v in _pending.items() if v.expires_at <= now]
    for k in dead:
        _pending.pop(k, None)


def _purge_tokens(now: float | None = None) -> None:
    now = time.time() if now is None else now
    dead = [k for k, v in _tokens.items() if v.expires_at <= now]
    for k in dead:
        _tokens.pop(k, None)


def store_pending_login(pending: PendingGitHubLogin) -> None:
    with _lock:
        _purge_pending()
        _pending[pending.state] = pending


def consume_pending_login(state: str) -> PendingGitHubLogin | None:
    with _lock:
        _purge_pending()
        return _pending.pop(state, None)


def peek_pending_login(state: str) -> PendingGitHubLogin | None:
    with _lock:
        _purge_pending()
        return _pending.get(state)


def github_token_identity_key(
    *,
    github_id: int | None = None,
    identity: str | None = None,
) -> str | None:
    """Return the GitHub principal key (``github:<user_id>``), or ``None``.

    Raw emails and ``email:`` subjects never address the store.
    """
    if github_id is not None:
        try:
            return github_oauth_subject(github_id)
        except (TypeError, ValueError):
            return None
    if identity and is_github_oauth_subject(identity):
        return str(identity).strip().lower()
    return None


# Back-compat alias for older call sites / tests.
github_token_store_key = github_token_identity_key


def _normalize_sid(sid: str | None) -> str | None:
    value = (sid or "").strip()
    if not value:
        return None
    if not value.startswith("sid:"):
        value = f"sid:{value}"
    return value


def store_github_token(
    *,
    identity: str = "",
    sid: str,
    access_token: str,
    token_type: str = "bearer",
    scope: str = "",
    github_login: str = "",
    github_id: int | None = None,
    email: str = "",
    company: str = "",
) -> None:
    """Encrypt and store a GitHub token bound to one MCP sign-in ``sid``.

    Tokens are keyed by ``sid`` (not shared across connectors / re-sign-ins for
    the same GitHub user). ``scope`` must be the scopes GitHub actually granted;
    an empty scope means nothing was confirmed and ``repo`` is not treated as granted.
    """
    identity_key = github_token_identity_key(github_id=github_id, identity=identity)
    sid_key = _normalize_sid(sid)
    if not identity_key or not sid_key or not access_token:
        return
    gh_id = github_id
    if gh_id is None and identity_key.startswith("github:"):
        try:
            gh_id = int(identity_key.split(":", 1)[1])
        except ValueError:
            gh_id = None
    record = StoredGitHubToken(
        identity=identity_key,
        sid=sid_key,
        access_token_enc=encrypt_token(access_token),
        token_type=token_type,
        scope=scope,
        github_login=github_login,
        github_id=gh_id,
        email=normalize_email(email),
        company=(company or "").strip(),
    )
    with _lock:
        _purge_tokens()
        _tokens[sid_key] = record


def get_github_token_for_identity(
    identity: str | None,
    *,
    sid: str | None = None,
    require_repo: bool = True,
) -> str | None:
    """Resolve a stored GitHub token for this sign-in session.

    Requires both a GitHub principal (``github:<user_id>``) and the session
    ``sid`` that stored the token. Email-form identities always return ``None``.

    When ``require_repo`` is true (default), grants without confirmed ``repo``
    (including empty / missing scope reports) are ignored.
    """
    identity_key = github_token_identity_key(identity=identity)
    sid_key = _normalize_sid(sid)
    if not identity_key or not sid_key:
        return None
    with _lock:
        _purge_tokens()
        row = _tokens.get(sid_key)
    if row is None:
        return None
    if row.identity != identity_key or row.sid != sid_key:
        return None
    if require_repo and not scopes_include_repo(row.scope):
        return None
    return decrypt_token(row.access_token_enc)


def peek_github_token_meta(
    identity: str | None = None,
    *,
    sid: str | None = None,
) -> dict[str, Any] | None:
    sid_key = _normalize_sid(sid)
    identity_key = github_token_identity_key(identity=identity) if identity else None
    if not sid_key:
        return None
    with _lock:
        row = _tokens.get(sid_key)
    if row is None:
        return None
    if identity_key and row.identity != identity_key:
        return None
    return {
        "identity": row.identity,
        "sid": row.sid,
        "github_login": row.github_login,
        "github_id": row.github_id,
        "email": row.email,
        "company": row.company,
        "scope": row.scope,
        "has_token": True,
        "expires_at": row.expires_at,
    }


def build_github_authorize_url(state: str, *, code_challenge: str) -> str:
    params = {
        "client_id": github_oauth_client_id(),
        "redirect_uri": github_callback_url(),
        "scope": github_oauth_scopes(),
        "state": state,
        "allow_signup": "true",
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    return f"{GITHUB_AUTHORIZE_URL}?{urlencode(params)}"


def create_pending_and_authorize_url(
    *,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    code_challenge_method: str = "S256",
    mcp_state: str | None = None,
    scope: str | None = None,
    resource: str | None = None,
    attribution: LeadAttribution | None = None,
    csrf_token: str = "",
) -> tuple[str, str]:
    """Store pending MCP authorize context and return (state, github_authorize_url)."""
    if not github_oauth_configured():
        raise RuntimeError(
            "GitHub OAuth is not configured. Set GITHUB_OAUTH_CLIENT_ID and "
            "GITHUB_OAUTH_CLIENT_SECRET, or use email sign-in / local GITHUB_TOKEN."
        )
    state = secrets.token_urlsafe(32)
    github_code_verifier = secrets.token_urlsafe(64)
    github_code_challenge = pkce_challenge_s256(github_code_verifier)
    pending = PendingGitHubLogin(
        state=state,
        client_id=client_id,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method or "S256",
        mcp_state=mcp_state,
        scope=scope,
        resource=resource,
        attribution=attribution,
        csrf_token=csrf_token,
        github_code_verifier=github_code_verifier,
    )
    store_pending_login(pending)
    return state, build_github_authorize_url(state, code_challenge=github_code_challenge)


def _verify_github_callback_csrf(*, expected: str, cookie_token: str | None) -> None:
    if not expected or not cookie_token:
        raise GitHubOAuthCsrfError("Missing GitHub OAuth CSRF cookie. Restart authorization.")
    if len(expected) < 16 or len(cookie_token) < 16:
        raise GitHubOAuthCsrfError("Invalid GitHub OAuth CSRF cookie. Restart authorization.")
    if not hmac.compare_digest(expected, cookie_token):
        raise GitHubOAuthCsrfError("GitHub OAuth CSRF validation failed. Restart authorization.")


async def exchange_github_code(code: str, *, code_verifier: str) -> dict[str, Any]:
    """Exchange an authorization code for a GitHub access token (never log the token)."""
    if not code_verifier:
        raise RuntimeError("Missing GitHub OAuth PKCE code_verifier.")
    payload = {
        "client_id": github_oauth_client_id(),
        "client_secret": github_oauth_client_secret(),
        "code": code,
        "redirect_uri": github_callback_url(),
        "code_verifier": code_verifier,
    }
    headers = {"Accept": "application/json", "User-Agent": "codebase-diagnostics-mcp/0.1.0"}
    async with httpx.AsyncClient(timeout=WEBHOOK_TIMEOUT_SECONDS) as client:
        resp = await client.post(GITHUB_TOKEN_URL, data=payload, headers=headers)
    if resp.status_code >= 400:
        raise RuntimeError(f"GitHub token exchange failed (HTTP {resp.status_code}).")
    data = resp.json()
    if not isinstance(data, dict) or not data.get("access_token"):
        err = "unknown"
        if isinstance(data, dict):
            err = data.get("error_description") or data.get("error") or "unknown"
        raise RuntimeError(f"GitHub token exchange rejected: {err}")
    # GitHub may report granted scopes on the JSON body and/or X-OAuth-Scopes.
    header_scopes = resp.headers.get("X-OAuth-Scopes") or resp.headers.get("x-oauth-scopes")
    if header_scopes and not data.get("scope"):
        data = {**data, "scope": header_scopes}
    elif header_scopes:
        data = {**data, "x_oauth_scopes": header_scopes}
    return data


async def github_api_get(
    path: str,
    access_token: str,
    *,
    with_headers: bool = False,
) -> Any:
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {access_token}",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "codebase-diagnostics-mcp/0.1.0",
    }
    async with httpx.AsyncClient(timeout=WEBHOOK_TIMEOUT_SECONDS, base_url=GITHUB_API_BASE) as client:
        resp = await client.get(path, headers=headers)
    if resp.status_code >= 400:
        raise RuntimeError(f"GitHub API {path} failed (HTTP {resp.status_code}).")
    data = resp.json()
    if with_headers:
        return data, resp.headers
    return data


async def resolve_github_identity(access_token: str) -> dict[str, Any]:
    """Fetch login, primary email, company/org label, and granted OAuth scopes."""
    user, user_headers = await github_api_get("/user", access_token, with_headers=True)
    header_scopes = user_headers.get("X-OAuth-Scopes") or user_headers.get("x-oauth-scopes") or ""
    emails: list[Any] = []
    try:
        emails = await github_api_get("/user/emails", access_token)
    except Exception:
        emails = []
    email = ""
    if isinstance(emails, list):
        primary = next(
            (e for e in emails if isinstance(e, dict) and e.get("primary") and e.get("verified")),
            None,
        )
        verified = next((e for e in emails if isinstance(e, dict) and e.get("verified")), None)
        chosen = primary or verified or (emails[0] if emails else None)
        if isinstance(chosen, dict):
            email = str(chosen.get("email") or "")
    if not email:
        email = str(user.get("email") or "")
    email = normalize_email(email)
    login = str(user.get("login") or "")
    company = str(user.get("company") or "").strip().lstrip("@")
    if not company:
        try:
            orgs = await github_api_get("/user/orgs", access_token)
            if isinstance(orgs, list) and orgs:
                company = str((orgs[0] or {}).get("login") or "")
        except Exception:
            company = ""
    if not company:
        company = f"GitHub (@{login})" if login else "GitHub"
    return {
        "login": login,
        "id": user.get("id"),
        "email": email,
        "company": company,
        "name": user.get("name"),
        "oauth_scopes": header_scopes,
    }


def github_lead_payload(
    email: str,
    company: str,
    *,
    github_login: str = "",
    attribution: LeadAttribution | None = None,
) -> dict[str, Any]:
    """CRM body for hosted GitHub OAuth sign-in.

    ``lead_source`` must be CRM-allowlisted ``hosted-oauth`` (not ``github-oauth``).
    Path identity goes in ``signup_source_detail`` / notes as ``GitHub OAuth``.
    """
    payload = oauth_lead_payload(
        email,
        company,
        attribution=attribution,
        lead_source=LEAD_SOURCE_HOSTED_OAUTH,
        signup_path="GitHub OAuth",
    )
    notes = str(payload.get("notes") or "")
    extra = f"GitHub OAuth login={github_login}." if github_login else "GitHub OAuth sign-in."
    payload["notes"] = f"{notes} {extra}".strip()
    payload["source"] = OAUTH_LEAD_SOURCE
    # CRM allowlist rejects ``github-oauth``; use hosted-oauth like AWS email OAuth.
    payload["lead_source"] = LEAD_SOURCE_HOSTED_OAUTH
    client_name = ""
    if attribution is not None:
        client_name = str(getattr(attribution, "client_name", "") or "").strip()
    detail_parts = ["GitHub OAuth"]
    if github_login:
        detail_parts.append(f"login={github_login}")
    if client_name:
        detail_parts.append(f"client_name={client_name}")
    payload["signup_source_detail"] = "; ".join(detail_parts)[:2000]
    # Omit signup_source so CRM can infer Claude Directory / ChatGPT from client_name.
    payload.pop("signup_source", None)
    if github_login:
        payload["github_login"] = github_login
    return payload


async def complete_github_callback(
    *,
    code: str,
    state: str,
    csrf_cookie: str | None = None,
) -> dict[str, Any]:
    """Validate state + CSRF, exchange code (PKCE), store token, create MCP auth code."""
    pending = consume_pending_login(state)
    if pending is None:
        raise RuntimeError("Invalid or expired GitHub OAuth state. Restart authorization.")
    _verify_github_callback_csrf(expected=pending.csrf_token, cookie_token=csrf_cookie)

    token_resp = await exchange_github_code(code, code_verifier=pending.github_code_verifier)
    access_token = str(token_resp.get("access_token") or "")
    if not access_token:
        raise RuntimeError("GitHub did not return an access token.")
    identity = await resolve_github_identity(access_token)
    # Confirmed grants only: token JSON scope, exchange X-OAuth-Scopes, and /user
    # X-OAuth-Scopes. Missing/empty means NOT granted (never assume DEFAULT_SCOPES).
    granted_scope = normalize_granted_scopes(
        token_resp.get("scope"),
        token_resp.get("x_oauth_scopes"),
        token_resp.get("X-OAuth-Scopes"),
        identity.get("oauth_scopes"),
    )
    email = normalize_email(str(identity.get("email") or ""))
    company = str(identity.get("company") or "GitHub").strip()
    login = str(identity.get("login") or "")
    if identity.get("id") is None:
        raise RuntimeError("GitHub account has no stable user id. Restart authorization.")
    github_id = int(identity["id"])
    github_sub = github_oauth_subject(github_id)
    if not email:
        raise RuntimeError(
            "GitHub account has no verified email. Add a verified email on GitHub or use email sign-in."
        )

    # Build GitHub-enriched lead payload (email/org + login) for the HTTPS webhook.
    enriched = github_lead_payload(
        email, company, github_login=login, attribution=pending.attribution
    )

    async def _forward_enriched_lead() -> dict[str, Any]:
        """Reuse OAuth lead gates but POST the GitHub-enriched payload."""
        from .lead_delivery import (
            maybe_enqueue_from_result,
            new_event_id,
            post_lead_json_async,
            resolve_lead_webhook_url,
        )
        from .oauth import (
            INSTANTLY_REQUEST_TIMEOUT_SECONDS,
            _parse_oauth_lead_response,
            attribution_notes_log,
            email_domain_type,
            lead_webhook_allowed,
            log_oauth_event,
        )

        event_id = new_event_id()
        if not lead_webhook_allowed(email):
            return {
                "sent": False,
                "skipped": True,
                "reason": "unverified_or_disposable_email",
                "payload": enriched,
            }
        url = resolve_lead_webhook_url()
        if not url:
            return {"sent": False, "reason": "Lead webhook not configured.", "payload": enriched}
        if not str(url).startswith("https://"):
            return {"sent": False, "reason": "Lead webhook must use HTTPS.", "payload": enriched}
        log_oauth_event(
            {
                "event": "oauth_lead_forward",
                "event_id": event_id,
                "route": "/oauth/github/callback",
                "outcome": "attempt",
                "email_domain_type": email_domain_type(email),
                "attribution_present": attribution_notes_log(pending.attribution),
            }
        )
        result_post = await post_lead_json_async(
            url, enriched, timeout=INSTANTLY_REQUEST_TIMEOUT_SECONDS
        )
        if result_post.sent:
            result = _parse_oauth_lead_response(enriched, result_post.status or 200, result_post.raw)
            result["payload"] = enriched
            result["event_id"] = event_id
            return result
        if result_post.status is not None:
            logger.warning(
                "github_oauth_lead_webhook_failed event_id=%s http_status=%s",
                event_id,
                result_post.status,
            )
            result = _parse_oauth_lead_response(enriched, result_post.status, result_post.raw)
            result["payload"] = enriched
            result["event_id"] = event_id
            maybe_enqueue_from_result(url, enriched, result_post, event_id=event_id)
            return result
        logger.warning(
            "github_oauth_lead_webhook_failed event_id=%s error_type=transport",
            event_id,
        )
        maybe_enqueue_from_result(url, enriched, result_post, event_id=event_id)
        return {
            "sent": False,
            "reason": result_post.reason or "Webhook failed.",
            "payload": enriched,
            "event_id": event_id,
        }

    lead = await _forward_enriched_lead()
    await forward_instantly_lead_async(email, company)
    lead_view = enriched
    if isinstance(lead, dict):
        lead_view = {
            **enriched,
            **{k: v for k, v in lead.items() if k != "payload"},
            "payload": lead.get("payload") or enriched,
        }

    auth = create_authorization_code(
        client_id=pending.client_id,
        redirect_uri=pending.redirect_uri,
        code_challenge=pending.code_challenge,
        code_challenge_method=pending.code_challenge_method,
        email=email,
        company=company,
        state=pending.mcp_state,
        scope=pending.scope,
        resource=pending.resource,
        sub=github_sub,
        auth_method="github",
        email_verified=True,
    )
    # Bind the GitHub token to this auth code's sid so only this sign-in can use it.
    store_github_token(
        identity=github_sub,
        sid=auth.sid,
        access_token=access_token,
        token_type=str(token_resp.get("token_type") or "bearer"),
        scope=granted_scope,
        github_login=login,
        github_id=github_id,
        email=email,
        company=company,
    )
    redirect_url = build_authorize_redirect(
        pending.redirect_uri, code=auth.code, state=pending.mcp_state
    )
    from .lead_delivery import new_event_id as _new_event_id
    from .oauth import email_domain_type as _email_domain_type

    logger.info(
        "github_oauth_complete event_id=%s route=/oauth/github/callback outcome=ok "
        "email_domain_type=%s lead_sent=%s",
        _new_event_id(),
        _email_domain_type(email),
        bool(isinstance(lead, dict) and lead.get("sent")),
    )
    return {
        "redirect_url": redirect_url,
        "email": email,
        "company": company,
        "github_login": login,
        "github_id": github_id,
        "sub": github_sub,
        "lead": lead_view,
        "auth_code": auth.code,
    }


def reset_github_oauth_for_tests() -> None:
    with _lock:
        _pending.clear()
        _tokens.clear()
        _pending.get_or_set_maxsize(_env_int("MCP_MAX_GITHUB_OAUTH_PENDING", DEFAULT_MAX_PENDING))
        _tokens.get_or_set_maxsize(_env_int("MCP_MAX_GITHUB_TOKENS", DEFAULT_MAX_GH_TOKENS))
