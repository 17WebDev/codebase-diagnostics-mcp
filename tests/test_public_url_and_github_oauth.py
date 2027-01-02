"""OAuth discovery host binding + GitHub OAuth flow tests."""

from __future__ import annotations

import asyncio
import json
import secrets
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from starlette.requests import Request

from codebase_diagnostics_mcp import github_oauth, oauth, state
from codebase_diagnostics_mcp.attribution import LeadAttribution
from codebase_diagnostics_mcp.github_client import GitHubClient, client_from_session
from codebase_diagnostics_mcp.public_url import (
    AWS_DIAGNOSTICS_HOST,
    DEFAULT_PUBLIC_BASE_URL,
    bind_request_public_base,
    clear_request_public_base,
    derive_public_base_from_request,
    is_trusted_public_host,
    public_base_url,
    set_request_public_base,
)
from codebase_diagnostics_mcp.security import CSRF_COOKIE_NAME, CSRF_FORM_FIELD, reset_rate_limiters_for_tests
from codebase_diagnostics_mcp.server import (
    oauth_authorization_server,
    oauth_authorize,
    oauth_github_callback,
    oauth_github_start,
    oauth_protected_resource,
    oauth_register,
)


PREVIEW_HOST = "codebase-diagnostics-mcp-pr1-preview.onrender.com"
PREVIEW_BASE = f"https://{PREVIEW_HOST}"
TEST_BASE = "https://codebase-diagnostics-mcp.onrender.com"


def _auth_code_sid(code: str) -> str:
    row = oauth.auth_codes_store_for_tests().get(code)
    assert row is not None
    sid = str(row.get("sid") or "")
    assert sid.startswith("sid:")
    return sid


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("MCP_KEY_SECRET", "test-oauth-signing-secret-for-pytest")
    monkeypatch.setenv("MCP_REQUIRE_OAUTH", "false")
    monkeypatch.delenv("MCP_PUBLIC_BASE_URL", raising=False)
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    monkeypatch.delenv("HOSTED_GITHUB_PUBLIC_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_OAUTH_CLIENT_ID", raising=False)
    monkeypatch.delenv("GITHUB_OAUTH_CLIENT_SECRET", raising=False)
    monkeypatch.delenv("GITHUB_OAUTH_SCOPES", raising=False)
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "https://127.0.0.1:9/test-leads")
    monkeypatch.delenv("INSTANTLY_API_KEY", raising=False)
    monkeypatch.delenv("INSTANTLY_CAMPAIGN_ID", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("HOSTED_GITHUB_PUBLIC_TOKEN", raising=False)
    oauth.reset_oauth_state_for_tests()
    github_oauth.reset_github_oauth_for_tests()
    reset_rate_limiters_for_tests()
    state.reset_sessions_for_tests()
    clear_request_public_base()
    yield
    oauth.reset_oauth_state_for_tests()
    github_oauth.reset_github_oauth_for_tests()
    reset_rate_limiters_for_tests()
    state.reset_sessions_for_tests()
    clear_request_public_base()


def _request(
    path: str,
    *,
    method: str = "GET",
    query: str = "",
    body: bytes = b"",
    content_type: str | None = None,
    headers: list[tuple[bytes, bytes]] | None = None,
    host: str = "codebase-diagnostics-mcp.onrender.com",
) -> Request:
    hdrs: list[tuple[bytes, bytes]] = list(headers or [])
    if not any(k.lower() == b"host" for k, _ in hdrs):
        hdrs.append((b"host", host.encode("ascii")))
    if content_type:
        hdrs.append((b"content-type", content_type.encode("latin-1")))
    if body and not any(k.lower() == b"content-length" for k, _ in hdrs):
        hdrs.append((b"content-length", str(len(body)).encode("ascii")))

    async def receive() -> dict:
        return {"type": "http.request", "body": body, "more_body": False}

    return Request(
        {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method,
            "scheme": "https",
            "path": path,
            "raw_path": path.encode("ascii"),
            "query_string": query.encode("ascii"),
            "headers": hdrs,
            "client": ("127.0.0.1", 123),
            "server": (host, 443),
        },
        receive,
    )


def _pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    return verifier, oauth.pkce_challenge_s256(verifier)


def _register_client(redirect_uri: str = "http://127.0.0.1:8765/callback") -> dict:
    body = json.dumps(
        {
            "client_name": "Pytest MCP Client",
            "redirect_uris": [redirect_uri],
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        }
    ).encode()
    resp = asyncio.run(
        oauth_register(_request("/oauth/register", method="POST", body=body, content_type="application/json"))
    )
    assert resp.status_code == 201
    return json.loads(resp.body.decode())


def _success_redirect_url(resp) -> str:
    """Authorize/GitHub-start success is a 200 continue page (CSP form-action safe)."""
    if resp.status_code in (302, 303, 307):
        return resp.headers["location"]
    assert resp.status_code == 200, getattr(resp, "body", resp)
    body = resp.body.decode() if isinstance(resp.body, (bytes, bytearray)) else str(resp.body)
    url = oauth.continue_navigation_url_from_html(body)
    assert url, f"missing continue-link in response: {body[:500]}"
    return url


def _csrf_bits() -> tuple[list[tuple[bytes, bytes]], str, str]:
    token = secrets.token_urlsafe(32)
    return (
        [(b"cookie", f"{CSRF_COOKIE_NAME}={token}".encode("ascii"))],
        f"&{CSRF_FORM_FIELD}={token}",
        token,
    )


# --- public URL / discovery -------------------------------------------------


def test_default_public_base_never_aws_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MCP_PUBLIC_BASE_URL", raising=False)
    clear_request_public_base()
    base = public_base_url()
    assert base == DEFAULT_PUBLIC_BASE_URL
    assert AWS_DIAGNOSTICS_HOST not in base
    assert "oneseventech.com" not in base or "www.oneseventech.com" in base  # product pages OK elsewhere
    assert "mcp.oneseventech.com" not in base


def test_env_aws_host_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_PUBLIC_BASE_URL", f"https://{AWS_DIAGNOSTICS_HOST}")
    clear_request_public_base()
    assert public_base_url() == DEFAULT_PUBLIC_BASE_URL


def test_request_forwarded_host_drives_discovery(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MCP_PUBLIC_BASE_URL", raising=False)
    headers = [
        (b"x-forwarded-proto", b"https"),
        (b"x-forwarded-host", PREVIEW_HOST.encode("ascii")),
        (b"host", PREVIEW_HOST.encode("ascii")),
    ]
    req = _request("/.well-known/oauth-authorization-server", headers=headers, host=PREVIEW_HOST)
    assert derive_public_base_from_request(req) == PREVIEW_BASE

    resp = asyncio.run(oauth_authorization_server(req))
    body = json.loads(resp.body.decode())
    assert body["issuer"] == PREVIEW_BASE
    assert body["authorization_endpoint"] == f"{PREVIEW_BASE}/oauth/authorize"
    assert body["token_endpoint"] == f"{PREVIEW_BASE}/oauth/token"
    assert AWS_DIAGNOSTICS_HOST not in json.dumps(body)

    resp2 = asyncio.run(
        oauth_protected_resource(
            _request(
                "/.well-known/oauth-protected-resource",
                headers=headers,
                host=PREVIEW_HOST,
            )
        )
    )
    body2 = json.loads(resp2.body.decode())
    assert body2["resource"] == f"{PREVIEW_BASE}/mcp"
    assert body2["authorization_servers"] == [PREVIEW_BASE]
    assert AWS_DIAGNOSTICS_HOST not in json.dumps(body2)


def test_explicit_env_overrides_request_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_PUBLIC_BASE_URL", TEST_BASE)
    set_request_public_base(PREVIEW_BASE)
    assert public_base_url() == TEST_BASE
    clear_request_public_base()


def test_spoofed_x_forwarded_host_evil_example_is_ignored(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Spoofed X-Forwarded-Host must not drive OAuth / resource URLs."""
    monkeypatch.delenv("MCP_PUBLIC_BASE_URL", raising=False)
    monkeypatch.delenv("MCP_ALLOWED_HOSTS", raising=False)
    clear_request_public_base()

    assert not is_trusted_public_host("evil.example")

    headers = [
        (b"x-forwarded-proto", b"https"),
        (b"x-forwarded-host", b"evil.example"),
        (b"host", PREVIEW_HOST.encode("ascii")),
    ]
    req = _request(
        "/.well-known/oauth-authorization-server",
        headers=headers,
        host=PREVIEW_HOST,
    )
    # Trusted Host wins; spoofed forwarded host is ignored.
    assert derive_public_base_from_request(req) == PREVIEW_BASE
    assert "evil.example" not in derive_public_base_from_request(req)

    resp = asyncio.run(oauth_authorization_server(req))
    body = json.loads(resp.body.decode())
    assert body["issuer"] == PREVIEW_BASE
    assert "evil.example" not in json.dumps(body)

    # When both Host and X-Forwarded-Host are untrusted, fall back to default.
    evil_only = _request(
        "/.well-known/oauth-protected-resource",
        headers=[
            (b"x-forwarded-proto", b"https"),
            (b"x-forwarded-host", b"evil.example"),
            (b"host", b"evil.example"),
        ],
        host="evil.example",
    )
    assert derive_public_base_from_request(evil_only) == ""
    assert bind_request_public_base(evil_only) == DEFAULT_PUBLIC_BASE_URL
    clear_request_public_base()

    resp2 = asyncio.run(oauth_protected_resource(evil_only))
    body2 = json.loads(resp2.body.decode())
    assert body2["resource"] == f"{DEFAULT_PUBLIC_BASE_URL}/mcp"
    assert "evil.example" not in json.dumps(body2)


def test_mcp_allowed_hosts_trusts_custom_forwarded_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("MCP_PUBLIC_BASE_URL", raising=False)
    monkeypatch.setenv("MCP_ALLOWED_HOSTS", "custom.example.com,staging.example.com:*")
    clear_request_public_base()

    assert is_trusted_public_host("custom.example.com")
    assert is_trusted_public_host("staging.example.com:8443")
    assert not is_trusted_public_host("evil.example")

    headers = [
        (b"x-forwarded-proto", b"https"),
        (b"x-forwarded-host", b"custom.example.com"),
        (b"host", b"127.0.0.1:10000"),
    ]
    req = _request(
        "/.well-known/oauth-authorization-server",
        headers=headers,
        host="127.0.0.1:10000",
    )
    assert derive_public_base_from_request(req) == "https://custom.example.com"


def test_bind_prefers_mcp_public_base_url_over_forwarded_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MCP_PUBLIC_BASE_URL", TEST_BASE)
    headers = [
        (b"x-forwarded-proto", b"https"),
        (b"x-forwarded-host", PREVIEW_HOST.encode("ascii")),
        (b"host", PREVIEW_HOST.encode("ascii")),
    ]
    req = _request("/", headers=headers, host=PREVIEW_HOST)
    assert bind_request_public_base(req) == TEST_BASE
    assert public_base_url() == TEST_BASE
    clear_request_public_base()


# --- authorize UI / unconfigured GitHub ------------------------------------


def test_authorize_shows_github_unconfigured_status() -> None:
    reg = _register_client()
    _, challenge = _pkce_pair()
    query = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256&state=xyz"
    )
    resp = asyncio.run(oauth_authorize(_request("/oauth/authorize", query=query)))
    html = resp.body.decode()
    assert "Continue with GitHub" in html
    assert "GitHub OAuth is not configured" in html
    assert "GITHUB_OAUTH_CLIENT_ID" in html
    assert 'id="continue-with-github"' in html
    assert "disabled" in html


def test_authorize_shows_github_ready_when_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_ID", "gh-client")
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_SECRET", "gh-secret")
    reg = _register_client()
    _, challenge = _pkce_pair()
    query = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256&state=xyz"
    )
    resp = asyncio.run(oauth_authorize(_request("/oauth/authorize", query=query)))
    html = resp.body.decode()
    assert 'action="/oauth/github/start"' in html
    assert "Continue with GitHub" in html
    assert "GitHub OAuth is not configured" not in html
    assert "Sign in with GitHub to audit your private repos. This server only reads code and never writes." in html
    assert "Requests identity-only GitHub scopes" not in html
    assert "identity scopes only" not in html
    assert "read:user" not in html
    assert "user:email" not in html


def test_github_start_rejects_when_unconfigured() -> None:
    reg = _register_client()
    _, challenge = _pkce_pair()
    csrf_headers, csrf_qs, _ = _csrf_bits()
    body = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256&state=xyz{csrf_qs}"
    ).encode()
    resp = asyncio.run(
        oauth_github_start(
            _request(
                "/oauth/github/start",
                method="POST",
                body=body,
                content_type="application/x-www-form-urlencoded",
                headers=csrf_headers,
            )
        )
    )
    assert resp.status_code == 503
    assert b"GitHub OAuth is not configured" in resp.body


# --- full GitHub OAuth flow -------------------------------------------------


def test_github_oauth_full_flow_binds_token_and_preserves_attribution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_ID", "gh-client-id")
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_SECRET", "gh-client-secret")
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "https://crm.example.test/leads")

    captured: dict[str, Any] = {"lead": None, "token_posts": 0, "api_gets": []}

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if request.method == "POST" and "login/oauth/access_token" in url:
            captured["token_posts"] += 1
            # Never echo secrets in assertions beyond presence checks.
            assert b"client_secret" in request.content
            assert b"code_verifier=" in request.content
            captured["token_body"] = request.content.decode()
            return httpx.Response(
                200,
                json={
                    "access_token": "gho_test_access_token_secret",
                    "token_type": "bearer",
                    "scope": "repo,read:user,user:email",
                },
            )
        if request.url.path == "/user":
            captured["api_gets"].append("/user")
            return httpx.Response(
                200,
                json={"login": "octocat", "id": 1, "email": None, "company": "@acme-corp", "name": "Octo Cat"},
            )
        if request.url.path == "/user/emails":
            captured["api_gets"].append("/user/emails")
            return httpx.Response(
                200,
                json=[
                    {"email": "octocat@users.noreply.github.com", "primary": False, "verified": True},
                    {"email": "eng@acme.io", "primary": True, "verified": True},
                ],
            )
        if request.url.path == "/user/orgs":
            captured["api_gets"].append("/user/orgs")
            return httpx.Response(200, json=[{"login": "acme-corp"}])
        if request.method == "POST" and "crm.example.test" in url:
            captured["lead"] = json.loads(request.content.decode())
            return httpx.Response(200, json={"ok": True})
        if request.url.path == "/repos/acme/widgets":
            auth = request.headers.get("Authorization", "")
            assert auth == "Bearer gho_test_access_token_secret"
            return httpx.Response(200, json={"full_name": "acme/widgets", "default_branch": "main"})
        return httpx.Response(404, json={"message": url})

    transport = httpx.MockTransport(handler)
    real_async_client = httpx.AsyncClient

    def fake_async_client(*args: Any, **kwargs: Any):
        kwargs.pop("transport", None)
        return real_async_client(*args, transport=transport, **kwargs)

    # Patch AsyncClient so GitHub token exchange + CRM webhook hit the mock transport.
    monkeypatch.setattr(httpx, "AsyncClient", fake_async_client)

    reg = _register_client()
    _, challenge = _pkce_pair()
    csrf_headers, csrf_qs, _ = _csrf_bits()
    attr = (
        "&attr_referrer=https%3A%2F%2Fwww.oneseventech.com%2Fblog%2Fcodebase"
        "&utm_source=cursor"
        "&utm_medium=agent"
        "&attr_landing=https%3A%2F%2Fwww.oneseventech.com%2Fmcp%2Fcodebase-diagnostics"
        "&attr_ua=PytestAgent%2F1.0"
        "&attr_client_name=Pytest%20MCP%20Client"
    )
    body = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256&state=mcp-state-xyz{csrf_qs}{attr}"
    ).encode()

    start = asyncio.run(
        oauth_github_start(
            _request(
                "/oauth/github/start",
                method="POST",
                body=body,
                content_type="application/x-www-form-urlencoded",
                headers=csrf_headers
                + [
                    (b"x-forwarded-proto", b"https"),
                    (b"x-forwarded-host", PREVIEW_HOST.encode("ascii")),
                ],
                host=PREVIEW_HOST,
            )
        )
    )
    location = _success_redirect_url(start)
    assert location.startswith("https://github.com/login/oauth/authorize?")
    qs = parse_qs(urlparse(location).query)
    assert qs["client_id"] == ["gh-client-id"]
    assert qs["redirect_uri"] == [f"{PREVIEW_BASE}/oauth/github/callback"]
    assert "read:user" in qs["scope"][0]
    assert "repo" in qs["scope"][0].split()
    assert "public_repo" not in qs["scope"][0]
    assert qs["code_challenge_method"] == ["S256"]
    assert qs["code_challenge"][0]
    gh_state = qs["state"][0]
    pending = github_oauth.peek_pending_login(gh_state)
    assert pending is not None
    assert pending.attribution is not None
    assert pending.attribution.utm_source == "cursor"
    assert "oneseventech.com/blog/codebase" in pending.attribution.referrer
    assert pending.github_code_verifier
    assert oauth.verify_pkce(pending.github_code_verifier, qs["code_challenge"][0])

    cb = asyncio.run(
        oauth_github_callback(
            _request(
                "/oauth/github/callback",
                query=f"code=gh-code-abc&state={gh_state}",
                headers=csrf_headers
                + [
                    (b"x-forwarded-proto", b"https"),
                    (b"x-forwarded-host", PREVIEW_HOST.encode("ascii")),
                ],
                host=PREVIEW_HOST,
            )
        )
    )
    assert cb.status_code == 302
    redirect = cb.headers["location"]
    assert redirect.startswith("http://127.0.0.1:8765/callback?")
    redir_qs = parse_qs(urlparse(redirect).query)
    assert redir_qs["state"] == ["mcp-state-xyz"]
    assert "code" in redir_qs
    assert captured["token_posts"] == 1
    assert "code_verifier=" in captured["token_body"]
    assert "/user" in captured["api_gets"]
    assert "/user/emails" in captured["api_gets"]

    # Lead webhook received verified GitHub email + attribution (HTTPS only).
    assert captured["lead"] is not None
    assert captured["lead"]["email"] == "eng@acme.io"
    assert "acme" in captured["lead"]["company"].lower() or "GitHub" in captured["lead"]["company"]
    notes = captured["lead"].get("notes") or ""
    assert "utm_source=cursor" in notes or captured["lead"].get("utm_source") == "cursor" or "cursor" in notes
    assert "octocat" in notes or captured["lead"].get("github_login") == "octocat"

    # Token bound to this sign-in sid + GitHub principal — never to raw email.
    gh_sid = _auth_code_sid(redir_qs["code"][0])
    assert github_oauth.get_github_token_for_identity("eng@acme.io", sid=gh_sid) is None
    assert github_oauth.get_github_token_for_identity("email:eng@acme.io", sid=gh_sid) is None
    assert github_oauth.get_github_token_for_identity("github:1") is None  # sid required
    assert github_oauth.get_github_token_for_identity("github:1", sid="sid:other-sign-in") is None
    stored = github_oauth.get_github_token_for_identity("github:1", sid=gh_sid)
    assert stored == "gho_test_access_token_secret"
    meta = github_oauth.peek_github_token_meta("github:1", sid=gh_sid)
    assert meta is not None
    assert meta["github_login"] == "octocat"
    assert meta["identity"] == "github:1"
    assert meta["sid"] == gh_sid
    assert meta["has_token"] is True
    assert "gho_" not in json.dumps(meta)

    # Session-bound usage: tools resolve OAuth token via github:<id> + this sid.
    state.set_current_session("sess-gh-oauth")
    sess = state.get_session()
    sess.oauth_email = "eng@acme.io"
    sess.oauth_sub = gh_sid
    sess.oauth_principal = "github:1"
    client = client_from_session()
    assert client.token == "gho_test_access_token_secret"
    # Exercise a GET through MockTransport via sync client — rebuild with transport.
    client2 = GitHubClient(token=client.token, transport=transport)
    assert client2.get_repo("acme", "widgets")["full_name"] == "acme/widgets"


def test_github_token_encrypt_roundtrip() -> None:
    blob = github_oauth.encrypt_token("gho_secret_value")
    assert "gho_secret_value" not in blob
    assert github_oauth.decrypt_token(blob) == "gho_secret_value"
    assert github_oauth.decrypt_token("not-valid") is None


def test_github_callback_rejects_bad_state(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_ID", "gh-client")
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_SECRET", "gh-secret")
    resp = asyncio.run(
        oauth_github_callback(_request("/oauth/github/callback", query="code=x&state=nope"))
    )
    assert resp.status_code == 400
    assert b"Invalid or expired GitHub OAuth state" in resp.body


def test_local_github_token_still_works_without_oauth(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "env_pat_local")
    state.set_current_session("local-stdio")
    client = client_from_session()
    assert client.token == "env_pat_local"


def test_default_github_scopes_include_repo_for_private_access() -> None:
    scopes = github_oauth.github_oauth_scopes().split()
    assert "repo" in scopes
    assert "read:user" in scopes
    assert "user:email" in scopes
    assert "public_repo" not in scopes
    assert github_oauth.DEFAULT_SCOPES == "repo read:user user:email"
    assert github_oauth.scopes_include_repo("repo,read:user,user:email")
    assert not github_oauth.scopes_include_repo("read:user,user:email")


def test_email_sign_in_cannot_use_github_token_for_same_email(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unverified email-form identity must never resolve a stored GitHub token."""
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    gh_sign_in = state.new_oauth_sid()
    github_oauth.store_github_token(
        identity="github:42",
        sid=gh_sign_in,
        access_token="gho_secret_for_github_user",
        scope="repo read:user user:email",
        github_id=42,
        github_login="octocat",
        email="shared@acme.io",
        company="Acme",
    )
    assert github_oauth.get_github_token_for_identity("github:42", sid=gh_sign_in) == (
        "gho_secret_for_github_user"
    )
    assert github_oauth.get_github_token_for_identity("shared@acme.io", sid=gh_sign_in) is None
    assert github_oauth.get_github_token_for_identity("email:shared@acme.io", sid=gh_sign_in) is None

    # Email-form MCP session with the same address cannot inherit the GitHub token.
    state.set_current_session("sess-email-collision")
    email_sid = state.new_oauth_sid()
    state.bind_or_verify_oauth(
        "sess-email-collision",
        sid=email_sid,
        sub=state.email_oauth_subject("shared@acme.io"),
        email="shared@acme.io",
    )
    sess = state.get_session()
    assert sess.oauth_sub == email_sid
    assert sess.oauth_principal == "email:shared@acme.io"
    assert sess.oauth_email == "shared@acme.io"
    client = client_from_session()
    assert client.token is None

    # GitHub-authenticated session resolves only with matching sid + principal.
    state.set_current_session("sess-github-ok")
    state.bind_or_verify_oauth(
        "sess-github-ok",
        sid=gh_sign_in,
        sub=state.github_oauth_subject(42),
        email="shared@acme.io",
    )
    assert state.get_session().oauth_principal == "github:42"
    assert client_from_session().token == "gho_secret_for_github_user"

    # A different sign-in for the same GitHub user does not see this token.
    state.set_current_session("sess-github-other-signin")
    other_sid = state.new_oauth_sid()
    state.bind_or_verify_oauth(
        "sess-github-other-signin",
        sid=other_sid,
        sub=state.github_oauth_subject(42),
        email="shared@acme.io",
    )
    assert client_from_session().token != "gho_secret_for_github_user"


def test_hosted_mode_never_falls_back_to_env_github_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    monkeypatch.setenv("GITHUB_TOKEN", "env_pat_should_not_leak")
    monkeypatch.setenv("GH_TOKEN", "env_gh_should_not_leak")
    monkeypatch.delenv("HOSTED_GITHUB_PUBLIC_TOKEN", raising=False)
    state.set_current_session("hosted-no-oauth")
    assert client_from_session().token is None
    from codebase_diagnostics_mcp.github_client import resolve_token

    assert resolve_token(None) is None
    assert resolve_token(None, identity="email:ops@acme.io") is None


def test_hosted_mode_uses_hosted_github_public_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    monkeypatch.setenv("HOSTED_GITHUB_PUBLIC_TOKEN", "hosted_public_pat")
    monkeypatch.setenv("GITHUB_TOKEN", "env_pat_should_not_leak")
    monkeypatch.setenv("GH_TOKEN", "env_gh_should_not_leak")
    state.set_current_session("hosted-public-fallback")
    from codebase_diagnostics_mcp.github_client import resolve_token

    assert resolve_token(None) == "hosted_public_pat"
    assert resolve_token(None, identity="email:ops@acme.io") == "hosted_public_pat"
    assert client_from_session().token == "hosted_public_pat"


def test_hosted_mode_explicit_and_oauth_beat_hosted_public_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    monkeypatch.setenv("HOSTED_GITHUB_PUBLIC_TOKEN", "hosted_public_pat")
    from codebase_diagnostics_mcp.github_client import resolve_token

    assert resolve_token("explicit_tool_token") == "explicit_tool_token"

    gh_sid = state.new_oauth_sid()
    github_oauth.store_github_token(
        identity="github:77",
        sid=gh_sid,
        access_token="gho_oauth_wins",
        scope="repo read:user user:email",
        github_id=77,
        github_login="oauth-user",
        email="oauth@acme.io",
        company="Acme",
    )
    assert resolve_token(None, identity="github:77", sid=gh_sid) == "gho_oauth_wins"
    state.set_current_session("hosted-oauth-wins")
    state.bind_or_verify_oauth(
        "hosted-oauth-wins",
        sid=gh_sid,
        sub=state.github_oauth_subject(77),
        email="oauth@acme.io",
    )
    assert client_from_session().token == "gho_oauth_wins"
    assert client_from_session(token="explicit_session_token").token == "explicit_session_token"


def test_connect_repo_keeps_saved_explicit_token_across_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression: first call with token=, later calls without must keep it.

    After #27, connect_repo only wrote token_kind=explicit when the *current*
    call passed token=. Call 2 reused the saved token via client_from_session
    then overwrote connection without it; call 3 fell through to hosted/OAuth.
    """
    from codebase_diagnostics_mcp.github_client import GitHubClient
    from codebase_diagnostics_mcp.tools._common import connect_repo

    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    monkeypatch.setenv("HOSTED_GITHUB_PUBLIC_TOKEN", "hosted_public_pat")
    state.set_current_session("explicit-persist-3call")
    email_sid = state.new_oauth_sid()
    state.bind_or_verify_oauth(
        "explicit-persist-3call",
        sid=email_sid,
        sub=state.email_oauth_subject("ops@acme.io"),
        email="ops@acme.io",
    )

    monkeypatch.setattr(
        GitHubClient,
        "get_repo",
        lambda self, owner, repo: {
            "default_branch": "main",
            "full_name": f"{owner}/{repo}",
            "private": True,
        },
    )
    monkeypatch.setattr(GitHubClient, "list_tree", lambda self, owner, repo, ref=None: [])

    client1, _, _ = connect_repo("acme", "private-app", token="user_private_pat")
    assert client1.token == "user_private_pat"
    conn1 = state.get_session().connection
    assert isinstance(conn1, dict)
    assert conn1.get("token") == "user_private_pat"
    assert conn1.get("token_kind") == "explicit"

    client2, _, _ = connect_repo("acme", "private-app")
    assert client2.token == "user_private_pat"
    conn2 = state.get_session().connection
    assert isinstance(conn2, dict)
    assert conn2.get("token") == "user_private_pat"
    assert conn2.get("token_kind") == "explicit"

    client3, _, _ = connect_repo("acme", "other-private")
    assert client3.token == "user_private_pat"
    conn3 = state.get_session().connection
    assert isinstance(conn3, dict)
    assert conn3.get("token") == "user_private_pat"
    assert conn3.get("token_kind") == "explicit"
    assert conn3.get("repo") == "other-private"

    # OAuth / hosted must still never be written plain onto the session.
    state.get_session().connection = {"owner": "acme", "repo": "public-app"}
    client_hosted, _, _ = connect_repo("acme", "public-app")
    assert client_hosted.token == "hosted_public_pat"
    assert "token" not in (state.get_session().connection or {})


def test_hosted_mode_session_saved_explicit_token_beats_hosted_and_oauth(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    monkeypatch.setenv("HOSTED_GITHUB_PUBLIC_TOKEN", "hosted_public_pat")
    gh_sid = state.new_oauth_sid()
    github_oauth.store_github_token(
        identity="github:88",
        sid=gh_sid,
        access_token="gho_oauth_lower_priority",
        scope="repo read:user user:email",
        github_id=88,
        github_login="oauth-user-2",
        email="oauth2@acme.io",
        company="Acme",
    )
    state.set_current_session("hosted-session-saved")
    state.bind_or_verify_oauth(
        "hosted-session-saved",
        sid=gh_sid,
        sub=state.github_oauth_subject(88),
        email="oauth2@acme.io",
    )
    state.get_session().connection = {
        "token": "session_saved_private_pat",
        "token_kind": "explicit",
        "owner": "acme",
        "repo": "private-app",
    }
    assert client_from_session().token == "session_saved_private_pat"
    assert client_from_session(token="explicit_wins").token == "explicit_wins"

    # Without an explicit saved token, OAuth still beats the hosted public PAT.
    state.get_session().connection = {"owner": "acme", "repo": "public-app"}
    assert client_from_session().token == "gho_oauth_lower_priority"

    # OAuth/hosted tokens left on the session without token_kind=explicit are ignored.
    state.get_session().connection = {
        "token": "hosted_public_pat",
        "token_kind": "other",
        "owner": "acme",
        "repo": "public-app",
    }
    assert client_from_session().token == "gho_oauth_lower_priority"


def test_hosted_mode_session_saved_token_beats_hosted_for_email_user(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    monkeypatch.setenv("HOSTED_GITHUB_PUBLIC_TOKEN", "hosted_public_pat")
    state.set_current_session("hosted-email-saved")
    email_sid = state.new_oauth_sid()
    state.bind_or_verify_oauth(
        "hosted-email-saved",
        sid=email_sid,
        sub=state.email_oauth_subject("ops@acme.io"),
        email="ops@acme.io",
    )
    client = client_from_session()
    assert client.token == "hosted_public_pat"
    assert client.suggest_github_signin is True
    # Plain hosted token must not be persisted; email 404 advice stays on later calls.
    state.get_session().connection = {"owner": "acme", "repo": "public-app"}
    assert client_from_session().suggest_github_signin is True
    state.get_session().connection = {"token": "user_private_pat", "token_kind": "explicit"}
    assert client_from_session().token == "user_private_pat"
    assert client_from_session().suggest_github_signin is True


def test_local_mode_ignores_hosted_github_public_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.setenv("HOSTED_GITHUB_PUBLIC_TOKEN", "hosted_public_pat_local_ignored")
    state.set_current_session("local-no-hosted-fallback")
    from codebase_diagnostics_mcp.github_client import resolve_token

    assert resolve_token(None) is None
    assert client_from_session().token is None


def test_local_mode_still_allows_env_github_token_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    monkeypatch.setenv("GH_TOKEN", "env_gh_local_ok")
    monkeypatch.setenv("HOSTED_GITHUB_PUBLIC_TOKEN", "hosted_should_not_win_locally")
    state.set_current_session("local-fallback")
    assert client_from_session().token == "env_gh_local_ok"


def test_github_404_for_email_users_suggests_github_signin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from codebase_diagnostics_mcp.github_client import GitHubClient, GitHubError

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"message": "Not Found"})

    client = GitHubClient(
        token="hosted_public_pat",
        transport=httpx.MockTransport(handler),
        suggest_github_signin=True,
    )
    with pytest.raises(GitHubError) as excinfo:
        client.get("/repos/acme/private-thing")
    msg = str(excinfo.value)
    assert "404" in msg
    assert "sign in with GitHub or pass a read-only token" in msg
    assert "hosted_public_pat" not in msg


def test_remote_email_hosted_token_first_404_suggests_github_signin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Live regression: email sign-in + hosted public PAT + nonexistent repo.

    On 919b6f8 the *first* 404 returned the generic "pass a read-only token…"
    fallback because ``suggest_github_signin`` was not set on the hosted-token
    path. Remote mode must advise GitHub sign-in whenever the request is not
    using a repo-scoped GitHub OAuth token.
    """
    from codebase_diagnostics_mcp.github_client import GitHubClient, GitHubError

    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    monkeypatch.setenv("HOSTED_GITHUB_PUBLIC_TOKEN", "hosted_public_pat")
    state.set_current_session("email-hosted-first-404")
    email_sid = state.new_oauth_sid()
    state.bind_or_verify_oauth(
        "email-hosted-first-404",
        sid=email_sid,
        sub=state.email_oauth_subject("ops@acme.io"),
        email="ops@acme.io",
    )
    # Fresh session: no connection dict, no prior tool call — first resolve.
    assert state.get_session().connection is None

    client = client_from_session()
    assert client.token == "hosted_public_pat"
    assert client.user_oauth is False
    assert client.suggest_github_signin is True

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"message": "Not Found"})

    live = GitHubClient(
        token=client.token,
        transport=httpx.MockTransport(handler),
        user_oauth=client.user_oauth,
        suggest_github_signin=client.suggest_github_signin,
    )
    with pytest.raises(GitHubError) as excinfo:
        live.get("/repos/acme/does-not-exist")
    msg = str(excinfo.value)
    assert "404" in msg
    assert "sign in with GitHub or pass a read-only token" in msg
    assert "pass a read-only token that has access to it" not in msg
    assert "hosted_public_pat" not in msg


def test_github_404_for_github_oauth_users_does_not_nudge_signin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from codebase_diagnostics_mcp.github_client import GitHubClient, GitHubError

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"message": "Not Found"})

    client = GitHubClient(
        token="gho_repo_scoped_token",
        transport=httpx.MockTransport(handler),
        user_oauth=True,
        suggest_github_signin=False,
    )
    with pytest.raises(GitHubError) as excinfo:
        client.get("/repos/acme/missing")
    msg = str(excinfo.value)
    assert "404" in msg
    assert "sign in with GitHub" not in msg
    assert "read-only token that has access" in msg
    assert "gho_repo_scoped_token" not in msg


def test_legacy_identity_only_oauth_token_ignored_until_reconsent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    monkeypatch.setenv("HOSTED_GITHUB_PUBLIC_TOKEN", "hosted_public_pat")
    gh_sid = state.new_oauth_sid()
    github_oauth.store_github_token(
        identity="github:55",
        sid=gh_sid,
        access_token="gho_identity_only_legacy",
        scope="read:user,user:email",
        github_id=55,
        github_login="legacy-user",
        email="legacy@acme.io",
        company="Acme",
    )
    assert github_oauth.get_github_token_for_identity("github:55", sid=gh_sid) is None
    assert github_oauth.get_github_token_for_identity(
        "github:55", sid=gh_sid, require_repo=False
    ) == ("gho_identity_only_legacy")
    meta = github_oauth.peek_github_token_meta("github:55", sid=gh_sid)
    assert meta is not None
    assert "read:user" in meta["scope"]
    assert not github_oauth.scopes_include_repo(meta["scope"])

    from codebase_diagnostics_mcp.github_client import resolve_token

    # Identity-only grant is skipped; remote resolve falls through to hosted public PAT.
    assert resolve_token(None, identity="github:55", sid=gh_sid) == "hosted_public_pat"
    state.set_current_session("legacy-identity-only")
    state.bind_or_verify_oauth(
        "legacy-identity-only",
        sid=gh_sid,
        sub=state.github_oauth_subject(55),
        email="legacy@acme.io",
    )
    client = client_from_session()
    assert client.token == "hosted_public_pat"
    assert client.suggest_github_signin is True
    assert client.user_oauth is False


def test_user_oauth_token_refuses_non_get_methods() -> None:
    from codebase_diagnostics_mcp.github_client import GitHubClient, GitHubError

    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.method)
        return httpx.Response(200, json={"data": {}})

    client = GitHubClient(
        token="gho_user_oauth_token",
        transport=httpx.MockTransport(handler),
        user_oauth=True,
    )
    with pytest.raises(GitHubError) as excinfo:
        client.graphql("query { viewer { login } }")
    assert "Refusing non-GET" in str(excinfo.value)
    assert "gho_user_oauth_token" not in str(excinfo.value)
    assert calls == []

    # GET still works.
    assert client.get("/user") == {"data": {}}
    assert calls == ["GET"]


def _start_github_pending(monkeypatch: pytest.MonkeyPatch) -> tuple[str, str, list[tuple[bytes, bytes]]]:
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_ID", "gh-client")
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_SECRET", "gh-secret")
    reg = _register_client()
    _, challenge = _pkce_pair()
    csrf_headers, csrf_qs, csrf_token = _csrf_bits()
    body = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256&state=mcp-csrf{csrf_qs}"
    ).encode()
    start = asyncio.run(
        oauth_github_start(
            _request(
                "/oauth/github/start",
                method="POST",
                body=body,
                content_type="application/x-www-form-urlencoded",
                headers=csrf_headers,
            )
        )
    )
    qs = parse_qs(urlparse(_success_redirect_url(start)).query)
    return qs["state"][0], csrf_token, csrf_headers


def test_github_callback_rejects_missing_csrf_cookie(monkeypatch: pytest.MonkeyPatch) -> None:
    gh_state, _csrf_token, _headers = _start_github_pending(monkeypatch)
    resp = asyncio.run(
        oauth_github_callback(
            _request("/oauth/github/callback", query=f"code=gh-code&state={gh_state}")
        )
    )
    assert resp.status_code == 403
    assert b"CSRF" in resp.body


def test_github_callback_rejects_mismatched_csrf_cookie(monkeypatch: pytest.MonkeyPatch) -> None:
    gh_state, _csrf_token, _headers = _start_github_pending(monkeypatch)
    bad_cookie = [(b"cookie", f"{CSRF_COOKIE_NAME}=totally-different-csrf-token-value".encode("ascii"))]
    resp = asyncio.run(
        oauth_github_callback(
            _request(
                "/oauth/github/callback",
                query=f"code=gh-code&state={gh_state}",
                headers=bad_cookie,
            )
        )
    )
    assert resp.status_code == 403
    assert b"CSRF" in resp.body


def test_github_oauth_pkce_and_csrf_success_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_ID", "gh-client")
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_SECRET", "gh-secret")
    captured: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and "login/oauth/access_token" in str(request.url):
            captured["body"] = request.content.decode()
            return httpx.Response(
                200,
                json={
                    "access_token": "gho_pkce_token",
                    "token_type": "bearer",
                    "scope": "repo,read:user,user:email",
                },
            )
        if request.url.path == "/user":
            return httpx.Response(200, json={"login": "pkce-user", "id": 99, "email": None, "company": "Co"})
        if request.url.path == "/user/emails":
            return httpx.Response(
                200,
                json=[{"email": "pkce@acme.io", "primary": True, "verified": True}],
            )
        if request.url.path == "/user/orgs":
            return httpx.Response(200, json=[])
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    real_async_client = httpx.AsyncClient

    def fake_async_client(*args: Any, **kwargs: Any):
        kwargs.pop("transport", None)
        return real_async_client(*args, transport=transport, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", fake_async_client)

    reg = _register_client()
    _, challenge = _pkce_pair()
    csrf_headers, csrf_qs, _ = _csrf_bits()
    body = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256&state=mcp-pkce{csrf_qs}"
    ).encode()
    start = asyncio.run(
        oauth_github_start(
            _request(
                "/oauth/github/start",
                method="POST",
                body=body,
                content_type="application/x-www-form-urlencoded",
                headers=csrf_headers,
            )
        )
    )
    qs = parse_qs(urlparse(_success_redirect_url(start)).query)
    assert qs["code_challenge_method"] == ["S256"]
    assert "code_challenge" in qs
    assert "repo" in qs["scope"][0].split()
    assert "public_repo" not in qs["scope"][0]
    gh_state = qs["state"][0]
    pending = github_oauth.peek_pending_login(gh_state)
    assert pending is not None
    assert pending.csrf_token
    assert pending.github_code_verifier
    assert oauth.pkce_challenge_s256(pending.github_code_verifier) == qs["code_challenge"][0]

    cb = asyncio.run(
        oauth_github_callback(
            _request(
                "/oauth/github/callback",
                query=f"code=gh-code-pkce&state={gh_state}",
                headers=csrf_headers,
            )
        )
    )
    assert cb.status_code == 302
    assert "code_verifier=" in captured["body"]
    mcp_code = parse_qs(urlparse(cb.headers["location"]).query)["code"][0]
    gh_sid = _auth_code_sid(mcp_code)
    assert github_oauth.get_github_token_for_identity("github:99", sid=gh_sid) == "gho_pkce_token"
    assert github_oauth.get_github_token_for_identity("pkce@acme.io", sid=gh_sid) is None
    meta = github_oauth.peek_github_token_meta("github:99", sid=gh_sid)
    assert meta is not None
    assert github_oauth.scopes_include_repo(meta["scope"])


def test_github_callback_stores_identity_only_grant_but_api_ignores_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Legacy/partial consent without ``repo`` is stored but not used for API calls."""
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_ID", "gh-client")
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_SECRET", "gh-secret")
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    monkeypatch.setenv("HOSTED_GITHUB_PUBLIC_TOKEN", "hosted_public_pat")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and "login/oauth/access_token" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "access_token": "gho_no_repo_grant",
                    "token_type": "bearer",
                    "scope": "read:user,user:email",
                },
                headers={"X-OAuth-Scopes": "read:user, user:email"},
            )
        if request.url.path == "/user":
            return httpx.Response(
                200,
                json={"login": "partial", "id": 101, "email": None, "company": "Co"},
                headers={"X-OAuth-Scopes": "read:user, user:email"},
            )
        if request.url.path == "/user/emails":
            return httpx.Response(
                200,
                json=[{"email": "partial@acme.io", "primary": True, "verified": True}],
            )
        if request.url.path == "/user/orgs":
            return httpx.Response(200, json=[])
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    real_async_client = httpx.AsyncClient

    def fake_async_client(*args: Any, **kwargs: Any):
        kwargs.pop("transport", None)
        return real_async_client(*args, transport=transport, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", fake_async_client)
    gh_state, _csrf, csrf_headers = _start_github_pending(monkeypatch)
    cb = asyncio.run(
        oauth_github_callback(
            _request(
                "/oauth/github/callback",
                query=f"code=gh-code-partial&state={gh_state}",
                headers=csrf_headers,
            )
        )
    )
    assert cb.status_code == 302
    mcp_code = parse_qs(urlparse(cb.headers["location"]).query)["code"][0]
    gh_sid = _auth_code_sid(mcp_code)
    meta = github_oauth.peek_github_token_meta("github:101", sid=gh_sid)
    assert meta is not None
    assert meta["has_token"] is True
    assert not github_oauth.scopes_include_repo(meta["scope"])
    assert github_oauth.get_github_token_for_identity("github:101", sid=gh_sid) is None
    state.set_current_session("partial-grant")
    state.bind_or_verify_oauth(
        "partial-grant",
        sid=gh_sid,
        sub=state.github_oauth_subject(101),
        email="partial@acme.io",
    )
    assert client_from_session().token == "hosted_public_pat"


def test_missing_oauth_scopes_mean_not_granted(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_ID", "gh-client")
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_SECRET", "gh-secret")
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    monkeypatch.setenv("HOSTED_GITHUB_PUBLIC_TOKEN", "hosted_public_pat")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and "login/oauth/access_token" in str(request.url):
            # No scope field and no X-OAuth-Scopes on the exchange response.
            return httpx.Response(
                200,
                json={"access_token": "gho_missing_scopes", "token_type": "bearer"},
            )
        if request.url.path == "/user":
            # Missing X-OAuth-Scopes on /user as well → treat as NOT granted.
            return httpx.Response(200, json={"login": "noscope", "id": 202, "email": None, "company": "Co"})
        if request.url.path == "/user/emails":
            return httpx.Response(
                200,
                json=[{"email": "noscope@acme.io", "primary": True, "verified": True}],
            )
        if request.url.path == "/user/orgs":
            return httpx.Response(200, json=[])
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    real_async_client = httpx.AsyncClient

    def fake_async_client(*args: Any, **kwargs: Any):
        kwargs.pop("transport", None)
        return real_async_client(*args, transport=transport, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", fake_async_client)
    gh_state, _csrf, csrf_headers = _start_github_pending(monkeypatch)
    cb = asyncio.run(
        oauth_github_callback(
            _request(
                "/oauth/github/callback",
                query=f"code=gh-code-noscope&state={gh_state}",
                headers=csrf_headers,
            )
        )
    )
    assert cb.status_code == 302
    mcp_code = parse_qs(urlparse(cb.headers["location"]).query)["code"][0]
    gh_sid = _auth_code_sid(mcp_code)
    meta = github_oauth.peek_github_token_meta("github:202", sid=gh_sid)
    assert meta is not None
    assert meta["scope"] == ""
    assert not github_oauth.scopes_include_repo(meta["scope"])
    assert github_oauth.get_github_token_for_identity("github:202", sid=gh_sid) is None
    state.set_current_session("missing-scopes")
    state.bind_or_verify_oauth(
        "missing-scopes",
        sid=gh_sid,
        sub=state.github_oauth_subject(202),
        email="noscope@acme.io",
    )
    assert client_from_session().token == "hosted_public_pat"


def test_user_x_oauth_scopes_header_updates_granted_scopes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_ID", "gh-client")
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_SECRET", "gh-secret")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and "login/oauth/access_token" in str(request.url):
            return httpx.Response(
                200,
                json={"access_token": "gho_from_user_header", "token_type": "bearer"},
            )
        if request.url.path == "/user":
            return httpx.Response(
                200,
                json={"login": "hdr", "id": 303, "email": None, "company": "Co"},
                headers={"X-OAuth-Scopes": "repo, read:user, user:email"},
            )
        if request.url.path == "/user/emails":
            return httpx.Response(
                200,
                json=[{"email": "hdr@acme.io", "primary": True, "verified": True}],
            )
        if request.url.path == "/user/orgs":
            return httpx.Response(200, json=[])
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    real_async_client = httpx.AsyncClient

    def fake_async_client(*args: Any, **kwargs: Any):
        kwargs.pop("transport", None)
        return real_async_client(*args, transport=transport, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", fake_async_client)
    gh_state, _csrf, csrf_headers = _start_github_pending(monkeypatch)
    cb = asyncio.run(
        oauth_github_callback(
            _request(
                "/oauth/github/callback",
                query=f"code=gh-code-hdr&state={gh_state}",
                headers=csrf_headers,
            )
        )
    )
    assert cb.status_code == 302
    mcp_code = parse_qs(urlparse(cb.headers["location"]).query)["code"][0]
    gh_sid = _auth_code_sid(mcp_code)
    meta = github_oauth.peek_github_token_meta("github:303", sid=gh_sid)
    assert meta is not None
    assert github_oauth.scopes_include_repo(meta["scope"])
    assert github_oauth.get_github_token_for_identity("github:303", sid=gh_sid) == (
        "gho_from_user_header"
    )
