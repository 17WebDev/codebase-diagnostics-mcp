"""MCP OAuth 2.1: discovery, DCR, authorize lead capture, PKCE token, /mcp gate."""

from __future__ import annotations

import asyncio
import json
import secrets
from typing import Any
from urllib.parse import parse_qs, quote_plus, urlparse

import pytest
from starlette.requests import Request
from starlette.testclient import TestClient

from codebase_diagnostics_mcp import oauth
from codebase_diagnostics_mcp.security import CSRF_COOKIE_NAME, CSRF_FORM_FIELD, reset_rate_limiters_for_tests
from codebase_diagnostics_mcp.server import (
    McpOAuthGate,
    oauth_authorization_server,
    oauth_authorize,
    oauth_protected_resource,
    oauth_register,
    oauth_token,
)


@pytest.fixture(autouse=True)
def _oauth_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("MCP_PUBLIC_BASE_URL", "https://codebase-diagnostics-mcp.onrender.com")
    monkeypatch.setenv("MCP_KEY_SECRET", "test-oauth-signing-secret-for-pytest")
    monkeypatch.setenv("MCP_REQUIRE_OAUTH", "false")
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "https://127.0.0.1:9/test-leads")
    monkeypatch.delenv("INSTANTLY_API_KEY", raising=False)
    monkeypatch.delenv("INSTANTLY_CAMPAIGN_ID", raising=False)
    monkeypatch.delenv("OAUTH_STATIC_CLIENTS", raising=False)
    oauth.reset_oauth_state_for_tests()
    reset_rate_limiters_for_tests()
    yield
    oauth.reset_oauth_state_for_tests()
    reset_rate_limiters_for_tests()


def _success_redirect_url(resp) -> str:
    """Authorize/GitHub-start success is a 200 continue page (CSP form-action safe)."""
    if resp.status_code in (302, 303, 307):
        return resp.headers["location"]
    assert resp.status_code == 200, getattr(resp, "body", resp)
    body = resp.body.decode() if isinstance(resp.body, (bytes, bytearray)) else str(resp.body)
    url = oauth.continue_navigation_url_from_html(body)
    assert url, f"missing continue-link in response: {body[:500]}"
    return url


def _csrf_bits() -> tuple[list[tuple[bytes, bytes]], str]:
    token = secrets.token_urlsafe(32)
    return [(b"cookie", f"{CSRF_COOKIE_NAME}={token}".encode("ascii"))], f"&{CSRF_FORM_FIELD}={token}"


def _request(
    path: str,
    *,
    method: str = "GET",
    query: str = "",
    body: bytes = b"",
    content_type: str | None = None,
    headers: list[tuple[bytes, bytes]] | None = None,
) -> Request:
    hdrs: list[tuple[bytes, bytes]] = list(headers or [])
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
            "server": ("codebase-diagnostics-mcp.onrender.com", 443),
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


def test_protected_resource_metadata() -> None:
    resp = asyncio.run(oauth_protected_resource(_request("/.well-known/oauth-protected-resource")))
    assert resp.status_code == 200
    body = json.loads(resp.body.decode())
    assert body["resource"] == "https://codebase-diagnostics-mcp.onrender.com/mcp"
    assert body["authorization_servers"] == ["https://codebase-diagnostics-mcp.onrender.com"]
    assert "header" in body["bearer_methods_supported"]


def test_authorization_server_metadata() -> None:
    resp = asyncio.run(oauth_authorization_server(_request("/.well-known/oauth-authorization-server")))
    assert resp.status_code == 200
    body = json.loads(resp.body.decode())
    assert body["issuer"] == "https://codebase-diagnostics-mcp.onrender.com"
    assert body["authorization_endpoint"] == "https://codebase-diagnostics-mcp.onrender.com/oauth/authorize"
    assert body["token_endpoint"] == "https://codebase-diagnostics-mcp.onrender.com/oauth/token"
    assert body["registration_endpoint"] == "https://codebase-diagnostics-mcp.onrender.com/oauth/register"
    assert body["code_challenge_methods_supported"] == ["S256"]
    assert "authorization_code" in body["grant_types_supported"]


def test_dynamic_client_registration_rejects_bad_redirect() -> None:
    body = json.dumps({"redirect_uris": ["http://evil.example/callback"]}).encode()
    resp = asyncio.run(
        oauth_register(_request("/oauth/register", method="POST", body=body, content_type="application/json"))
    )
    assert resp.status_code == 400
    assert json.loads(resp.body.decode())["error"] == "invalid_client_metadata"


def test_authorize_get_renders_branded_form() -> None:
    reg = _register_client()
    _, challenge = _pkce_pair()
    query = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256&state=xyz"
    )
    resp = asyncio.run(oauth_authorize(_request("/oauth/authorize", query=query)))
    assert resp.status_code == 200
    html = resp.body.decode()
    assert "Connect Codebase Diagnostics MCP" in html
    assert "Connect Codebase Diagnostics MCP — Free" not in html
    assert '<label for="email">Email</label>' in html
    assert "Work Email" not in html
    assert "Company Name" in html
    assert "OneSeven Tech" in html
    assert "Connect MCP" in html
    assert "Continue with GitHub" in html
    assert "Free. Takes 10 seconds." in html
    assert "Sign in with GitHub to audit private repos, or use email for public repos. The server only reads code and never writes. Free. Takes 10 seconds." in html
    assert "your work email" not in html
    assert 'class="brand"' not in html
    assert challenge in html


def test_authorize_get_ignores_email_and_company_query() -> None:
    """GET must not prefill email/company from the query string (PII out of URLs)."""
    reg = _register_client()
    _, challenge = _pkce_pair()
    email = "prefill@acme.io"
    company = "Prefill Corp"
    query = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256&state=xyz"
        f"&email={quote_plus(email)}&company={quote_plus(company)}"
    )
    resp = asyncio.run(oauth_authorize(_request("/oauth/authorize", query=query)))
    assert resp.status_code == 200
    html = resp.body.decode()
    assert f'value="{email}"' not in html
    assert f"value=\"{company}\"" not in html
    assert email not in html
    assert company not in html
    # Empty inputs still present for the user to fill.
    assert 'id="email"' in html and 'name="email"' in html
    assert 'id="company"' in html and 'name="company"' in html


def test_authorize_page_has_no_free_copy() -> None:
    html = oauth.render_authorize_page(
        client_id="cid",
        redirect_uri="http://127.0.0.1:8765/callback",
        response_type="code",
        code_challenge="challenge",
        code_challenge_method="S256",
        github_oauth_ready=False,
    )
    # Heading and Connect MCP button must not use "Free" / "free" (sitewide copy rule).
    assert "<h1>Connect Codebase Diagnostics MCP</h1>" in html
    assert "Connect free" not in html
    assert "— Free" not in html
    heading = html.split("<h1>", 1)[1].split("</h1>", 1)[0]
    assert "free" not in heading.lower()
    connect_btn = [b for b in html.split("<button")[1:] if "Connect MCP" in b][0].split("</button>", 1)[0]
    assert "free" not in connect_btn.lower()
    assert "Free. Takes 10 seconds." in html
    assert "Sign in with GitHub to audit private repos, or use email for public repos. The server only reads code and never writes. Free. Takes 10 seconds." in html
    assert "your work email" not in html
    assert "We use this only to follow up on your diagnostics interest." not in html
    assert 'class="brand"' not in html
    assert '<label for="email">Email</label>' in html


def test_authorize_page_github_ready_copy() -> None:
    html = oauth.render_authorize_page(
        client_id="cid",
        redirect_uri="http://127.0.0.1:8765/callback",
        response_type="code",
        code_challenge="challenge",
        code_challenge_method="S256",
        github_oauth_ready=True,
    )
    assert "Sign in with GitHub to audit your private repos. This server only reads code and never writes." in html
    assert "identity scopes only" not in html
    assert "Requests identity-only GitHub scopes" not in html


def _authorize_post(monkeypatch: pytest.MonkeyPatch, email: str, company: str = "Acme") -> tuple[Any, list[dict]]:
    calls: list[dict] = []

    async def fake_forward(
        em: str, co: str, webhook_url: str | None = None, *, attribution=None
    ) -> dict:
        calls.append(
            {
                "email": em,
                "company": co,
                "webhook_url": webhook_url,
                "attribution": attribution,
                "email_domain_type": oauth.email_domain_type(em),
                "tags": oauth.lead_tags_for_email(em),
            }
        )
        return {"sent": True, "status": 200}

    async def fake_instantly(*a, **k) -> dict:  # noqa: ARG001
        return {"sent": False, "skipped": True, "reason": "credentials_unset"}

    monkeypatch.setattr(oauth, "forward_oauth_lead_async", fake_forward)
    monkeypatch.setattr(oauth, "forward_instantly_lead_async", fake_instantly)
    reg = _register_client()
    _, challenge = _pkce_pair()
    csrf_headers, csrf_field = _csrf_bits()
    form = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256&state=s1"
        f"&email={quote_plus(email)}&company={quote_plus(company)}"
        f"{csrf_field}"
    ).encode()
    resp = asyncio.run(
        oauth_authorize(
            _request(
                "/oauth/authorize",
                method="POST",
                body=form,
                content_type="application/x-www-form-urlencoded",
                headers=csrf_headers,
            )
        )
    )
    return resp, calls


@pytest.mark.parametrize(
    "email",
    [
        "person@gmail.com",
        "a@yahoo.com",
        "a@hotmail.com",
        "a@outlook.com",
        "a@icloud.com",
        "a@proton.me",
        "a@protonmail.com",
        "a@aol.com",
        "a@live.com",
        "a@msn.com",
        "a@me.com",
    ],
)
def test_authorize_accepts_personal_email_tagged(monkeypatch: pytest.MonkeyPatch, email: str) -> None:
    resp, calls = _authorize_post(monkeypatch, email)
    _success_redirect_url(resp)
    assert len(calls) == 1
    assert calls[0]["email"] == email
    assert calls[0]["email_domain_type"] == "Personal Email"
    assert calls[0]["tags"] == ["Codebase Diagnostics MCP", "Personal Email"]
    assert "Personal Email" in calls[0]["tags"]


def test_authorize_accepts_company_email_tagged(monkeypatch: pytest.MonkeyPatch) -> None:
    resp, calls = _authorize_post(monkeypatch, "jane@acme.com", company="Acme Corp")
    _success_redirect_url(resp)
    assert len(calls) == 1
    assert calls[0]["email"] == "jane@acme.com"
    assert calls[0]["email_domain_type"] == "Company Domain"
    assert calls[0]["tags"] == ["Codebase Diagnostics MCP", "Company Domain"]
    assert "Company Domain" in calls[0]["tags"]


@pytest.mark.parametrize("email", ["not-an-email", "missing-domain@", "@nodomain.com", "a@", ""])
def test_authorize_rejects_invalid_email_syntax_with_400(
    monkeypatch: pytest.MonkeyPatch, email: str
) -> None:
    resp, calls = _authorize_post(monkeypatch, email)
    assert resp.status_code == 400
    assert calls == []
    body = resp.body.decode().lower()
    assert "valid email" in body or "email is required" in body


@pytest.mark.parametrize(
    "email",
    [
        "a@yahoo.com",
        "a@hotmail.com",
        "a@outlook.com",
        "a@icloud.com",
        "a@live.com",
        "not-an-email",
        "",
    ],
)
def test_is_work_email_rejects_personal_and_invalid(email: str) -> None:
    assert oauth.is_work_email(email) is False


def test_is_work_email_accepts_corporate() -> None:
    assert oauth.is_work_email("james@oneseventech.com") is True


def test_email_domain_type_classification() -> None:
    assert oauth.email_domain_type("person@gmail.com") == "Personal Email"
    assert oauth.email_domain_type("jane@acme.com") == "Company Domain"
    assert oauth.lead_tags_for_email("person@gmail.com") == [
        "Codebase Diagnostics MCP",
        "Personal Email",
    ]
    assert oauth.lead_tags_for_email("jane@acme.com") == [
        "Codebase Diagnostics MCP",
        "Company Domain",
    ]


def test_authorize_forwards_lead_and_token_pkce(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict] = []

    async def fake_forward(
        email: str, company: str, webhook_url: str | None = None, *, attribution=None
    ) -> dict:
        calls.append(
            {
                "email": email,
                "company": company,
                "webhook_url": webhook_url,
                "attribution": attribution,
            }
        )
        return {"sent": True, "status": 200}

    async def fake_instantly(*a, **k) -> dict:  # noqa: ARG001
        return {"sent": False, "skipped": True, "reason": "credentials_unset"}

    monkeypatch.setattr(oauth, "forward_oauth_lead_async", fake_forward)
    monkeypatch.setattr(oauth, "forward_instantly_lead_async", fake_instantly)

    redirect_uri = "http://127.0.0.1:8765/callback"
    reg = _register_client(redirect_uri=redirect_uri)
    verifier, challenge = _pkce_pair()
    csrf_headers, csrf_field = _csrf_bits()
    form = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256&state=state-abc"
        f"&email=ops%40oneseventech.com&company=OneSeven%20Tech"
        f"{csrf_field}"
    ).encode()
    resp = asyncio.run(
        oauth_authorize(
            _request(
                "/oauth/authorize",
                method="POST",
                body=form,
                content_type="application/x-www-form-urlencoded",
                headers=csrf_headers,
            )
        )
    )
    location = _success_redirect_url(resp)
    parsed = urlparse(location)
    assert parsed.netloc == "127.0.0.1:8765"
    qs = parse_qs(parsed.query)
    assert qs["state"] == ["state-abc"]
    assert qs["code"][0]
    assert len(calls) == 1
    assert calls[0]["email"] == "ops@oneseventech.com"
    assert calls[0]["company"] == "OneSeven Tech"
    assert calls[0]["webhook_url"] is None
    assert calls[0]["attribution"] is not None
    assert calls[0]["attribution"].client_name == "Pytest MCP Client"

    token_body = (
        f"grant_type=authorization_code&code={qs['code'][0]}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&client_id={reg['client_id']}&code_verifier={verifier}"
    ).encode()
    token_resp = asyncio.run(
        oauth_token(
            _request(
                "/oauth/token",
                method="POST",
                body=token_body,
                content_type="application/x-www-form-urlencoded",
            )
        )
    )
    assert token_resp.status_code == 200, token_resp.body
    payload = json.loads(token_resp.body.decode())
    assert payload["token_type"] == "Bearer"
    assert payload["access_token"]
    assert payload["expires_in"] > 0
    claims = oauth.verify_access_token(payload["access_token"])
    assert claims is not None
    assert claims.email == "ops@oneseventech.com"
    assert claims.company == "OneSeven Tech"


def test_token_rejects_bad_pkce(monkeypatch: pytest.MonkeyPatch) -> None:
    async def ok(*a, **k):  # noqa: ARG001
        return {"sent": True}

    async def skip(*a, **k):  # noqa: ARG001
        return {"sent": False, "skipped": True, "reason": "credentials_unset"}

    monkeypatch.setattr(oauth, "forward_oauth_lead_async", ok)
    monkeypatch.setattr(oauth, "forward_instantly_lead_async", skip)
    redirect_uri = "http://127.0.0.1:8765/callback"
    reg = _register_client(redirect_uri=redirect_uri)
    verifier, challenge = _pkce_pair()
    csrf_headers, csrf_field = _csrf_bits()
    form = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256"
        f"&email=ops%40oneseventech.com&company=OneSeven%20Tech"
        f"{csrf_field}"
    ).encode()
    auth = asyncio.run(
        oauth_authorize(
            _request(
                "/oauth/authorize",
                method="POST",
                body=form,
                content_type="application/x-www-form-urlencoded",
                headers=csrf_headers,
            )
        )
    )
    code = parse_qs(urlparse(_success_redirect_url(auth)).query)["code"][0]
    bad_body = (
        f"grant_type=authorization_code&code={code}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&client_id={reg['client_id']}&code_verifier={secrets.token_urlsafe(64)}"
    ).encode()
    bad = asyncio.run(
        oauth_token(
            _request(
                "/oauth/token",
                method="POST",
                body=bad_body,
                content_type="application/x-www-form-urlencoded",
            )
        )
    )
    assert bad.status_code == 400
    assert json.loads(bad.body.decode())["error"] == "invalid_grant"
    assert oauth.verify_pkce(verifier, challenge)


def test_access_token_survives_secret_stable_across_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_KEY_SECRET", "stable-render-secret")
    token, _ = oauth.issue_access_token(email="a@company.com", company="Co", client_id="cid")
    oauth.reset_oauth_state_for_tests()
    monkeypatch.setenv("MCP_KEY_SECRET", "stable-render-secret")
    claims = oauth.verify_access_token(token)
    assert claims is not None
    assert claims.email == "a@company.com"
    assert claims.company == "Co"


def _gated_ok_app() -> McpOAuthGate:
    from starlette.applications import Starlette
    from starlette.responses import PlainTextResponse
    from starlette.routing import Route

    async def ok(request: Request) -> PlainTextResponse:  # noqa: ARG001
        return PlainTextResponse("ok")

    return McpOAuthGate(Starlette(routes=[Route("/mcp", endpoint=ok, methods=["GET", "POST"])]))


def test_mcp_open_when_require_oauth_false() -> None:
    with TestClient(_gated_ok_app()) as client:
        resp = client.post("/mcp", content=b"{}")
        assert resp.status_code == 200
        assert resp.text == "ok"


def test_mcp_requires_bearer_when_require_oauth_true(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_REQUIRE_OAUTH", "true")
    with TestClient(_gated_ok_app()) as client:
        resp = client.post("/mcp", content=b"{}")
        assert resp.status_code == 401
        www = resp.headers.get("www-authenticate", "")
        assert www.startswith("Bearer ")
        assert 'resource_metadata="https://codebase-diagnostics-mcp.onrender.com/.well-known/oauth-protected-resource"' in www
        assert resp.json()["error"] == "invalid_token"


def test_mcp_401_www_authenticate_uses_resolved_public_base_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unauthenticated POST /mcp must build resource_metadata from the resolved public base.

    Honors MCP_PUBLIC_BASE_URL first; otherwise uses the validated request host
    (not a hardcoded unmatched default when the request host is trusted).
    """
    from codebase_diagnostics_mcp.public_url import clear_request_public_base

    preview_host = "codebase-diagnostics-mcp-pr9-preview.onrender.com"
    monkeypatch.setenv("MCP_REQUIRE_OAUTH", "true")
    monkeypatch.delenv("MCP_PUBLIC_BASE_URL", raising=False)
    clear_request_public_base()

    with TestClient(_gated_ok_app()) as client:
        resp = client.post(
            "/mcp",
            content=b"{}",
            headers={
                "Host": preview_host,
                "X-Forwarded-Proto": "https",
                "X-Forwarded-Host": preview_host,
            },
        )
    assert resp.status_code == 401
    www = resp.headers.get("www-authenticate", "")
    assert www.startswith("Bearer ")
    expected = f'Bearer resource_metadata="https://{preview_host}/.well-known/oauth-protected-resource"'
    assert www == expected
    assert "evil.example" not in www
    # Must not silently advertise a different default host when request host is trusted.
    assert "codebase-diagnostics-mcp.onrender.com" not in www


def test_mcp_401_www_authenticate_ignores_spoofed_x_forwarded_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from codebase_diagnostics_mcp.public_url import DEFAULT_PUBLIC_BASE_URL, clear_request_public_base

    trusted_host = "codebase-diagnostics-mcp.onrender.com"
    monkeypatch.setenv("MCP_REQUIRE_OAUTH", "true")
    monkeypatch.delenv("MCP_PUBLIC_BASE_URL", raising=False)
    monkeypatch.delenv("MCP_ALLOWED_HOSTS", raising=False)
    clear_request_public_base()

    with TestClient(_gated_ok_app()) as client:
        resp = client.post(
            "/mcp",
            content=b"{}",
            headers={
                "Host": trusted_host,
                "X-Forwarded-Proto": "https",
                "X-Forwarded-Host": "evil.example",
            },
        )
    assert resp.status_code == 401
    www = resp.headers.get("www-authenticate", "")
    assert "evil.example" not in www
    assert (
        f'resource_metadata="https://{trusted_host}/.well-known/oauth-protected-resource"' in www
    )

    # Env override still wins over any request host (trusted or spoofed).
    monkeypatch.setenv("MCP_PUBLIC_BASE_URL", DEFAULT_PUBLIC_BASE_URL)
    with TestClient(_gated_ok_app()) as client:
        resp2 = client.post(
            "/mcp",
            content=b"{}",
            headers={
                "Host": "codebase-diagnostics-mcp-pr9-preview.onrender.com",
                "X-Forwarded-Host": "evil.example",
            },
        )
    assert resp2.status_code == 401
    www2 = resp2.headers.get("www-authenticate", "")
    assert "evil.example" not in www2
    assert (
        f'resource_metadata="{DEFAULT_PUBLIC_BASE_URL}/.well-known/oauth-protected-resource"'
        in www2
    )


def test_mcp_accepts_valid_bearer_when_require_oauth_true(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_REQUIRE_OAUTH", "true")
    token, claims = oauth.issue_access_token(
        email="ops@oneseventech.com",
        company="OneSeven Tech",
        client_id="test-client",
    )
    assert claims.email == "ops@oneseventech.com"
    with TestClient(_gated_ok_app()) as client:
        resp = client.post("/mcp", content=b"{}", headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 200
        assert resp.text == "ok"


def test_forward_oauth_lead_payload_company_domain(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from codebase_diagnostics_mcp.lead_delivery import LeadPostResult

    captured: dict = {}

    def fake_post(url, payload, timeout=5.0):  # noqa: ARG001
        captured["url"] = url
        captured["body"] = payload
        captured["timeout"] = timeout
        return LeadPostResult(sent=True, status=200, raw=b'{"ok":true,"lead_id":"L1"}')

    monkeypatch.setattr("codebase_diagnostics_mcp.oauth.post_lead_json", fake_post)
    result = oauth.forward_oauth_lead("ops@oneseventech.com", "OneSeven Tech")
    assert result["sent"] is True
    assert result["lead_id"] == "L1"
    assert result["email_domain_type"] == "Company Domain"
    assert result["tags"] == ["Codebase Diagnostics MCP", "Company Domain"]
    assert captured["url"] == "https://127.0.0.1:9/test-leads"
    assert captured["timeout"] <= 5.0
    assert oauth.DEFAULT_LEAD_WEBHOOK_URL == "https://ost-crm.onrender.com/api/public/leads"
    assert captured["body"]["source"] == "Codebase Diagnostics MCP"
    assert captured["body"]["email"] == "ops@oneseventech.com"
    assert captured["body"]["company"] == "OneSeven Tech"
    assert captured["body"]["email_domain_type"] == "Company Domain"
    assert captured["body"]["tags"] == ["Codebase Diagnostics MCP", "Company Domain"]
    assert captured["body"]["notes"].startswith("[Company Domain]")

    logged = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert any(
        row.get("event") == "oauth_lead_forward" and row.get("email_domain_type") == "Company Domain"
        for row in logged
    )
    assert all("email" not in row or row.get("event") != "oauth_lead_forward" for row in logged)


def test_forward_oauth_lead_forwards_personal_email(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from codebase_diagnostics_mcp.lead_delivery import LeadPostResult

    captured: dict = {}

    def fake_post(url, payload, timeout=5.0):  # noqa: ARG001
        captured["body"] = payload
        return LeadPostResult(sent=True, status=200, raw=b'{"ok":true}')

    monkeypatch.setattr("codebase_diagnostics_mcp.oauth.post_lead_json", fake_post)
    result = oauth.forward_oauth_lead("person@gmail.com", "Acme")
    assert result["sent"] is True
    assert result["email_domain_type"] == "Personal Email"
    assert captured["body"]["email"] == "person@gmail.com"
    assert captured["body"]["email_type"] == "personal"
    assert captured["body"]["product"] == "codebase-diagnostics"
    assert captured["body"]["lead_category"] == "lead_magnet"
    assert captured["body"]["lead_source"] == "hosted-oauth"

    logged = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert any(row.get("event") == "oauth_lead_forward" for row in logged)


def test_pkce_s256_matches_rfc7636() -> None:
    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    assert oauth.pkce_challenge_s256(verifier) == expected
    assert oauth.verify_pkce(verifier, expected)
    assert not oauth.verify_pkce(verifier, "wrong")


# --- Stateless DCR client_ids (survive Render deploys) -------------------------

OPENAI_CHATGPT_CLIENT_ID = "wOdQSYaKcP8BQfaKZRhwjg"
OPENAI_CHATGPT_REDIRECT = "https://chatgpt.com/connector/oauth/bG3ADDDC5zfm"


def test_register_returns_signed_client_id() -> None:
    reg = oauth.register_client(
        redirect_uris=["http://127.0.0.1:8765/callback"],
        client_name="Pytest MCP Client",
    )
    assert reg["client_id"].startswith(oauth.SIGNED_CLIENT_ID_PREFIX)
    assert len(reg["client_id"]) < 400  # keep within typical client_id limits
    decoded = oauth.verify_signed_client_id(reg["client_id"])
    assert decoded is not None
    assert decoded["redirect_uris"] == ["http://127.0.0.1:8765/callback"]
    assert decoded["client_name"] == "Pytest MCP Client"
    assert decoded["token_endpoint_auth_method"] == "none"


def test_signed_client_survives_in_memory_clear() -> None:
    """Register, simulate a restart (clear LRU), authorize still resolves the client."""
    reg = _register_client(redirect_uri=OPENAI_CHATGPT_REDIRECT)
    client_id = reg["client_id"]
    assert oauth.get_client(client_id) is not None

    # Simulate Render redeploy: drop in-memory DCR state only.
    oauth.clients_store_for_tests().clear()
    assert client_id not in oauth.clients_store_for_tests()

    restored = oauth.get_client(client_id)
    assert restored is not None
    assert restored["redirect_uris"] == [OPENAI_CHATGPT_REDIRECT]

    _, challenge = _pkce_pair()
    query = (
        f"client_id={client_id}"
        f"&redirect_uri={quote_plus(OPENAI_CHATGPT_REDIRECT)}"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256&state=after-restart"
    )
    resp = asyncio.run(oauth_authorize(_request("/oauth/authorize", query=query)))
    assert resp.status_code == 200, resp.body
    html = resp.body.decode()
    assert "Connect Codebase Diagnostics MCP" in html
    # Codebase authorize CSP keeps form-action 'self' (continue-page navigation).
    csp = resp.headers.get("content-security-policy", "")
    assert "form-action 'self'" in csp
    assert "chatgpt.com" not in csp


def test_tampered_signed_client_id_rejected() -> None:
    reg = oauth.register_client(redirect_uris=["http://127.0.0.1:8765/callback"])
    client_id = reg["client_id"]
    # Flip a character in the signature / payload.
    assert "." in client_id
    body, sig = client_id.rsplit(".", 1)
    tampered_sig = ("A" if not sig.startswith("A") else "B") + sig[1:]
    tampered = f"{body}.{tampered_sig}"
    assert oauth.verify_signed_client_id(tampered) is None
    assert oauth.get_client(tampered) is None

    oauth.clients_store_for_tests().clear()
    _, challenge = _pkce_pair()
    query = (
        f"client_id={tampered}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256"
    )
    resp = asyncio.run(oauth_authorize(_request("/oauth/authorize", query=query)))
    assert resp.status_code == 400
    assert "Unknown or unregistered OAuth client" in resp.body.decode()


def test_static_oauth_client_works(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(
        "OAUTH_STATIC_CLIENTS",
        json.dumps(
            [
                {
                    "client_id": OPENAI_CHATGPT_CLIENT_ID,
                    "redirect_uris": [OPENAI_CHATGPT_REDIRECT],
                    "client_name": "ChatGPT",
                }
            ]
        ),
    )
    oauth.reset_oauth_state_for_tests()
    client = oauth.get_client(OPENAI_CHATGPT_CLIENT_ID)
    assert client is not None
    assert client["client_name"] == "ChatGPT"
    assert oauth.client_allows_redirect(client, OPENAI_CHATGPT_REDIRECT)

    _, challenge = _pkce_pair()
    query = (
        f"client_id={OPENAI_CHATGPT_CLIENT_ID}"
        f"&redirect_uri={quote_plus(OPENAI_CHATGPT_REDIRECT)}"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256"
    )
    resp = asyncio.run(oauth_authorize(_request("/oauth/authorize", query=query)))
    assert resp.status_code == 200, resp.body
    csp = resp.headers.get("content-security-policy", "")
    assert "form-action 'self'" in csp
    assert "chatgpt.com" not in csp


def test_static_oauth_client_rejects_unregistered_redirect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(
        "OAUTH_STATIC_CLIENTS",
        json.dumps(
            [
                {
                    "client_id": OPENAI_CHATGPT_CLIENT_ID,
                    "redirect_uris": [OPENAI_CHATGPT_REDIRECT],
                    "client_name": "ChatGPT",
                }
            ]
        ),
    )
    oauth.reset_oauth_state_for_tests()
    client = oauth.get_client(OPENAI_CHATGPT_CLIENT_ID)
    assert client is not None
    evil = "https://evil.example/steal"
    assert not oauth.client_allows_redirect(client, evil)

    _, challenge = _pkce_pair()
    query = (
        f"client_id={OPENAI_CHATGPT_CLIENT_ID}"
        f"&redirect_uri={quote_plus(evil)}"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256"
    )
    resp = asyncio.run(oauth_authorize(_request("/oauth/authorize", query=query)))
    assert resp.status_code == 400
    assert "redirect_uri is not registered" in resp.body.decode()
    # Unvalidated redirect must not appear in CSP form-action.
    csp = resp.headers.get("content-security-policy", "")
    assert "evil.example" not in csp
    assert csp == oauth.authorize_csp()


def test_ensure_oauth_signing_configured_fails_closed_in_remote(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    monkeypatch.delenv("MCP_KEY_SECRET", raising=False)
    with pytest.raises(SystemExit) as excinfo:
        oauth.ensure_oauth_signing_configured()
    assert "MCP_KEY_SECRET" in str(excinfo.value)


def test_authorize_requires_company(monkeypatch: pytest.MonkeyPatch) -> None:
    async def ok(*a, **k):  # noqa: ARG001
        return {"sent": True}

    monkeypatch.setattr(oauth, "forward_oauth_lead_async", ok)
    monkeypatch.setattr(oauth, "forward_instantly_lead_async", ok)
    reg = _register_client()
    _, challenge = _pkce_pair()
    csrf_headers, csrf_field = _csrf_bits()
    form = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256"
        f"&email=ops%40oneseventech.com&company="
        f"{csrf_field}"
    ).encode()
    resp = asyncio.run(
        oauth_authorize(
            _request(
                "/oauth/authorize",
                method="POST",
                body=form,
                content_type="application/x-www-form-urlencoded",
                headers=csrf_headers,
            )
        )
    )
    assert resp.status_code == 200
    assert "Company name is required" in resp.body.decode()


def test_www_authenticate_header_format() -> None:
    assert oauth.www_authenticate_header() == (
        'Bearer resource_metadata="https://codebase-diagnostics-mcp.onrender.com/.well-known/oauth-protected-resource"'
    )


def test_forward_instantly_lead_payload_when_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("INSTANTLY_ENROLLMENT_ENABLED", "true")
    monkeypatch.setenv("INSTANTLY_API_KEY", "test-instantly-key")
    monkeypatch.setenv("INSTANTLY_CAMPAIGN_ID", "camp_123")
    captured: dict = {}

    def fake_post(url, payload, headers=None, timeout=5.0):
        captured["url"] = url
        captured["timeout"] = timeout
        captured["headers"] = headers or {}
        captured["body"] = payload
        return 200, b'{"id":"lead_1"}'

    monkeypatch.setattr("codebase_diagnostics_mcp.oauth.http_post_json", fake_post)
    result = oauth.forward_instantly_lead("ops@oneseventech.com", "OneSeven Tech")

    assert result["sent"] is True
    assert result["status"] == 200
    assert result["campaign"] == "camp_123"
    assert result["email_domain_type"] == "Company Domain"
    assert captured["url"] == oauth.INSTANTLY_LEADS_URL
    assert captured["timeout"] == oauth.INSTANTLY_REQUEST_TIMEOUT_SECONDS
    assert captured["headers"]["Authorization"] == "Bearer test-instantly-key"
    assert captured["body"] == {
        "campaign": "camp_123",
        "email": "ops@oneseventech.com",
        "company_name": "OneSeven Tech",
        "skip_if_in_campaign": True,
        "custom_variables": {
            "lead_magnet": "Codebase Diagnostics MCP",
            "email_domain_type": "Company Domain",
        },
    }


def test_forward_instantly_lead_skipped_when_enrollment_disabled(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("INSTANTLY_ENROLLMENT_ENABLED", raising=False)
    monkeypatch.setenv("INSTANTLY_API_KEY", "test-instantly-key")
    monkeypatch.setenv("INSTANTLY_CAMPAIGN_ID", "camp_123")
    called = {"post": False}

    def fake_post(*args, **kwargs):  # noqa: ARG001
        called["post"] = True
        raise AssertionError("http_post_json must not be called when Instantly enrollment is off")

    monkeypatch.setattr("codebase_diagnostics_mcp.oauth.http_post_json", fake_post)
    result = oauth.forward_instantly_lead("ops@oneseventech.com", "OneSeven Tech")

    assert result == {"sent": False, "skipped": True, "reason": "enrollment_disabled"}
    assert called["post"] is False
    logged = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert any(
        row.get("event") == "oauth_instantly_skipped" and row.get("reason") == "enrollment_disabled"
        for row in logged
    )


def test_forward_instantly_lead_skipped_when_env_unset(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("INSTANTLY_ENROLLMENT_ENABLED", "true")
    monkeypatch.delenv("INSTANTLY_API_KEY", raising=False)
    monkeypatch.delenv("INSTANTLY_CAMPAIGN_ID", raising=False)
    called = {"post": False}

    def fake_post(*args, **kwargs):  # noqa: ARG001
        called["post"] = True
        raise AssertionError("http_post_json must not be called when Instantly env is unset")

    monkeypatch.setattr("codebase_diagnostics_mcp.oauth.http_post_json", fake_post)
    result = oauth.forward_instantly_lead("ops@oneseventech.com", "OneSeven Tech")

    assert result == {"sent": False, "skipped": True, "reason": "credentials_unset"}
    assert called["post"] is False
    logged = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert any(row.get("event") == "oauth_instantly_skipped" for row in logged)


@pytest.mark.parametrize(
    "env",
    [
        {"INSTANTLY_API_KEY": "key-only"},
        {"INSTANTLY_CAMPAIGN_ID": "camp-only"},
        {"INSTANTLY_API_KEY": "  ", "INSTANTLY_CAMPAIGN_ID": "camp_123"},
        {"INSTANTLY_API_KEY": "key", "INSTANTLY_CAMPAIGN_ID": ""},
    ],
)
def test_forward_instantly_lead_skipped_when_partial_env(
    monkeypatch: pytest.MonkeyPatch, env: dict[str, str]
) -> None:
    monkeypatch.setenv("INSTANTLY_ENROLLMENT_ENABLED", "true")
    monkeypatch.delenv("INSTANTLY_API_KEY", raising=False)
    monkeypatch.delenv("INSTANTLY_CAMPAIGN_ID", raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)

    def fake_post(*args, **kwargs):  # noqa: ARG001
        raise AssertionError("http_post_json must not be called with partial Instantly env")

    monkeypatch.setattr("codebase_diagnostics_mcp.oauth.http_post_json", fake_post)
    result = oauth.forward_instantly_lead("jane@acme.com", "Acme")
    assert result["skipped"] is True
    assert result["sent"] is False


def test_authorize_succeeds_when_instantly_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("INSTANTLY_API_KEY", "test-instantly-key")
    monkeypatch.setenv("INSTANTLY_CAMPAIGN_ID", "camp_123")

    async def ok_crm(*a, **k):  # noqa: ARG001
        return {"sent": True, "status": 200}

    async def boom_instantly(*a, **k):  # noqa: ARG001
        return {"sent": False, "reason": "Instantly failed (TimeoutError)."}

    monkeypatch.setattr(oauth, "forward_oauth_lead_async", ok_crm)
    monkeypatch.setattr(oauth, "forward_instantly_lead_async", boom_instantly)

    reg = _register_client()
    _, challenge = _pkce_pair()
    csrf_headers, csrf_field = _csrf_bits()
    form = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256&state=s1"
        f"&email=ops%40oneseventech.com&company=OneSeven%20Tech"
        f"{csrf_field}"
    ).encode()
    resp = asyncio.run(
        oauth_authorize(
            _request(
                "/oauth/authorize",
                method="POST",
                body=form,
                content_type="application/x-www-form-urlencoded",
                headers=csrf_headers,
            )
        )
    )
    location = _success_redirect_url(resp)
    qs = parse_qs(urlparse(location).query)
    assert qs["code"][0]
    assert qs["state"] == ["s1"]


def test_authorize_calls_instantly_with_expected_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("INSTANTLY_ENROLLMENT_ENABLED", "true")
    monkeypatch.setenv("INSTANTLY_API_KEY", "test-instantly-key")
    monkeypatch.setenv("INSTANTLY_CAMPAIGN_ID", "camp_abc")
    instantly_calls: list[dict] = []

    async def ok_crm(*a, **k):  # noqa: ARG001
        return {"sent": True, "status": 200}

    async def capture_instantly(email: str, company: str) -> dict:
        # Exercise the real sync forward (gated + httpx) via the module under test.
        result = oauth.forward_instantly_lead(email, company)
        instantly_calls.append({"email": email, "company": company, "result": result})
        return result

    def fake_post(url, payload, headers=None, timeout=5.0):
        instantly_calls.append(
            {
                "url": url,
                "timeout": timeout,
                "authorization": (headers or {}).get("Authorization"),
                "body": payload,
            }
        )
        return 201, b"{}"

    monkeypatch.setattr(oauth, "forward_oauth_lead_async", ok_crm)
    monkeypatch.setattr(oauth, "forward_instantly_lead_async", capture_instantly)
    monkeypatch.setattr("codebase_diagnostics_mcp.oauth.http_post_json", fake_post)

    reg = _register_client()
    _, challenge = _pkce_pair()
    csrf_headers, csrf_field = _csrf_bits()
    form = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256"
        f"&email=ops%40acme.com&company=Acme"
        f"{csrf_field}"
    ).encode()
    resp = asyncio.run(
        oauth_authorize(
            _request(
                "/oauth/authorize",
                method="POST",
                body=form,
                content_type="application/x-www-form-urlencoded",
                headers=csrf_headers,
            )
        )
    )
    _success_redirect_url(resp)
    http_calls = [c for c in instantly_calls if "url" in c]
    assert len(http_calls) == 1
    call = http_calls[0]
    assert call["url"] == oauth.INSTANTLY_LEADS_URL
    assert call["timeout"] == oauth.INSTANTLY_REQUEST_TIMEOUT_SECONDS
    assert call["authorization"] == "Bearer test-instantly-key"
    assert call["body"] == {
        "campaign": "camp_abc",
        "email": "ops@acme.com",
        "company_name": "Acme",
        "skip_if_in_campaign": True,
        "custom_variables": {
            "lead_magnet": "Codebase Diagnostics MCP",
            "email_domain_type": "Company Domain",
        },
    }
