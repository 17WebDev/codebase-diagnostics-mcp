"""Signup logs must never contain keys, emails, companies, or personalized URLs."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any
from urllib.parse import quote_plus

import httpx
import pytest
from starlette.applications import Starlette
from starlette.routing import Route
from starlette.testclient import TestClient

from codebase_diagnostics_mcp import github_oauth, keys, oauth
from codebase_diagnostics_mcp.privacy_log import (
    AccessLogPrivacyFilter,
    REDACTED_PATH,
    RedactSensitiveLogFilter,
    install_privacy_log_filters,
    redact_sensitive_text,
    route_template_for_path,
)
from codebase_diagnostics_mcp.security import (
    CSRF_COOKIE_NAME,
    issue_csrf_token,
    reset_rate_limiters_for_tests,
)
from codebase_diagnostics_mcp.server import (
    api_keys_create,
    api_keys_options,
    oauth_authorize,
    oauth_github_callback,
    oauth_github_start,
    oauth_register,
)

EMAIL = "privacy.probe@example-corp.test"
COMPANY = "Privacy Probe LLC"


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    keys.reset_for_tests()
    oauth.reset_oauth_state_for_tests()
    github_oauth.reset_github_oauth_for_tests()
    reset_rate_limiters_for_tests()
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "https://127.0.0.1:9/test-leads")
    monkeypatch.setenv("MCP_KEY_SECRET", "privacy-log-test-secret")
    monkeypatch.setenv("MCP_PUBLIC_BASE_URL", "https://codebase-diagnostics-mcp.onrender.com")
    monkeypatch.setenv("MCP_REQUIRE_OAUTH", "false")
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_ID", "privacy-gh-client")
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_SECRET", "privacy-gh-secret")
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    monkeypatch.delenv("INSTANTLY_API_KEY", raising=False)
    monkeypatch.delenv("INSTANTLY_CAMPAIGN_ID", raising=False)
    install_privacy_log_filters()


def _assert_clean(blob: str, *, key: str | None = None) -> None:
    assert EMAIL not in blob
    assert COMPANY not in blob
    assert "example-corp.test" not in blob
    if key:
        assert key not in blob
        if key.startswith("ost_") and len(key) > 8:
            assert key[4:20] not in blob


def _csrf() -> tuple[str, str]:
    token = issue_csrf_token()
    return token, token


def test_all_three_signup_routes_omit_pii_from_logs(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def crm_ok(*_a, **_k):
        return {"sent": True, "status": 200}

    async def crm_fail(*_a, **_k):
        return {"sent": False, "reason": "Webhook HTTP 503"}

    keys_app = Starlette(
        routes=[
            Route("/api/keys", endpoint=api_keys_options, methods=["OPTIONS"]),
            Route("/api/keys", endpoint=api_keys_create, methods=["POST"]),
        ]
    )
    oauth_app = Starlette(
        routes=[
            Route("/oauth/register", endpoint=oauth_register, methods=["POST"]),
            Route("/oauth/authorize", endpoint=oauth_authorize, methods=["GET", "POST"]),
        ]
    )

    monkeypatch.setattr(keys, "forward_lead_async", crm_ok)
    with TestClient(keys_app) as client:
        ok = client.post(
            "/api/keys",
            content=json.dumps(
                {"email": EMAIL, "company": COMPANY, "page": "/mcp/codebase-diagnostics", "hp": ""}
            ),
            headers={
                "Content-Type": "application/json",
                "Origin": "https://www.oneseventech.com",
            },
        )
    assert ok.status_code == 200
    key_ok = ok.json()["key"]

    monkeypatch.setattr(keys, "forward_lead_async", crm_fail)
    with TestClient(keys_app) as client:
        fail = client.post(
            "/api/keys",
            content=json.dumps(
                {"email": EMAIL, "company": COMPANY, "page": "/mcp/codebase-diagnostics", "hp": ""}
            ),
            headers={
                "Content-Type": "application/json",
                "Origin": "https://www.oneseventech.com",
            },
        )
    assert fail.status_code == 200
    key_fail = fail.json()["key"]

    monkeypatch.setattr(oauth, "forward_oauth_lead_async", crm_ok)
    monkeypatch.setattr(oauth, "forward_instantly_lead_async", crm_ok)

    def _oauth_post(email: str, company: str) -> None:
        csrf = issue_csrf_token()
        with TestClient(oauth_app) as c:
            reg = c.post(
                "/oauth/register",
                json={
                    "client_name": "Privacy Test",
                    "redirect_uris": ["http://127.0.0.1:9/cb"],
                },
            ).json()
            challenge = oauth.pkce_challenge_s256("privacy-verifier-value-xxxxxxxx")
            form = (
                f"client_id={reg['client_id']}"
                f"&redirect_uri={quote_plus('http://127.0.0.1:9/cb')}"
                f"&response_type=code&code_challenge={challenge}&code_challenge_method=S256"
                f"&state=priv&email={quote_plus(email)}&company={quote_plus(company)}"
                f"&csrf_token={csrf}"
            )
            c.post(
                "/oauth/authorize",
                content=form.encode(),
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Cookie": f"{CSRF_COOKIE_NAME}={csrf}",
                },
            )

    _oauth_post(EMAIL, COMPANY)
    monkeypatch.setattr(oauth, "forward_oauth_lead_async", crm_fail)
    _oauth_post(EMAIL, COMPANY)
    _oauth_post("person@gmail.com", COMPANY)

    # Direct CRM forward success + failure (covers sync oauth path logging).
    def fake_ok(url, payload, timeout=5.0):  # noqa: ARG001
        from codebase_diagnostics_mcp.lead_delivery import LeadPostResult

        return LeadPostResult(sent=True, status=200, raw=b'{"ok":true}')

    def fake_503(url, payload, timeout=5.0):  # noqa: ARG001
        from codebase_diagnostics_mcp.lead_delivery import LeadPostResult

        return LeadPostResult(
            sent=False, status=503, reason="Webhook HTTP 503", retryable=True, raw=b"{}"
        )

    monkeypatch.setattr("codebase_diagnostics_mcp.oauth.post_lead_json", fake_ok)
    oauth.forward_oauth_lead(EMAIL, COMPANY)
    monkeypatch.setattr("codebase_diagnostics_mcp.oauth.post_lead_json", fake_503)
    oauth.forward_oauth_lead(EMAIL, COMPANY)
    oauth.forward_oauth_lead("person@gmail.com", COMPANY)

    # Third signup route: GitHub OAuth (success + CRM failure) via mocked GitHub/CRM.
    async def fake_post_lead_async(url, payload, timeout=5.0):  # noqa: ARG001
        from codebase_diagnostics_mcp.lead_delivery import LeadPostResult

        return LeadPostResult(sent=True, status=200, raw=b'{"ok":true}')

    async def fake_post_lead_async_fail(url, payload, timeout=5.0):  # noqa: ARG001
        from codebase_diagnostics_mcp.lead_delivery import LeadPostResult

        return LeadPostResult(
            sent=False, status=503, reason="Webhook HTTP 503", retryable=True, raw=b"{}"
        )

    def _github_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if request.method == "POST" and "login/oauth/access_token" in url:
            return httpx.Response(
                200,
                json={
                    "access_token": "gho_privacy_access_token_secret",
                    "token_type": "bearer",
                    "scope": "repo,read:user,user:email",
                },
            )
        if request.url.path == "/user":
            return httpx.Response(
                200,
                json={
                    "login": "privacycat",
                    "id": 42,
                    "email": None,
                    "company": COMPANY,
                    "name": "Privacy Cat",
                },
            )
        if request.url.path == "/user/emails":
            return httpx.Response(
                200,
                json=[{"email": EMAIL, "primary": True, "verified": True}],
            )
        if request.url.path == "/user/orgs":
            return httpx.Response(200, json=[{"login": "PrivacyProbeOrg"}])
        return httpx.Response(404, json={"message": url})

    transport = httpx.MockTransport(_github_handler)
    real_async_client = httpx.AsyncClient

    def fake_async_client(*args: Any, **kwargs: Any):
        kwargs.pop("transport", None)
        return real_async_client(*args, transport=transport, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", fake_async_client)
    # Imported inside the GitHub forward helper — patch at source module.
    monkeypatch.setattr(
        "codebase_diagnostics_mcp.lead_delivery.post_lead_json_async", fake_post_lead_async
    )

    from starlette.requests import Request

    def _asgi_request(
        path: str,
        *,
        method: str = "GET",
        query: str = "",
        body: bytes = b"",
        content_type: str | None = None,
        headers: list[tuple[bytes, bytes]] | None = None,
    ) -> Request:
        hdrs: list[tuple[bytes, bytes]] = list(headers or [])
        if not any(k.lower() == b"host" for k, _ in hdrs):
            hdrs.append((b"host", b"codebase-diagnostics-mcp.onrender.com"))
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

    with TestClient(oauth_app) as c:
        reg = c.post(
            "/oauth/register",
            json={
                "client_name": "Privacy GitHub",
                "redirect_uris": ["http://127.0.0.1:9/cb"],
            },
        ).json()
    csrf = issue_csrf_token()
    challenge = oauth.pkce_challenge_s256("privacy-gh-verifier-value-xxxxxxxx")
    start_body = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri={quote_plus('http://127.0.0.1:9/cb')}"
        f"&response_type=code&code_challenge={challenge}&code_challenge_method=S256"
        f"&state=ghpriv&csrf_token={csrf}"
    ).encode()
    def _github_continue_url(resp) -> str:
        if resp.status_code in (302, 303, 307):
            return resp.headers["location"]
        assert resp.status_code == 200
        body = resp.body.decode() if isinstance(resp.body, (bytes, bytearray)) else str(resp.body)
        url = oauth.continue_navigation_url_from_html(body)
        assert url, body[:500]
        return url

    from urllib.parse import parse_qs, urlparse

    start = asyncio.run(
        oauth_github_start(
            _asgi_request(
                "/oauth/github/start",
                method="POST",
                body=start_body,
                content_type="application/x-www-form-urlencoded",
                headers=[(b"cookie", f"{CSRF_COOKIE_NAME}={csrf}".encode())],
            )
        )
    )
    loc = _github_continue_url(start)
    gh_state = parse_qs(urlparse(loc).query).get("state", [""])[0]
    assert gh_state

    with caplog.at_level(logging.INFO):
        cb_ok = asyncio.run(
            oauth_github_callback(
                _asgi_request(
                    "/oauth/github/callback",
                    query=f"code=privacy-code-ok&state={gh_state}",
                    headers=[(b"cookie", f"{CSRF_COOKIE_NAME}={csrf}".encode())],
                )
            )
        )
    assert cb_ok.status_code in {302, 303}

    # Failure path: restart flow and force CRM 503.
    csrf2 = issue_csrf_token()
    start_body2 = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri={quote_plus('http://127.0.0.1:9/cb')}"
        f"&response_type=code&code_challenge={challenge}&code_challenge_method=S256"
        f"&state=ghpriv2&csrf_token={csrf2}"
    ).encode()
    start2 = asyncio.run(
        oauth_github_start(
            _asgi_request(
                "/oauth/github/start",
                method="POST",
                body=start_body2,
                content_type="application/x-www-form-urlencoded",
                headers=[(b"cookie", f"{CSRF_COOKIE_NAME}={csrf2}".encode())],
            )
        )
    )
    gh_state2 = parse_qs(urlparse(_github_continue_url(start2)).query).get("state", [""])[0]
    monkeypatch.setattr(
        "codebase_diagnostics_mcp.lead_delivery.post_lead_json_async", fake_post_lead_async_fail
    )
    with caplog.at_level(logging.INFO):
        cb_fail = asyncio.run(
            oauth_github_callback(
                _asgi_request(
                    "/oauth/github/callback",
                    query=f"code=privacy-code-fail&state={gh_state2}",
                    headers=[(b"cookie", f"{CSRF_COOKIE_NAME}={csrf2}".encode())],
                )
            )
        )
    assert cb_fail.status_code in {302, 303}

    # Access-log style line with personalized MCP URL must redact the key.
    access = logging.getLogger("uvicorn.access")
    with caplog.at_level(logging.INFO, logger="uvicorn.access"):
        access.info(
            '%s - "%s %s HTTP/1.1" %s',
            "127.0.0.1",
            "GET",
            f"/mcp?key={key_ok}",
            200,
        )

    keys.set_current_key(key_ok)
    keys.log_tool_usage("inventory_tech_stack")

    captured = capsys.readouterr()
    blob = "\n".join(
        [captured.out, captured.err, "\n".join(r.getMessage() for r in caplog.records)]
    )
    _assert_clean(blob, key=key_ok)
    _assert_clean(blob, key=key_fail)
    assert "gho_privacy_access_token_secret" not in blob
    assert COMPANY not in blob
    assert EMAIL not in blob

    lines = [json.loads(line) for line in captured.out.splitlines() if line.strip().startswith("{")]
    assert any(e.get("event") == "mcp_key_issued" for e in lines)
    assert any(e.get("event") == "mcp_tool_usage" for e in lines)
    for e in lines:
        assert "email" not in e
        assert "company" not in e
        assert "company_name" not in e
        assert "key" not in e
        assert "mcp_url" not in e


def test_redact_sensitive_text_strips_key_query_and_email() -> None:
    raw = (
        f'GET /mcp?key=ost_abc123secret&utm_source=x HTTP/1.1 email={EMAIL} '
        f'company={COMPANY}'
    )
    cleaned = redact_sensitive_text(raw)
    assert "ost_abc123secret" not in cleaned
    assert "[redacted]" in cleaned
    assert EMAIL not in cleaned
    assert "[redacted-email]" in cleaned


def test_redaction_never_raises_on_malformed_url() -> None:
    weird = "http://[bad/path?key=ost_secret&email=" + EMAIL
    assert route_template_for_path(weird) == REDACTED_PATH
    assert redact_sensitive_text(weird)  # must not raise
    # Percent-encoded and double-encoded key in path → unknown → template placeholder.
    enc = "/mcp/" + quote_plus(quote_plus("ost_deadbeefcafe"))
    assert route_template_for_path(enc) in {REDACTED_PATH, "/mcp"}
    assert route_template_for_path("/api/keys") == "/api/keys"
    assert route_template_for_path("/mcp?key=ost_deadbeefcafe") == "/mcp"


def test_access_log_filter_uses_route_template() -> None:
    install_privacy_log_filters()
    record = logging.LogRecord(
        name="uvicorn.access",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg='%s - "%s %s HTTP/1.1" %s',
        args=("127.0.0.1", "GET", f"/mcp?key=ost_deadbeefcafe", 200),
        exc_info=None,
    )
    assert AccessLogPrivacyFilter().filter(record) is True
    assert record.args[2] == "/mcp"
    assert "ost_deadbeefcafe" not in record.getMessage()
    assert RedactSensitiveLogFilter().filter(record) is True
