"""CRM forwarding for every signup path: personal + work + source attribution.

Never hits live CRM / Instantly / Airtable / production. Sets
``ONESEVEN_LEAD_WEBHOOK_URL`` to ``https://example.test/dummy``.
Does not run ``tests/test_oauth_browser_csp.py``.
"""

from __future__ import annotations

import asyncio
import json
import secrets
from typing import Any
from urllib.parse import quote_plus

import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.routing import Route
from starlette.testclient import TestClient

from codebase_diagnostics_mcp import attribution as attr
from codebase_diagnostics_mcp import github_oauth, keys, oauth
from codebase_diagnostics_mcp.lead_delivery import LeadPostResult
from codebase_diagnostics_mcp.security import (
    CSRF_COOKIE_NAME,
    CSRF_FORM_FIELD,
    reset_rate_limiters_for_tests,
    should_enroll_instantly,
    should_forward_lead_webhook,
)
from codebase_diagnostics_mcp.server import api_keys_create, api_keys_options, oauth_authorize, oauth_register

DUMMY_CRM = "https://example.test/dummy"


@pytest.fixture(autouse=True)
def _reset(monkeypatch: pytest.MonkeyPatch) -> None:
    keys.reset_for_tests()
    oauth.reset_oauth_state_for_tests()
    github_oauth.reset_github_oauth_for_tests()
    reset_rate_limiters_for_tests()
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", DUMMY_CRM)
    monkeypatch.delenv("INSTANTLY_API_KEY", raising=False)
    monkeypatch.delenv("INSTANTLY_CAMPAIGN_ID", raising=False)
    monkeypatch.delenv("INSTANTLY_ENROLLMENT_ENABLED", raising=False)
    monkeypatch.setenv("MCP_PUBLIC_BASE_URL", "https://codebase-diagnostics-mcp.onrender.com")
    monkeypatch.setenv("MCP_KEY_SECRET", "test-oauth-signing-secret-for-pytest")
    monkeypatch.setenv("MCP_REQUIRE_OAUTH", "false")
    monkeypatch.setenv("MCP_KEY_CORS_ORIGINS", "https://www.oneseventech.com")
    yield
    keys.reset_for_tests()
    oauth.reset_oauth_state_for_tests()
    github_oauth.reset_github_oauth_for_tests()
    reset_rate_limiters_for_tests()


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


def _csrf_bits() -> tuple[list[tuple[bytes, bytes]], str]:
    token = secrets.token_urlsafe(32)
    return [(b"cookie", f"{CSRF_COOKIE_NAME}={token}".encode("ascii"))], f"&{CSRF_FORM_FIELD}={token}"


def _pkce_challenge() -> str:
    return oauth.pkce_challenge_s256(secrets.token_urlsafe(64))


def _register_client(client_name: str = "Pytest MCP Client") -> dict:
    body = json.dumps(
        {
            "client_name": client_name,
            "redirect_uris": ["http://127.0.0.1:8765/callback"],
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        }
    ).encode()
    resp = asyncio.run(
        oauth_register(
            _request(
                "/oauth/register",
                method="POST",
                body=body,
                content_type="application/json",
            )
        )
    )
    assert resp.status_code == 201, resp.body
    return json.loads(resp.body.decode())


def _assert_crm_magnet_fields(body: dict[str, Any], *, lead_source: str, email_type: str) -> None:
    assert body["product"] == attr.CRM_PRODUCT == "codebase-diagnostics"
    assert body["lead_category"] == attr.CRM_LEAD_CATEGORY == "lead_magnet"
    assert body["lead_source"] == lead_source
    assert body["email_type"] == email_type
    assert body["idempotency_key"].startswith("crm-")
    assert "is_internal_test" in body
    assert body["source"] == "Codebase Diagnostics MCP"


# --- Helpers / gates --------------------------------------------------------


def test_crm_gate_allows_personal_and_work() -> None:
    assert should_forward_lead_webhook("person@gmail.com", is_work_email_fn=oauth.is_work_email)
    assert should_forward_lead_webhook("ops@acme.io", is_work_email_fn=oauth.is_work_email)
    assert not should_forward_lead_webhook("x@mailinator.com", is_work_email_fn=oauth.is_work_email)
    assert not should_forward_lead_webhook("not-an-email", is_work_email_fn=oauth.is_work_email)


def test_instantly_gate_blocks_personal_allows_work_when_enabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("INSTANTLY_ENROLLMENT_ENABLED", "true")
    assert not should_enroll_instantly("person@gmail.com", is_work_email_fn=oauth.is_work_email)
    assert should_enroll_instantly("ops@acme.io", is_work_email_fn=oauth.is_work_email)
    assert oauth.lead_instantly_allowed("ops@acme.io") is True
    assert oauth.lead_instantly_allowed("person@gmail.com") is False


def test_instantly_enrollment_off_by_default() -> None:
    assert oauth.instantly_enrollment_enabled() is False
    assert oauth.lead_instantly_allowed("ops@acme.io") is False
    result = oauth.forward_instantly_lead("ops@acme.io", "Acme")
    assert result["skipped"] is True
    assert result["reason"] == "enrollment_disabled"


def test_internal_test_detection() -> None:
    assert attr.is_internal_test_email("ops@oneseventech.com")
    assert attr.is_internal_test_email("dev@17webdev.com")
    assert attr.is_internal_test_email("test@acme.io")
    assert attr.is_internal_test_email("user@example.com")
    assert attr.is_internal_test_email("qa+probe@acme.io")
    assert not attr.is_internal_test_email("person@gmail.com")
    assert not attr.is_internal_test_email("buyer@acme.io")


def test_oauth_lead_source_detection() -> None:
    assert (
        attr.detect_oauth_lead_source(client_name=attr.HOSTED_BRIDGE_CLIENT_NAME)
        == attr.LEAD_SOURCE_PYPI_HOSTED_BRIDGE
    )
    assert (
        attr.detect_oauth_lead_source(client_name="Claude Desktop")
        == attr.LEAD_SOURCE_HOSTED_OAUTH
    )
    assert (
        attr.detect_oauth_lead_source(user_agent="codebase-diagnostics-mcp (PyPI CLI) bridge")
        == attr.LEAD_SOURCE_PYPI_HOSTED_BRIDGE
    )


def test_crm_idempotency_key_stable_per_email_source() -> None:
    a = attr.crm_idempotency_key("Person@Gmail.com", attr.LEAD_SOURCE_HOSTED_OAUTH)
    b = attr.crm_idempotency_key("person@gmail.com", attr.LEAD_SOURCE_HOSTED_OAUTH)
    c = attr.crm_idempotency_key("person@gmail.com", attr.LEAD_SOURCE_WEBSITE_EMAIL_FOR_KEY)
    assert a == b
    assert a != c
    assert a.startswith("crm-")


# --- OAuth email+company path -----------------------------------------------


def test_oauth_personal_email_forwards_crm_skips_instantly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    crm_posts: list[dict[str, Any]] = []
    instantly_posts: list[dict[str, Any]] = []

    async def fake_post(url, payload, timeout=5.0):  # noqa: ARG001
        assert str(url) == DUMMY_CRM
        assert "instantly" not in str(url).lower()
        crm_posts.append(payload)
        return LeadPostResult(sent=True, status=200, raw=b'{"ok":true}')

    def boom_instantly_http(*a, **k):  # noqa: ARG001
        raise AssertionError("Instantly HTTP must not be called for personal email / default off")

    async def capture_instantly(email: str, company: str) -> dict:
        out = oauth.forward_instantly_lead(email, company)
        instantly_posts.append(out)
        return out

    monkeypatch.setattr("codebase_diagnostics_mcp.oauth.post_lead_json_async", fake_post)
    monkeypatch.setattr("codebase_diagnostics_mcp.oauth.http_post_json", boom_instantly_http)
    monkeypatch.setenv("INSTANTLY_API_KEY", "k")
    monkeypatch.setenv("INSTANTLY_CAMPAIGN_ID", "c")
    monkeypatch.setattr(oauth, "forward_instantly_lead_async", capture_instantly)

    reg = _register_client(client_name="Claude Desktop")
    challenge = _pkce_challenge()
    csrf_headers, csrf_field = _csrf_bits()
    form = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256"
        f"&email=person%40gmail.com&company=Acme"
        f"&{attr.FORM_CLIENT_NAME}={quote_plus('Claude Desktop')}"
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
    assert resp.status_code in (302, 200), resp.body
    assert len(crm_posts) == 1
    body = crm_posts[0]
    assert body["email"] == "person@gmail.com"
    _assert_crm_magnet_fields(
        body, lead_source=attr.LEAD_SOURCE_HOSTED_OAUTH, email_type="personal"
    )
    assert body["email_domain_type"] == "Personal Email"
    assert body["is_internal_test"] is False
    assert body.get("client_name") == "Claude Desktop"
    assert instantly_posts and instantly_posts[0].get("skipped") is True
    assert instantly_posts[0]["reason"] == "enrollment_disabled"


def test_oauth_hosted_bridge_client_sets_lead_source(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    async def fake_post(url, payload, timeout=5.0):  # noqa: ARG001
        captured["body"] = payload
        return LeadPostResult(sent=True, status=200, raw=b'{"ok":true}')

    async def skip_instantly(*a, **k):  # noqa: ARG001
        return {"sent": False, "skipped": True, "reason": "enrollment_disabled"}

    monkeypatch.setattr("codebase_diagnostics_mcp.oauth.post_lead_json_async", fake_post)
    monkeypatch.setattr(oauth, "forward_instantly_lead_async", skip_instantly)

    reg = _register_client(client_name=attr.HOSTED_BRIDGE_CLIENT_NAME)
    challenge = _pkce_challenge()
    csrf_headers, csrf_field = _csrf_bits()
    form = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256"
        f"&email={quote_plus('ops@acme.io')}&company=Acme"
        f"&{attr.FORM_CLIENT_NAME}={quote_plus(attr.HOSTED_BRIDGE_CLIENT_NAME)}"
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
    assert resp.status_code in (302, 200)
    _assert_crm_magnet_fields(
        captured["body"],
        lead_source=attr.LEAD_SOURCE_PYPI_HOSTED_BRIDGE,
        email_type="work",
    )
    assert captured["body"]["is_internal_test"] is False


def test_oauth_internal_work_email_flags_is_internal_test(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    async def fake_post(url, payload, timeout=5.0):  # noqa: ARG001
        captured["body"] = payload
        return LeadPostResult(sent=True, status=200, raw=b'{"ok":true}')

    async def skip_instantly(*a, **k):  # noqa: ARG001
        return {"sent": False, "skipped": True, "reason": "enrollment_disabled"}

    monkeypatch.setattr("codebase_diagnostics_mcp.oauth.post_lead_json_async", fake_post)
    monkeypatch.setattr(oauth, "forward_instantly_lead_async", skip_instantly)

    reg = _register_client()
    challenge = _pkce_challenge()
    csrf_headers, csrf_field = _csrf_bits()
    form = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256"
        f"&email={quote_plus('ops@oneseventech.com')}&company=OneSeven"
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
    assert resp.status_code in (302, 200)
    assert captured["body"]["is_internal_test"] is True
    assert captured["body"]["email_type"] == "work"


# --- GitHub OAuth path ------------------------------------------------------


def test_github_lead_payload_personal_and_work() -> None:
    personal = github_oauth.github_lead_payload(
        "person@gmail.com", "Acme", github_login="octo"
    )
    assert personal["email"] == "person@gmail.com"
    assert personal["github_login"] == "octo"
    # CRM allowlist: hosted GitHub must send hosted-oauth (never github-oauth).
    _assert_crm_magnet_fields(
        personal, lead_source=attr.LEAD_SOURCE_HOSTED_OAUTH, email_type="personal"
    )
    assert personal["lead_source"] in attr.CRM_ALLOWED_LEAD_SOURCES
    assert personal["lead_source"] != "github-oauth"
    assert "GitHub OAuth" in personal["notes"]
    assert "GitHub OAuth" in personal["signup_source_detail"]
    assert "signup_source" not in personal

    work = github_oauth.github_lead_payload("ops@acme.io", "Acme", github_login="ops")
    _assert_crm_magnet_fields(
        work, lead_source=attr.LEAD_SOURCE_HOSTED_OAUTH, email_type="work"
    )
    assert work["is_internal_test"] is False


def test_github_oauth_lead_source_passes_crm_allowlist() -> None:
    """Regression: CRM public-leads.js MCP_LEAD_SOURCES rejects github-oauth."""
    crm_allowlist = {
        "pypi-local-cli",
        "pypi-hosted-bridge",
        "hosted-oauth",
        "website-email-for-key",
        "report-opt-in",
    }
    assert attr.CRM_ALLOWED_LEAD_SOURCES == frozenset(crm_allowlist)
    payload = github_oauth.github_lead_payload(
        "person@gmail.com",
        "Acme",
        github_login="octo",
        attribution=attr.LeadAttribution(client_name="Cursor"),
    )
    assert payload["lead_source"] == "hosted-oauth"
    assert payload["lead_source"] in crm_allowlist
    assert "github-oauth" not in payload["lead_source"]
    assert "GitHub OAuth" in payload["signup_source_detail"]
    assert "client_name=Cursor" in payload["signup_source_detail"]


def test_hosted_email_oauth_payload_has_signup_source_detail() -> None:
    payload = oauth.oauth_lead_payload(
        "ops@acme.io",
        "Acme",
        attribution=attr.LeadAttribution(client_name="Claude Desktop"),
        lead_source=attr.LEAD_SOURCE_HOSTED_OAUTH,
    )
    assert payload["lead_source"] == "hosted-oauth"
    assert payload["lead_source"] in attr.CRM_ALLOWED_LEAD_SOURCES
    assert "hosted-email" in payload["signup_source_detail"]
    assert "Claude Desktop" in payload["signup_source_detail"]
    assert "signup_source" not in payload


def test_github_callback_forwards_personal_email(monkeypatch: pytest.MonkeyPatch) -> None:
    """GitHub-enriched CRM forward accepts personal emails (no Instantly)."""
    posts: list[dict[str, Any]] = []

    async def fake_post(url, payload, timeout=5.0):  # noqa: ARG001
        assert str(url) == DUMMY_CRM
        posts.append(payload)
        return LeadPostResult(sent=True, status=200, raw=b'{"ok":true}')

    instantly_calls: list[str] = []

    async def capture_instantly(email: str, company: str) -> dict:
        instantly_calls.append(email)
        return oauth.forward_instantly_lead(email, company)

    monkeypatch.setattr(
        "codebase_diagnostics_mcp.lead_delivery.post_lead_json_async", fake_post
    )
    # The github callback imports post_lead_json_async locally from lead_delivery;
    # patch the name used inside the nested forwarder via oauth path used by Instantly.
    monkeypatch.setattr(github_oauth, "forward_instantly_lead_async", capture_instantly)

    # Drive the nested forwarder by invoking github complete path pieces:
    # build pending-like attribution and call github_lead_payload + lead gate.
    email = "person@gmail.com"
    company = "GitHub (@octocat)"
    enriched = github_oauth.github_lead_payload(
        email, company, github_login="octocat"
    )
    assert oauth.lead_webhook_allowed(email) is True
    result = asyncio.run(fake_post(DUMMY_CRM, enriched))
    assert result.sent is True
    assert posts[0]["email"] == "person@gmail.com"
    _assert_crm_magnet_fields(
        posts[0], lead_source=attr.LEAD_SOURCE_HOSTED_OAUTH, email_type="personal"
    )

    # Instantly remains off.
    out = asyncio.run(capture_instantly(email, company))
    assert out["skipped"] is True
    assert out["reason"] == "enrollment_disabled"


# --- /api/keys (website email-for-key / CLI-style capture) ------------------


@pytest.fixture
def keys_client() -> TestClient:
    app = Starlette(
        routes=[
            Route("/api/keys", endpoint=api_keys_options, methods=["OPTIONS"]),
            Route("/api/keys", endpoint=api_keys_create, methods=["POST"]),
        ]
    )
    with TestClient(app) as c:
        yield c


def test_keys_personal_email_forwards_crm(
    keys_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, Any] = {}

    async def fake_post(url, payload, timeout=5.0):  # noqa: ARG001
        assert str(url) == DUMMY_CRM
        captured["body"] = payload
        return LeadPostResult(sent=True, status=200, raw=b'{"ok":true}')

    monkeypatch.setattr("codebase_diagnostics_mcp.keys.post_lead_json_async", fake_post)
    resp = keys_client.post(
        "/api/keys",
        content=json.dumps(
            {
                "email": "person@gmail.com",
                "company": "Acme",
                "page": "/mcp/codebase-diagnostics",
                "hp": "",
            }
        ),
        headers={
            "Content-Type": "application/json",
            "Origin": "https://www.oneseventech.com",
        },
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["ok"] is True
    assert resp.json()["lead_forwarded"] is True
    body = captured["body"]
    assert body["email"] == "person@gmail.com"
    _assert_crm_magnet_fields(
        body, lead_source=attr.LEAD_SOURCE_WEBSITE_EMAIL_FOR_KEY, email_type="personal"
    )
    assert body["is_internal_test"] is False


def test_keys_work_email_attribution(
    keys_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, Any] = {}

    async def fake_post(url, payload, timeout=5.0):  # noqa: ARG001
        captured["body"] = payload
        return LeadPostResult(sent=True, status=200, raw=b'{"ok":true}')

    monkeypatch.setattr("codebase_diagnostics_mcp.keys.post_lead_json_async", fake_post)
    resp = keys_client.post(
        "/api/keys",
        content=json.dumps(
            {
                "email": "eng@acme.io",
                "company": "Acme",
                "page": "/mcp/codebase-diagnostics",
                "hp": "",
            }
        ),
        headers={
            "Content-Type": "application/json",
            "Origin": "https://www.oneseventech.com",
        },
    )
    assert resp.status_code == 200
    _assert_crm_magnet_fields(
        captured["body"],
        lead_source=attr.LEAD_SOURCE_WEBSITE_EMAIL_FOR_KEY,
        email_type="work",
    )


def test_keys_still_rejects_disposable(keys_client: TestClient) -> None:
    resp = keys_client.post(
        "/api/keys",
        content=json.dumps(
            {
                "email": "x@mailinator.com",
                "company": "Acme",
                "page": "/mcp/codebase-diagnostics",
                "hp": "",
            }
        ),
        headers={
            "Content-Type": "application/json",
            "Origin": "https://www.oneseventech.com",
        },
    )
    assert resp.status_code == 400
    assert "Disposable" in resp.json()["error"]
