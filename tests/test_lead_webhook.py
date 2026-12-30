"""CRM lead webhook: payload shape, once-per-signup, failure isolation, no secrets."""

from __future__ import annotations

import json
import logging

import pytest
from starlette.applications import Starlette
from starlette.routing import Route
from starlette.testclient import TestClient

from codebase_diagnostics_mcp import keys, oauth
from codebase_diagnostics_mcp.security import reset_rate_limiters_for_tests
from codebase_diagnostics_mcp.server import api_keys_create, api_keys_options

TEST_LEAD_WEBHOOK_URL = "https://127.0.0.1:9/test-leads"


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    keys.reset_for_tests()
    reset_rate_limiters_for_tests()
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", TEST_LEAD_WEBHOOK_URL)
    monkeypatch.setenv("MCP_KEY_SECRET", "test-secret-value")
    monkeypatch.setenv("MCP_REQUIRE_OAUTH", "false")
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)


@pytest.fixture
def client() -> TestClient:
    app = Starlette(
        routes=[
            Route("/api/keys", endpoint=api_keys_options, methods=["OPTIONS"]),
            Route("/api/keys", endpoint=api_keys_create, methods=["POST"]),
        ]
    )
    with TestClient(app) as c:
        yield c


def _post_keys(client: TestClient, payload: dict):
    return client.post(
        "/api/keys",
        content=json.dumps(payload),
        headers={
            "Content-Type": "application/json",
            "Origin": "https://www.oneseventech.com",
        },
    )


def test_email_key_payload_has_required_fields_no_secrets() -> None:
    payload = keys.email_key_lead_payload(
        email="alex@example-corp.com",
        company="Example Corp",
        page="/mcp/codebase-diagnostics",
    )
    assert payload["email"] == "alex@example-corp.com"
    assert payload["company"] == "Example Corp"
    assert payload["source"] == "Codebase Diagnostics MCP"
    assert payload["page"] == "/mcp/codebase-diagnostics"
    assert set(payload) <= keys.LEAD_PAYLOAD_ALLOWED_KEYS
    blob = str(payload).lower()
    assert "secret" not in blob
    assert "token" not in blob
    assert "ost_" not in blob
    assert "password" not in blob


def test_oauth_lead_payload_identifies_codebase_diagnostics() -> None:
    payload = oauth.oauth_lead_payload("alex@example-corp.com", "Example Corp")
    assert payload["email"] == "alex@example-corp.com"
    assert payload["company"] == "Example Corp"
    assert payload["source"] == "Codebase Diagnostics MCP"
    assert "access_token" not in payload
    assert "client_secret" not in payload
    assert "api_key" not in payload
    assert "MCP_KEY_SECRET" not in str(payload)
    assert keys.DEFAULT_LEAD_WEBHOOK_URL == "https://ost-crm.onrender.com/api/public/leads"
    assert oauth.DEFAULT_LEAD_WEBHOOK_URL == "https://ost-crm.onrender.com/api/public/leads"


def test_api_keys_forwards_lead_exactly_once(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict] = []

    async def fake_forward(**kwargs):
        calls.append(kwargs)
        return {"sent": True, "status": 200}

    monkeypatch.setattr(keys, "forward_lead_async", fake_forward)
    resp = _post_keys(
        client,
        {
            "email": "alex@example-corp.com",
            "company": "Example Corp",
            "page": "/mcp/codebase-diagnostics",
            "hp": "",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert body["lead_forwarded"] is True
    assert len(calls) == 1
    assert calls[0]["email"] == "alex@example-corp.com"
    assert calls[0]["company"] == "Example Corp"
    # New responses advertise plain /mcp + sign-in — no key in the URL.
    assert body["mcp_url"].endswith("/mcp")
    assert "key=" not in body["mcp_url"]
    assert body["key"] not in body["mcp_url"]
    assert "sign in" in body["claude_instructions"].lower()


def test_website_signup_then_oauth_sign_in_forwards_two_crm_leads(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Today: website signup and a later OAuth sign-in each POST once (no CRM dedup here).

    Instantly (when configured) uses skip_if_in_campaign; the ost-crm webhook does not
    dedupe in this service. Keep that behavior — do not collapse to a single lead.
    """
    crm_posts: list[tuple[str, str]] = []

    async def keys_forward(**kwargs):
        crm_posts.append(("keys", kwargs["email"]))
        return {"sent": True, "status": 200}

    async def oauth_forward(email, company, webhook_url=None, *, attribution=None):  # noqa: ARG001
        crm_posts.append(("oauth", email))
        return {
            "sent": True,
            "status": 200,
            "payload": oauth.oauth_lead_payload(email, company, attribution=attribution),
        }

    monkeypatch.setattr(keys, "forward_lead_async", keys_forward)

    email = "alex@example-corp.com"
    company = "Example Corp"
    resp = _post_keys(
        client,
        {"email": email, "company": company, "page": "/mcp/codebase-diagnostics", "hp": ""},
    )
    assert resp.status_code == 200 and resp.json()["lead_forwarded"] is True

    # Same address later signs in via OAuth — second independent CRM forward.
    import asyncio

    result = asyncio.run(oauth_forward(email, company))
    assert result["sent"] is True
    assert result["payload"]["email"] == email
    assert result["payload"]["company"] == company
    assert crm_posts == [("keys", email), ("oauth", email)]


def test_api_keys_succeeds_when_crm_down(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    async def failed_forward(**_kwargs):
        return {"sent": False, "reason": "Webhook failed (ConnectError)."}

    monkeypatch.setattr(keys, "forward_lead_async", failed_forward)
    resp = _post_keys(
        client,
        {
            "email": "alex@example-corp.com",
            "company": "Example Corp",
            "page": "/mcp/codebase-diagnostics",
            "hp": "",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert body["key"].startswith("ost_")
    assert body["lead_forwarded"] is False


def test_forward_lead_failure_logs_without_personal_data(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from codebase_diagnostics_mcp.lead_delivery import LeadPostResult

    def fake_post(url, payload, timeout=5.0):  # noqa: ARG001
        return LeadPostResult(
            sent=False, reason="Webhook failed (TimeoutError).", retryable=True
        )

    monkeypatch.setattr("codebase_diagnostics_mcp.keys.post_lead_json", fake_post)
    with caplog.at_level(logging.WARNING, logger="codebase_diagnostics_mcp.keys"):
        result = keys.forward_lead(
            email="alex@example-corp.com",
            company="Example Corp",
            page="/mcp/codebase-diagnostics",
        )
    assert result["sent"] is False
    joined = " ".join(r.getMessage() for r in caplog.records)
    assert "lead_webhook_failed" in joined
    assert "alex@example-corp.com" not in joined
    assert "Example Corp" not in joined


def test_forward_oauth_lead_http_failure_logs_without_personal_data(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from codebase_diagnostics_mcp.lead_delivery import LeadPostResult

    def fake_post(url, payload, timeout=5.0):  # noqa: ARG001
        return LeadPostResult(
            sent=False,
            status=503,
            reason="Webhook HTTP 503",
            retryable=True,
            raw=b'{"error":"unavailable"}',
        )

    monkeypatch.setattr("codebase_diagnostics_mcp.oauth.post_lead_json", fake_post)
    with caplog.at_level(logging.WARNING, logger="codebase_diagnostics_mcp.oauth"):
        result = oauth.forward_oauth_lead("alex@example-corp.com", "Example Corp")
    assert result["sent"] is False
    joined = " ".join(r.getMessage() for r in caplog.records)
    assert "oauth_lead_webhook_failed" in joined
    assert "503" in joined
    assert "alex@example-corp.com" not in joined
    assert "Example Corp" not in joined
