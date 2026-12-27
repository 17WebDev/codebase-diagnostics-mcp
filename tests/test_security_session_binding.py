"""OAuth session binding / cross-customer isolation tests."""

from __future__ import annotations

import asyncio

import pytest
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from codebase_diagnostics_mcp import oauth, state
from codebase_diagnostics_mcp.models import Finding, Severity, ToolResult
from codebase_diagnostics_mcp.server import McpOAuthGate


@pytest.fixture(autouse=True)
def _clean_state(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("MCP_KEY_SECRET", "test-oauth-signing-secret-for-pytest")
    monkeypatch.delenv("MCP_REQUIRE_OAUTH", raising=False)
    state.reset_sessions_for_tests()
    oauth.reset_oauth_state_for_tests()
    yield
    state.reset_sessions_for_tests()
    oauth.reset_oauth_state_for_tests()


def _token(email: str, company: str = "Acme") -> str:
    token, _ = oauth.issue_access_token(email=email, company=company, client_id="test-client")
    return token


def test_bind_or_verify_oauth_binds_then_rejects_other_caller() -> None:
    key = "http:session-alice"
    state.bind_or_verify_oauth(key, sub="alice@acme.com", email="alice@acme.com")
    sess = state.peek_session(key)
    assert sess is not None
    assert sess.oauth_sub == "email:alice@acme.com"
    assert sess.oauth_email == "alice@acme.com"

    state.bind_or_verify_oauth(key, sub="alice@acme.com", email="alice@acme.com")

    with pytest.raises(state.SessionAccessDenied):
        state.bind_or_verify_oauth(key, sub="bob@other.com", email="bob@other.com")

    with pytest.raises(state.SessionAccessDenied):
        state.bind_or_verify_oauth(key, sub=None, email=None)


def test_caller_b_cannot_read_caller_a_findings_via_session_key() -> None:
    key = "http:shared-sid"
    state.set_current_session(key)
    state.bind_or_verify_oauth(key, sub="email:alice@acme.com", email="alice@acme.com")

    state.INVENTORY["full_name"] = "alice/private-repo"
    state.INVENTORY["secret_note"] = "alice-private"
    result = ToolResult(tool="audit_codebase_health")
    result.findings.append(
        Finding(
            id="A1",
            tool="audit_codebase_health",
            severity=Severity.HIGH,
            category="legacy_hotspot",
            title="Alice finding",
            detail="private",
            resource="src/secret.py",
        )
    )
    state.save_result(result)

    with pytest.raises(state.SessionAccessDenied):
        state.bind_or_verify_oauth(key, sub="bob@other.com", email="bob@other.com")

    sess = state.peek_session(key)
    assert sess is not None
    assert sess.oauth_sub == "email:alice@acme.com"
    assert sess.inventory.get("secret_note") == "alice-private"
    assert any(f.title == "Alice finding" for f in state.all_findings())


def _gated_ok_app():
    async def ok(request):
        return PlainTextResponse("ok")

    return McpOAuthGate(Starlette(routes=[Route("/mcp", endpoint=ok, methods=["GET", "POST"])]))


def test_http_gate_returns_403_when_caller_b_reuses_caller_a_session() -> None:
    sid = "mcp-sid-alice"
    key = f"http:{sid}"
    state.bind_or_verify_oauth(key, sub="email:alice@acme.com", email="alice@acme.com")

    alice = _token("alice@acme.com")
    bob = _token("bob@other.com", company="Other Co")

    with TestClient(_gated_ok_app()) as client:
        resp_a = client.post(
            "/mcp",
            content=b"{}",
            headers={"Authorization": f"Bearer {alice}", "mcp-session-id": sid},
        )
        assert resp_a.status_code == 200

        resp_b = client.post(
            "/mcp",
            content=b"{}",
            headers={"Authorization": f"Bearer {bob}", "mcp-session-id": sid},
        )
        assert resp_b.status_code == 403
        body = resp_b.json()
        assert body["error"] == "forbidden"
        assert "identity" in body["error_description"].lower()

        resp_anon = client.post("/mcp", content=b"{}", headers={"mcp-session-id": sid})
        assert resp_anon.status_code == 401


def test_http_gate_binds_oauth_on_first_authenticated_request() -> None:
    sid = "mcp-sid-new"
    token = _token("ops@oneseventech.com", company="OneSeven Tech")
    with TestClient(_gated_ok_app()) as client:
        resp = client.post(
            "/mcp",
            content=b"{}",
            headers={"Authorization": f"Bearer {token}", "mcp-session-id": sid},
        )
        assert resp.status_code == 200
    sess = state.peek_session(f"http:{sid}")
    assert sess is not None
    assert sess.oauth_sub == "email:ops@oneseventech.com"
    assert sess.oauth_email == "ops@oneseventech.com"


def test_tool_wrapper_rejects_mismatched_oauth_identity() -> None:
    from codebase_diagnostics_mcp.server import _bind_session

    key = "http:wrap-sid"
    state.bind_or_verify_oauth(key, sub="email:alice@acme.com", email="alice@acme.com")

    called = {"n": 0}

    def fake_tool() -> dict:
        called["n"] += 1
        return {"ok": True}

    fake_tool.__name__ = "audit_codebase_health"
    wrapped = _bind_session(fake_tool)

    class FakeHeaders(dict):
        def get(self, name, default=None):
            return super().get(name.lower(), default)

    class FakeRequest:
        headers = FakeHeaders(
            {
                "authorization": f"Bearer {_token('bob@other.com', company='Other')}",
                "mcp-session-id": "wrap-sid",
            }
        )

    class FakeRequestContext:
        request = FakeRequest()

    class FakeCtx:
        request_context = FakeRequestContext()
        session = object()

    out = asyncio.run(wrapped(ctx=FakeCtx()))
    assert called["n"] == 0
    assert out.get("isError") is True
    assert out["structuredContent"]["status"] == 403
