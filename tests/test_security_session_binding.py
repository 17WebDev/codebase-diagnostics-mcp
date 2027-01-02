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


def _token(email: str, company: str = "Acme", **kwargs) -> tuple[str, oauth.AccessTokenClaims]:
    return oauth.issue_access_token(email=email, company=company, client_id="test-client", **kwargs)


def test_bind_or_verify_oauth_binds_then_rejects_other_caller() -> None:
    key = "http:session-alice"
    token_a, claims_a = _token("alice@example.com")
    state.bind_or_verify_oauth(
        key, sid=claims_a.sid, sub=claims_a.sub, email=claims_a.email
    )
    sess = state.peek_session(key)
    assert sess is not None
    assert sess.oauth_sub == claims_a.sid
    assert sess.oauth_principal == "email:alice@example.com"
    assert sess.oauth_email == "alice@example.com"

    # Same token / same sid continues to work.
    state.bind_or_verify_oauth(
        key, sid=claims_a.sid, sub=claims_a.sub, email=claims_a.email
    )

    token_b, claims_b = _token("bob@example.com", company="Other Co")
    with pytest.raises(state.SessionAccessDenied):
        state.bind_or_verify_oauth(
            key, sid=claims_b.sid, sub=claims_b.sub, email=claims_b.email
        )

    with pytest.raises(state.SessionAccessDenied):
        state.bind_or_verify_oauth(key, sid=None, sub=None, email=None)


def test_separate_email_sign_in_same_address_cannot_take_over_session() -> None:
    """PROBLEM 1: typing the victim's email must not unlock their mcp-session-id."""
    key = "http:victim-sid"
    victim_token, victim = _token("victim@example.com", company="Victim Co")
    state.bind_or_verify_oauth(
        key, sid=victim.sid, sub=victim.sub, email=victim.email
    )
    state.set_current_session(key)
    state.INVENTORY["secret_note"] = "victim-private"
    result = ToolResult(tool="generate_executive_report")
    result.findings.append(
        Finding(
            id="V1",
            tool="generate_executive_report",
            severity=Severity.HIGH,
            category="executive",
            title="Victim report",
            detail="private",
        )
    )
    state.save_result(result)

    # Attacker completes a separate email sign-in typing the same address.
    attacker_token, attacker = _token("victim@example.com", company="Attacker Co")
    assert attacker.email == victim.email
    assert attacker.sub == victim.sub  # stable principal may match
    assert attacker.sid != victim.sid  # but sign-in id must differ

    with pytest.raises(state.SessionAccessDenied):
        state.bind_or_verify_oauth(
            key, sid=attacker.sid, sub=attacker.sub, email=attacker.email
        )

    sess = state.peek_session(key)
    assert sess is not None
    assert sess.oauth_sub == victim.sid
    assert sess.inventory.get("secret_note") == "victim-private"


def test_caller_b_cannot_read_caller_a_findings_via_session_key() -> None:
    key = "http:shared-sid"
    state.set_current_session(key)
    _, alice = _token("alice@example.com")
    state.bind_or_verify_oauth(key, sid=alice.sid, sub=alice.sub, email=alice.email)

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

    _, bob = _token("bob@example.com", company="Other Co")
    with pytest.raises(state.SessionAccessDenied):
        state.bind_or_verify_oauth(key, sid=bob.sid, sub=bob.sub, email=bob.email)

    sess = state.peek_session(key)
    assert sess is not None
    assert sess.oauth_sub == alice.sid
    assert sess.inventory.get("secret_note") == "alice-private"
    assert any(f.title == "Alice finding" for f in state.all_findings())


def _gated_ok_app():
    async def ok(request):
        return PlainTextResponse("ok")

    return McpOAuthGate(Starlette(routes=[Route("/mcp", endpoint=ok, methods=["GET", "POST"])]))


def test_http_gate_same_email_separate_token_gets_403() -> None:
    sid = "mcp-sid-alice"
    key = f"http:{sid}"
    alice_token, alice = _token("alice@example.com")
    state.bind_or_verify_oauth(key, sid=alice.sid, sub=alice.sub, email=alice.email)

    # Fresh sign-in with the same email → different sid → 403.
    attacker_token, _attacker = _token("alice@example.com", company="Attacker")
    bob_token, _bob = _token("bob@example.com", company="Other Co")

    with TestClient(_gated_ok_app()) as client:
        resp_a = client.post(
            "/mcp",
            content=b"{}",
            headers={"Authorization": f"Bearer {alice_token}", "mcp-session-id": sid},
        )
        assert resp_a.status_code == 200

        resp_same_email = client.post(
            "/mcp",
            content=b"{}",
            headers={"Authorization": f"Bearer {attacker_token}", "mcp-session-id": sid},
        )
        assert resp_same_email.status_code == 403
        body = resp_same_email.json()
        assert body["error"] == "forbidden"
        assert "identity" in body["error_description"].lower()

        resp_b = client.post(
            "/mcp",
            content=b"{}",
            headers={"Authorization": f"Bearer {bob_token}", "mcp-session-id": sid},
        )
        assert resp_b.status_code == 403

        resp_anon = client.post("/mcp", content=b"{}", headers={"mcp-session-id": sid})
        assert resp_anon.status_code == 401

        # Original client keeps working.
        resp_a2 = client.post(
            "/mcp",
            content=b"{}",
            headers={"Authorization": f"Bearer {alice_token}", "mcp-session-id": sid},
        )
        assert resp_a2.status_code == 200


def test_http_gate_binds_oauth_on_first_authenticated_request() -> None:
    sid = "mcp-sid-new"
    token, claims = _token("ops@example.com", company="OneSeven Tech")
    with TestClient(_gated_ok_app()) as client:
        resp = client.post(
            "/mcp",
            content=b"{}",
            headers={"Authorization": f"Bearer {token}", "mcp-session-id": sid},
        )
        assert resp.status_code == 200
    sess = state.peek_session(f"http:{sid}")
    assert sess is not None
    assert sess.oauth_sub == claims.sid
    assert sess.oauth_principal == "email:ops@example.com"
    assert sess.oauth_email == "ops@example.com"


def test_tool_wrapper_rejects_mismatched_oauth_identity() -> None:
    from codebase_diagnostics_mcp.server import _bind_session

    key = "http:wrap-sid"
    _, alice = _token("alice@example.com")
    state.bind_or_verify_oauth(key, sid=alice.sid, sub=alice.sub, email=alice.email)

    called = {"n": 0}

    def fake_tool() -> dict:
        called["n"] += 1
        return {"ok": True}

    fake_tool.__name__ = "audit_codebase_health"
    wrapped = _bind_session(fake_tool)

    class FakeHeaders(dict):
        def get(self, name, default=None):
            return super().get(name.lower(), default)

    bob_token, _bob = _token("bob@example.com", company="Other")

    class FakeRequest:
        headers = FakeHeaders(
            {
                "authorization": f"Bearer {bob_token}",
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


def test_email_sign_in_cannot_take_over_github_session(monkeypatch: pytest.MonkeyPatch) -> None:
    """Email form that types a GitHub user's email must not join a GitHub session."""
    from codebase_diagnostics_mcp import github_oauth

    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    github_oauth.reset_github_oauth_for_tests()
    github_oauth.store_github_token(
        identity="github:99",
        sid=state.new_oauth_sid(),
        access_token="gho_victim_github_token",
        scope="repo read:user user:email",
        github_id=99,
        github_login="victimgh",
        email="victim@example.com",
        company="Victim Co",
    )

    key = "http:gh-victim"
    gh_token, gh_claims = _token(
        "victim@example.com",
        company="Victim Co",
        sub=state.github_oauth_subject(99),
        auth_method="github",
        email_verified=True,
    )
    assert gh_claims.sub == "github:99"
    state.bind_or_verify_oauth(
        key, sid=gh_claims.sid, sub=gh_claims.sub, email=gh_claims.email
    )
    sess = state.peek_session(key)
    assert sess is not None
    assert sess.oauth_principal == "github:99"
    assert sess.oauth_sub == gh_claims.sid

    email_token, email_claims = _token("victim@example.com", company="Attacker")
    assert email_claims.sub == "email:victim@example.com"
    assert email_claims.sid != gh_claims.sid

    with pytest.raises(state.SessionAccessDenied):
        state.bind_or_verify_oauth(
            key, sid=email_claims.sid, sub=email_claims.sub, email=email_claims.email
        )

    # Original GitHub token still works on the gate.
    with TestClient(_gated_ok_app()) as client:
        ok = client.post(
            "/mcp",
            content=b"{}",
            headers={"Authorization": f"Bearer {gh_token}", "mcp-session-id": "gh-victim"},
        )
        assert ok.status_code == 200
        denied = client.post(
            "/mcp",
            content=b"{}",
            headers={"Authorization": f"Bearer {email_token}", "mcp-session-id": "gh-victim"},
        )
        assert denied.status_code == 403

    github_oauth.reset_github_oauth_for_tests()


def test_legacy_token_without_sid_binds_and_blocks_other_tokens() -> None:
    """Pre-sid tokens must bind the session; another token (even same email) gets 403."""
    # Mint tokens whose *payload* omits sid (as on main before this fix).
    victim_raw, _ = oauth.issue_access_token(
        email="victim@example.com", company="Victim Co", client_id="test-client", include_sid=False
    )
    attacker_same_email_raw, _ = oauth.issue_access_token(
        email="victim@example.com", company="Attacker Co", client_id="test-client", include_sid=False
    )
    other_email_raw, _ = oauth.issue_access_token(
        email="other@example.com", company="Other", client_id="test-client", include_sid=False
    )

    victim = oauth.verify_access_token(victim_raw)
    attacker = oauth.verify_access_token(attacker_same_email_raw)
    other = oauth.verify_access_token(other_email_raw)
    assert victim is not None and attacker is not None and other is not None
    assert victim.sid.startswith("sid:legacy:")
    assert attacker.sid.startswith("sid:legacy:")
    assert victim.sid != attacker.sid  # two old tokens → distinct bindings
    assert victim.email == attacker.email

    sid = "mcp-legacy-victim"
    key = f"http:{sid}"
    state.bind_or_verify_oauth(key, sid=victim.sid, sub=victim.sub, email=victim.email)
    sess = state.peek_session(key)
    assert sess is not None
    assert sess.oauth_sub == victim.sid  # must be bound — never left unbound

    state.set_current_session(key)
    state.INVENTORY["secret"] = "victim-only"
    state.save_result(
        ToolResult(
            tool="generate_executive_report",
            findings=[
                Finding(
                    id="L1",
                    tool="generate_executive_report",
                    severity=Severity.HIGH,
                    category="executive",
                    title="Victim legacy report",
                )
            ],
        )
    )

    with pytest.raises(state.SessionAccessDenied):
        state.bind_or_verify_oauth(
            key, sid=attacker.sid, sub=attacker.sub, email=attacker.email
        )
    with pytest.raises(state.SessionAccessDenied):
        state.bind_or_verify_oauth(key, sid=other.sid, sub=other.sub, email=other.email)

    with TestClient(_gated_ok_app()) as client:
        assert (
            client.post(
                "/mcp",
                content=b"{}",
                headers={"Authorization": f"Bearer {victim_raw}", "mcp-session-id": sid},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/mcp",
                content=b"{}",
                headers={
                    "Authorization": f"Bearer {attacker_same_email_raw}",
                    "mcp-session-id": sid,
                },
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/mcp",
                content=b"{}",
                headers={"Authorization": f"Bearer {other_email_raw}", "mcp-session-id": sid},
            ).status_code
            == 403
        )
        # Same old token keeps working for its owner.
        assert (
            client.post(
                "/mcp",
                content=b"{}",
                headers={"Authorization": f"Bearer {victim_raw}", "mcp-session-id": sid},
            ).status_code
            == 200
        )


def test_authenticated_caller_without_bindable_sid_cannot_leave_session_unbound() -> None:
    """No code path may leave an authenticated session unbound."""
    key = "http:must-bind"
    with pytest.raises(state.SessionAccessDenied):
        # Auth material present but no sid → refuse (do not create unbound session).
        state.bind_or_verify_oauth(key, sid=None, sub="email:a@example.com", email="a@example.com")
    sess = state.peek_session(key)
    # Session may exist from get_session, but must not be OAuth-bound without identity.
    if sess is not None:
        assert sess.oauth_sub is None


def test_separate_github_sign_in_cannot_reuse_prior_github_session() -> None:
    key = "http:gh-session"
    t1, c1 = _token(
        "eng@example.com",
        company="Acme",
        sub=state.github_oauth_subject(7),
        auth_method="github",
        email_verified=True,
    )
    state.bind_or_verify_oauth(key, sid=c1.sid, sub=c1.sub, email=c1.email)

    t2, c2 = _token(
        "eng@example.com",
        company="Acme",
        sub=state.github_oauth_subject(7),
        auth_method="github",
        email_verified=True,
    )
    assert c1.sub == c2.sub
    assert c1.sid != c2.sid
    with pytest.raises(state.SessionAccessDenied):
        state.bind_or_verify_oauth(key, sid=c2.sid, sub=c2.sub, email=c2.email)

    with TestClient(_gated_ok_app()) as client:
        assert (
            client.post(
                "/mcp",
                content=b"{}",
                headers={"Authorization": f"Bearer {t1}", "mcp-session-id": "gh-session"},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/mcp",
                content=b"{}",
                headers={"Authorization": f"Bearer {t2}", "mcp-session-id": "gh-session"},
            ).status_code
            == 403
        )
