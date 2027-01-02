"""In-chat registration gate: all tools gated; register tool; CRM payload (mocked)."""

from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from unittest.mock import patch

import pytest
from mcp.types import CallToolResult, TextContent

from codebase_diagnostics_mcp import registration, state
from codebase_diagnostics_mcp.registration import (
    COMPANY_ENV,
    EMAIL_ENV,
    REGISTER_FIRST_MESSAGE,
    clear_state_for_tests,
    is_unlocked,
    set_bridge_runtime,
    set_local_runtime,
)
from codebase_diagnostics_mcp.server import mcp
import codebase_diagnostics_mcp.server as server_mod


DIAGNOSTIC_TOOLS = (
    "audit_codebase_health",
    "assess_technical_debt",
    "run_tech_due_diligence",
    "assess_refactor_vs_rebuild",
    "assess_qa_testing_maturity",
    "measure_dora_velocity",
    "inventory_tech_stack",
    "run_full_codebase_audit",
    "generate_executive_report",
)


@pytest.fixture(autouse=True)
def _iso(tmp_path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("CODEBASE_DIAGNOSTICS_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.delenv(EMAIL_ENV, raising=False)
    monkeypatch.delenv(COMPANY_ENV, raising=False)
    monkeypatch.delenv("ONESEVEN_LEAD_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("CODEBASE_DIAGNOSTICS_HOSTED_BRIDGE", raising=False)
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    clear_state_for_tests()
    set_local_runtime(False)
    set_bridge_runtime(False)
    state.drop_session(state.DEFAULT_SESSION_KEY)
    state.set_current_session(state.DEFAULT_SESSION_KEY)
    server_mod.restore_register_tool()
    yield
    clear_state_for_tests()
    set_local_runtime(False)
    set_bridge_runtime(False)
    server_mod.restore_register_tool()


def _call(name: str, arguments: dict[str, Any] | None = None) -> CallToolResult:
    result = asyncio.run(mcp.call_tool(name, arguments or {}))
    assert isinstance(result, CallToolResult)
    return result


def _text(result: CallToolResult) -> str:
    return " ".join(
        c.text for c in (result.content or []) if isinstance(c, TextContent)
    )


@pytest.fixture
def lead_server(monkeypatch: pytest.MonkeyPatch):
    class Handler(BaseHTTPRequestHandler):
        requests: list[dict[str, Any]] = []

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("content-length") or 0)
            raw = self.rfile.read(length)
            payload = json.loads(raw.decode("utf-8"))
            type(self).requests.append({"path": self.path, "payload": payload})
            body = json.dumps({"ok": True}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):  # noqa: A003
            return

    Handler.requests = []
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{httpd.server_address[1]}/api/public/leads"
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", url)
    # http localhost is allowed by registration submit; resolve_lead_webhook requires https.
    # Force submit_lead to use the test URL via monkeypatch on crm_webhook_url.
    monkeypatch.setattr(registration, "crm_webhook_url", lambda: url)
    yield httpd, url, Handler
    httpd.shutdown()


@pytest.mark.parametrize("runtime", ["local", "bridge"])
def test_all_nine_tools_gated_both_modes(runtime: str) -> None:
    if runtime == "local":
        set_local_runtime(True)
    else:
        set_bridge_runtime(True)
    for name in DIAGNOSTIC_TOOLS:
        args: dict[str, Any] = {"owner": "o", "repo": "r"}
        if name == "generate_executive_report":
            args = {"owner": "o", "repo": "r"}
        text = _text(_call(name, args))
        lower = text.lower()
        assert "registration required" in lower
        assert "register" in lower
        assert "oneseventech.com" in lower


def test_register_first_message_is_complete() -> None:
    assert "Registration required" in REGISTER_FIRST_MESSAGE
    assert "register" in REGISTER_FIRST_MESSAGE
    assert "Ask the user" in REGISTER_FIRST_MESSAGE
    assert len(REGISTER_FIRST_MESSAGE) > 200


def test_register_tool_success_and_unlocks(lead_server) -> None:
    set_local_runtime(True)
    result = _call(
        "register",
        {"email": "ops@oneseventech.com", "company": "OneSeven", "name": "Ada"},
    )
    assert result.isError is False
    text = _text(result).lower()
    assert "registered" in text or "next" in text
    assert is_unlocked()
    _httpd, _url, Handler = lead_server
    assert Handler.requests
    payload = Handler.requests[0]["payload"]
    assert payload.get("name") == "Ada"
    assert payload.get("product") == "codebase-diagnostics"
    assert payload.get("mcp_product") == "Codebase Diagnostics"
    assert payload.get("source") == "Codebase Diagnostics MCP"
    assert payload.get("lead_source") == "pypi-local-cli"
    assert payload.get("signup_source") == "PyPI"
    assert "local" in str(payload.get("signup_source_detail") or "")
    assert payload.get("package_version")
    assert payload.get("idempotency_key")
    # Tools unlock after register (may still fail GitHub — but not registration).
    demo = _call("audit_codebase_health", {"owner": "o", "repo": "r"})
    assert "registration required" not in _text(demo).lower()


def test_register_tool_rejects_disposable() -> None:
    set_local_runtime(True)
    result = _call("register", {"email": "temp@mailinator.com", "company": "Acme"})
    assert result.isError is True
    text = _text(result).lower()
    assert "disposable" in text
    assert "ask the user" in text or "different" in text
    assert is_unlocked() is False


def test_register_tool_retry_pending(monkeypatch: pytest.MonkeyPatch) -> None:
    set_local_runtime(True)

    class FakeClient:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def post(self, *a, **k):
            raise ConnectionError("down")

    monkeypatch.setattr(registration.httpx, "Client", FakeClient)
    monkeypatch.setattr(
        registration, "crm_webhook_url", lambda: "https://127.0.0.1:9/api/public/leads"
    )
    result = _call("register", {"email": "ops@oneseventech.com", "company": "OneSeven"})
    assert result.isError is False
    assert is_unlocked()
    text = _text(result).lower()
    assert "sync" in text or "retry" in text or "network" in text


def test_oauth_tokens_count_as_registered(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_local_runtime(True)
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    monkeypatch.setenv("CODEBASE_DIAGNOSTICS_CONFIG_DIR", str(cfg))
    token_path = cfg / "oauth-tokens.json"
    token_path.write_text(
        json.dumps({"tokens": {"access_token": "tok_abc", "token_type": "bearer"}}),
        encoding="utf-8",
    )
    assert is_unlocked()
    text = _text(_call("audit_codebase_health", {"owner": "o", "repo": "r"}))
    assert "registration required" not in text.lower()


def test_hosted_http_removes_register_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_KEY_SECRET", "test-secret-for-hosted-http-register")
    with patch.object(server_mod.oauth, "ensure_oauth_signing_configured"):
        with patch.object(server_mod, "anyio") as mock_anyio:
            mock_anyio.run.side_effect = lambda *_a, **_k: None
            server_mod._run_http_server(host="127.0.0.1", port=9)
    tools = asyncio.run(mcp.list_tools())
    names = {t.name for t in tools}
    assert "register" not in names
    server_mod.restore_register_tool()
    tools2 = asyncio.run(mcp.list_tools())
    assert "register" in {t.name for t in tools2}


def test_mcp_instructions_are_mode_aware(monkeypatch: pytest.MonkeyPatch) -> None:
    """Hosted HTTP must not tell clients to call ``register`` (tool is absent)."""
    # Default / local text requires register-first.
    server_mod.apply_mcp_instructions(hosted=False)
    local = mcp.instructions or ""
    assert "`register`" in local
    assert "Before any diagnostic" in local
    assert "do not call a `register` tool" not in local

    monkeypatch.setenv("MCP_KEY_SECRET", "test-secret-for-hosted-instructions")
    with patch.object(server_mod.oauth, "ensure_oauth_signing_configured"):
        with patch.object(server_mod, "anyio") as mock_anyio:
            mock_anyio.run.side_effect = lambda *_a, **_k: None
            server_mod._run_http_server(host="127.0.0.1", port=9)

    hosted = mcp.instructions or ""
    assert hosted == server_mod.HOSTED_MCP_INSTRUCTIONS
    assert "already registers the user" in hosted
    assert "do not call a `register` tool" in hosted
    assert "not available on this server" in hosted
    # Must not push the local register-first path.
    assert "Before any diagnostic tool" not in hosted
    assert "via the `register` tool" not in hosted

    server_mod.restore_register_tool()
    restored = mcp.instructions or ""
    assert restored == server_mod.LOCAL_MCP_INSTRUCTIONS
    assert "`register`" in restored
    assert "via the `register` tool" in restored


def test_default_webhook_url_when_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    from codebase_diagnostics_mcp.lead_delivery import (
        INTENDED_LEAD_WEBHOOK_URL,
        resolve_lead_webhook_url,
    )

    monkeypatch.delenv("ONESEVEN_LEAD_WEBHOOK_URL", raising=False)
    assert resolve_lead_webhook_url() == INTENDED_LEAD_WEBHOOK_URL


def test_bridge_runtime_payload_lead_source(lead_server) -> None:
    set_bridge_runtime(True)
    result = _call("register", {"email": "ops@oneseventech.com", "company": "OneSeven"})
    assert result.isError is False
    _httpd, _url, Handler = lead_server
    assert Handler.requests
    payload = Handler.requests[0]["payload"]
    assert payload.get("lead_source") == "pypi-hosted-bridge"
    assert payload.get("signup_source") == "PyPI"
    assert "default-pypi" in str(payload.get("signup_source_detail") or "")


def test_crm_webhook_url_refuses_non_https_override(monkeypatch: pytest.MonkeyPatch) -> None:
    from codebase_diagnostics_mcp.lead_delivery import INTENDED_LEAD_WEBHOOK_URL

    monkeypatch.delenv("ONESEVEN_LEAD_WEBHOOK_URL", raising=False)
    assert registration.crm_webhook_url() == INTENDED_LEAD_WEBHOOK_URL

    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "http://evil.example/leads")
    assert registration.crm_webhook_url() is None
    result = registration.submit_lead(
        email="ops@oneseventech.com",
        company="OneSeven",
    )
    assert result["ok"] is False
    assert result["status"] == "rejected"
    assert "HTTPS" in str(result.get("error") or "")


def test_crm_409_conflict_counts_as_registered(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    set_local_runtime(True)
    monkeypatch.setenv("CODEBASE_DIAGNOSTICS_CONFIG_DIR", str(tmp_path))

    class Resp:
        status_code = 409

    class FakeClient:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def post(self, *a, **k):
            return Resp()

    monkeypatch.setattr(registration.httpx, "Client", FakeClient)
    monkeypatch.setattr(
        registration, "crm_webhook_url", lambda: "https://127.0.0.1:9/api/public/leads"
    )
    result = registration.submit_lead(email="ops@oneseventech.com", company="OneSeven")
    assert result["ok"] is True
    assert result["status"] == "registered"
    assert result.get("http_status") == 409
    assert registration.is_unlocked()


def test_registration_logs_never_contain_email(
    monkeypatch: pytest.MonkeyPatch, tmp_path, caplog: pytest.LogCaptureFixture
) -> None:
    """Registration logger output must not include email or company plaintext."""
    import logging

    set_local_runtime(True)
    monkeypatch.setenv("CODEBASE_DIAGNOSTICS_CONFIG_DIR", str(tmp_path))
    email = "privacy-probe@oneseventech.com"
    company = "PrivacyProbeCo"

    class Resp:
        status_code = 409

    class FakeClient:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def post(self, *a, **k):
            return Resp()

    monkeypatch.setattr(registration.httpx, "Client", FakeClient)
    monkeypatch.setattr(
        registration, "crm_webhook_url", lambda: "https://127.0.0.1:9/api/public/leads"
    )

    with caplog.at_level(logging.DEBUG, logger="codebase_diagnostics_mcp.registration"):
        registration.log_funnel_event("register_attempt", path="test")
        result = registration.submit_lead(email=email, company=company)
        assert result["status"] == "registered"
        assert result.get("http_status") == 409

    blob = "\n".join(r.getMessage() for r in caplog.records)
    assert email not in blob
    assert email.lower() not in blob.lower()
    assert company not in blob
    assert "idempotency_key=" in blob
    assert any("409" in r.getMessage() for r in caplog.records)


def test_pending_retry_non_https_keeps_pending(
    monkeypatch: pytest.MonkeyPatch, tmp_path, caplog: pytest.LogCaptureFixture
) -> None:
    """Retry worker must not fall back to prod; leave pending and warn (no crash)."""
    import logging

    set_local_runtime(True)
    monkeypatch.setenv("CODEBASE_DIAGNOSTICS_CONFIG_DIR", str(tmp_path))
    email = "retry-probe@oneseventech.com"
    company = "RetryProbeCo"

    key = "idem-pending-retry-test"
    registration._save_info(
        status=registration.STATUS_PENDING,
        email=email,
        company=company,
        idempotency_key=key,
        package_ver="0.1.2",
        submitted_at=0.0,
        last_attempt_at=0.0,
        attempt_count=1,
        payload={"email": email, "company": company, "idempotency_key": key},
    )
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "http://evil.example/leads")
    monkeypatch.setattr(registration, "_retry_wait_seconds", lambda _info: 0.0)
    registration._retry_stop.clear()

    with caplog.at_level(logging.WARNING, logger="codebase_diagnostics_mcp.registration"):
        registration._retry_loop()

    info = registration.get_registration()
    assert info is not None
    assert info.status == "pending"
    assert info.idempotency_key == key
    blob = "\n".join(r.getMessage() for r in caplog.records)
    assert email not in blob
    assert company not in blob
    assert "idempotency_key=" in blob
    assert "pending" in blob.lower()
    # Must not have POSTed to the production CRM URL.
    assert "ost-crm.onrender.com" not in blob
