"""Real uvicorn access-log privacy: route templates, no raise, no PII in 500s."""

from __future__ import annotations

import logging
import threading
from urllib.parse import quote

import httpx
import pytest
import uvicorn
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from codebase_diagnostics_mcp.privacy_log import (
    REDACTED_PATH,
    PrivacyExceptionMiddleware,
    install_privacy_log_filters,
    reset_privacy_log_for_tests,
    route_template_for_path,
)

EMAIL = "uvicorn.probe@example-corp.test"
KEY = "ost_uvicorn_probe_key_secret_value"


async def _ok(request: Request) -> JSONResponse:
    return JSONResponse({"ok": True})


async def _boom(request: Request) -> JSONResponse:
    raise RuntimeError(f"leak {EMAIL} {KEY} gho_github_token_secret_value")


@pytest.fixture()
def uvicorn_server(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture):
    reset_privacy_log_for_tests()
    install_privacy_log_filters()
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "https://127.0.0.1:9/test-leads")

    # Install PrivacyExceptionMiddleware *inside* Starlette so it runs before
    # ServerErrorMiddleware swallows endpoint exceptions.
    app = Starlette(
        routes=[
            Route("/health", endpoint=_ok, methods=["GET"]),
            Route("/api/keys", endpoint=_ok, methods=["POST"]),
            Route("/mcp", endpoint=_ok, methods=["GET"]),
            Route("/explode", endpoint=_boom, methods=["GET"]),
        ],
        middleware=[Middleware(PrivacyExceptionMiddleware)],
    )

    config = uvicorn.Config(app, host="127.0.0.1", port=8769, log_level="info")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    # Wait until listening.
    for _ in range(50):
        try:
            httpx.get("http://127.0.0.1:8769/health", timeout=0.2)
            break
        except Exception:
            import time

            time.sleep(0.05)
    with caplog.at_level(logging.INFO):
        yield "http://127.0.0.1:8769"
    server.should_exit = True
    thread.join(timeout=5)
    reset_privacy_log_for_tests()


def test_uvicorn_access_log_uses_templates_not_keys(
    uvicorn_server: str, caplog: pytest.LogCaptureFixture
) -> None:
    # Path + query with key and email.
    httpx.get(f"{uvicorn_server}/mcp?key={KEY}&email={EMAIL}", timeout=2)
    # Encoded key in an unknown path.
    encoded = quote(KEY, safe="")
    httpx.get(f"{uvicorn_server}/secret/{encoded}", timeout=2)
    # Malformed URL-ish path that previously broke urlsplit-based redaction.
    httpx.get(f"{uvicorn_server}/mcp", headers={"X-Weird": "http://[bad/path"}, timeout=2)
    # OAuth-style state + unknown fields (email/name/company) — whole query must go.
    state = "oauth-state-value-should-never-appear"
    httpx.get(
        f"{uvicorn_server}/mcp"
        f"?state={state}"
        f"&email={quote(EMAIL)}"
        f"&name={quote('Ada Lovelace')}"
        f"&company={quote('Example Corp')}",
        timeout=2,
    )

    access_blob = "\n".join(
        r.getMessage() for r in caplog.records if r.name == "uvicorn.access"
    )
    all_blob = "\n".join(r.getMessage() for r in caplog.records)
    assert KEY not in all_blob
    assert EMAIL not in all_blob
    assert "ost_uvicorn" not in all_blob
    # Known route appears as template in access logs.
    assert "/mcp" in access_blob
    # Entire query string dropped (not selectively redacted).
    assert "?" not in access_blob
    assert "state=" not in access_blob
    assert state not in access_blob
    assert "Ada" not in access_blob
    assert "Lovelace" not in access_blob
    assert "Example" not in access_blob
    assert quote(EMAIL, safe="") not in access_blob
    # Unknown path must not echo the key material.
    assert KEY not in access_blob
    assert encoded not in access_blob or encoded == ""


def test_uvicorn_unhandled_exception_omits_pii(
    uvicorn_server: str, capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    resp = httpx.get(f"{uvicorn_server}/explode", timeout=2)
    assert resp.status_code == 500
    out = capsys.readouterr()
    blob = "\n".join([out.out, out.err, "\n".join(r.getMessage() for r in caplog.records)])
    assert EMAIL not in blob
    assert KEY not in blob
    assert "gho_github_token_secret_value" not in blob
    assert "leak " not in blob
    assert any(
        '"event":"unhandled_exception"' in line or "unhandled_exception" in line
        for line in (out.out + out.err).splitlines()
    )


def test_route_template_fail_closed_malformed() -> None:
    assert route_template_for_path("http://[bad/path") == REDACTED_PATH
    assert route_template_for_path("/api/keys?page=ost_x") == "/api/keys"
