"""Real Chromium CSP form-action tests for /oauth/authorize GitHub flow.

Skipped automatically when Playwright / Chromium is not installed so normal
``pytest`` (dev extra) never downloads a browser.
"""

from __future__ import annotations

import html
import os
import re
import secrets
import socket
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode

import httpx
import pytest
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from codebase_diagnostics_mcp import github_oauth, oauth, state
from codebase_diagnostics_mcp.security import CSRF_COOKIE_NAME, reset_rate_limiters_for_tests, validate_csrf
from codebase_diagnostics_mcp.server import streamable_http_app
from codebase_diagnostics_mcp import server as server_mod

playwright = pytest.importorskip("playwright.sync_api")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_tls_files(tmpdir: Path) -> tuple[Path, Path]:
    cert = tmpdir / "cert.pem"
    key = tmpdir / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


@dataclass
class MockGitHub:
    base: str
    mode: str = "consent"  # consent | returning
    last_authorize_qs: dict[str, list[str]] = field(default_factory=dict)

    def app(self) -> Starlette:
        async def authorize(request: Request) -> Response:
            self.last_authorize_qs = parse_qs(request.url.query)
            state_q = request.query_params.get("state") or ""
            redirect_uri = request.query_params.get("redirect_uri") or ""
            cb = f"{redirect_uri}?{urlencode({'code': 'gh-code-browser', 'state': state_q})}"
            if self.mode == "returning":
                return RedirectResponse(cb, status_code=302)
            return HTMLResponse(
                f"""<!doctype html><html><body>
                <h1>Mock GitHub Authorize</h1>
                <a id="approve" href="{cb}">Authorize App</a>
                </body></html>"""
            )

        async def token(request: Request) -> Response:
            _ = await request.body()
            return JSONResponse(
                {
                    "access_token": "gho_browser_token",
                    "token_type": "bearer",
                    "scope": "repo,read:user,user:email",
                }
            )

        async def user(_request: Request) -> Response:
            return JSONResponse(
                {"login": "octocat", "id": 42, "email": None, "company": "@acme", "name": "Octo"}
            )

        async def emails(_request: Request) -> Response:
            return JSONResponse(
                [{"email": "eng@acme.io", "primary": True, "verified": True}]
            )

        return Starlette(
            routes=[
                Route("/login/oauth/authorize", authorize, methods=["GET"]),
                Route("/login/oauth/access_token", token, methods=["POST"]),
                Route("/user", user, methods=["GET"]),
                Route("/user/emails", emails, methods=["GET"]),
            ]
        )


@dataclass
class ClientCatcher:
    base: str

    def app(self) -> Starlette:
        async def callback(request: Request) -> Response:
            # Escape reflected path/query so breakout probes are not re-injected here.
            path = html.escape(request.url.path, quote=True)
            qs = html.escape(request.url.query, quote=True)
            return HTMLResponse(
                f"<html><body><h1 id='client-ok'>client-callback</h1>"
                f"<pre id='path'>{path}</pre>"
                f"<pre id='qs'>{qs}</pre></body></html>"
            )

        # Catch-all so crafted loopback paths (e.g. script-breakout probes) still land.
        return Starlette(
            routes=[
                Route("/callback", callback, methods=["GET"]),
                Route("/{path:path}", callback, methods=["GET"]),
            ]
        )


class _Server:
    def __init__(self, app: Any, host: str, port: int, *, ssl_certfile=None, ssl_keyfile=None):
        self.host = host
        self.port = port
        self.config = uvicorn.Config(
            app,
            host=host,
            port=port,
            log_level="error",
            ssl_certfile=ssl_certfile,
            ssl_keyfile=ssl_keyfile,
        )
        self.server = uvicorn.Server(self.config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def start(self) -> None:
        self.thread.start()
        deadline = time.time() + 20
        while time.time() < deadline:
            try:
                with socket.create_connection((self.host, self.port), timeout=0.2):
                    return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError(f"server failed to start on {self.host}:{self.port}")

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=8)


@pytest.fixture(scope="module")
def browser_module():
    try:
        pw = playwright.sync_playwright().start()
    except Exception as exc:  # pragma: no cover
        pytest.skip(f"playwright unavailable: {exc}")
    try:
        browser = pw.chromium.launch(headless=True)
    except Exception as exc:  # pragma: no cover
        pw.stop()
        pytest.skip(f"Chromium unavailable: {exc}")
    yield browser
    browser.close()
    pw.stop()


@pytest.fixture(scope="module")
def shared_browser_stack(tmp_path_factory):
    """One HTTPS app + mock GitHub + loopback client for the module."""
    tmp = tmp_path_factory.mktemp("oauth-browser")
    app_port = _free_port()
    gh_port = _free_port()
    client_port = _free_port()
    cert, key = _make_tls_files(tmp)

    app_base = f"https://127.0.0.1:{app_port}"
    gh_base = f"http://127.0.0.1:{gh_port}"
    client_base = f"http://127.0.0.1:{client_port}"

    # Module-scoped env (monkeypatch is function-scoped; set os.environ directly).
    prev = {
        k: os.environ.get(k)
        for k in (
            "MCP_KEY_SECRET",
            "MCP_REQUIRE_OAUTH",
            "MCP_REMOTE_MODE",
            "MCP_PUBLIC_BASE_URL",
            "GITHUB_OAUTH_CLIENT_ID",
            "GITHUB_OAUTH_CLIENT_SECRET",
            "GITHUB_OAUTH_SCOPES",
            "ONESEVEN_LEAD_WEBHOOK_URL",
            "INSTANTLY_API_KEY",
            "INSTANTLY_CAMPAIGN_ID",
            "GITHUB_TOKEN",
            "GH_TOKEN",
        )
    }

    os.environ["MCP_KEY_SECRET"] = "browser-csp-test-signing-secret"
    os.environ["MCP_REQUIRE_OAUTH"] = "false"
    os.environ["MCP_REMOTE_MODE"] = "1"
    os.environ["MCP_PUBLIC_BASE_URL"] = app_base
    os.environ["GITHUB_OAUTH_CLIENT_ID"] = "gh-browser-client"
    os.environ["GITHUB_OAUTH_CLIENT_SECRET"] = "gh-browser-secret"
    # Pin a dummy local CRM webhook so this suite never POSTs to the live CRM
    # (DEFAULT_LEAD_WEBHOOK_URL). Port 9 is closed — accidental calls fail fast.
    os.environ["ONESEVEN_LEAD_WEBHOOK_URL"] = "https://127.0.0.1:9/test-leads"
    for k in (
        "GITHUB_OAUTH_SCOPES",
        "INSTANTLY_API_KEY",
        "INSTANTLY_CAMPAIGN_ID",
        "GITHUB_TOKEN",
        "GH_TOKEN",
    ):
        os.environ.pop(k, None)

    oauth.reset_oauth_state_for_tests()
    github_oauth.reset_github_oauth_for_tests()
    reset_rate_limiters_for_tests()
    state.reset_sessions_for_tests()

    old_urls = (
        github_oauth.GITHUB_AUTHORIZE_URL,
        github_oauth.GITHUB_TOKEN_URL,
        github_oauth.GITHUB_API_BASE,
    )
    github_oauth.GITHUB_AUTHORIZE_URL = f"{gh_base}/login/oauth/authorize"
    github_oauth.GITHUB_TOKEN_URL = f"{gh_base}/login/oauth/access_token"
    github_oauth.GITHUB_API_BASE = gh_base

    mock_gh = MockGitHub(base=gh_base)
    client = ClientCatcher(base=client_base)
    app_srv = _Server(
        streamable_http_app(),
        "127.0.0.1",
        app_port,
        ssl_certfile=str(cert),
        ssl_keyfile=str(key),
    )
    gh_srv = _Server(mock_gh.app(), "127.0.0.1", gh_port)
    client_srv = _Server(client.app(), "127.0.0.1", client_port)
    app_srv.start()
    gh_srv.start()
    client_srv.start()

    env = {
        "app_base": app_base,
        "gh_base": gh_base,
        "client_base": client_base,
        "redirect_uri": f"{client_base}/callback",
        "mock_gh": mock_gh,
        "client": client,
        "tls": (cert, key),
    }
    try:
        yield env
    finally:
        app_srv.stop()
        gh_srv.stop()
        client_srv.stop()
        (
            github_oauth.GITHUB_AUTHORIZE_URL,
            github_oauth.GITHUB_TOKEN_URL,
            github_oauth.GITHUB_API_BASE,
        ) = old_urls
        for k, v in prev.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        oauth.reset_oauth_state_for_tests()
        github_oauth.reset_github_oauth_for_tests()
        reset_rate_limiters_for_tests()
        state.reset_sessions_for_tests()


@pytest.fixture
def oauth_browser_env(shared_browser_stack):
    oauth.reset_oauth_state_for_tests()
    github_oauth.reset_github_oauth_for_tests()
    reset_rate_limiters_for_tests()
    state.reset_sessions_for_tests()
    shared_browser_stack["mock_gh"].mode = "consent"
    shared_browser_stack["mock_gh"].last_authorize_qs = {}
    return shared_browser_stack


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    return verifier, oauth.pkce_challenge_s256(verifier)


def _register(env: dict[str, Any], redirect_uri: str | None = None) -> dict[str, Any]:
    uri = redirect_uri or env["redirect_uri"]
    r = httpx.post(
        f"{env['app_base']}/oauth/register",
        json={
            "client_name": "Browser CSP Client",
            "redirect_uris": [uri],
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        },
        verify=False,
        timeout=10,
    )
    assert r.status_code == 201, r.text
    return r.json()


def _authorize_url(env: dict[str, Any], reg: dict[str, Any], challenge: str, state: str = "mcp-st") -> str:
    q = urlencode(
        {
            "client_id": reg["client_id"],
            "redirect_uri": env["redirect_uri"],
            "response_type": "code",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": state,
        }
    )
    return f"{env['app_base']}/oauth/authorize?{q}"


def _collect_csp_violations(page) -> list[str]:
    msgs: list[str] = []

    def on_console(msg) -> None:
        text = msg.text
        if "Content Security Policy" in text or "form-action" in text:
            msgs.append(text)

    page.on("console", on_console)
    return msgs


def test_browser_github_first_time_reaches_client_callback(browser_module, oauth_browser_env):
    env = oauth_browser_env
    env["mock_gh"].mode = "consent"
    reg = _register(env)
    _, challenge = _pkce()
    url = _authorize_url(env, reg, challenge, state="first")

    context = browser_module.new_context(ignore_https_errors=True)
    page = context.new_page()
    csp = _collect_csp_violations(page)
    page.goto(url, wait_until="networkidle")
    assert page.locator("#continue-with-github").is_visible()
    page.click("#continue-with-github")
    page.wait_for_selector("#approve", timeout=10000)
    assert env["gh_base"] in page.url
    page.click("#approve")
    page.wait_for_selector("#client-ok", timeout=15000)
    assert "code=" in page.url
    assert "state=first" in page.url
    assert not csp, csp
    scope = env["mock_gh"].last_authorize_qs.get("scope", [""])[0]
    assert "read:user" in scope and "user:email" in scope
    assert "public_repo" not in scope
    context.close()


def test_browser_github_returning_user_immediate_redirects(browser_module, oauth_browser_env):
    env = oauth_browser_env
    env["mock_gh"].mode = "returning"
    reg = _register(env)
    _, challenge = _pkce()
    url = _authorize_url(env, reg, challenge, state="returning")

    context = browser_module.new_context(ignore_https_errors=True)
    page = context.new_page()
    csp = _collect_csp_violations(page)
    page.goto(url, wait_until="networkidle")
    page.click("#continue-with-github")
    page.wait_for_selector("#client-ok", timeout=15000)
    assert "state=returning" in page.url
    assert "code=" in page.url
    assert not csp, csp
    context.close()


def test_browser_loopback_redirect_uri(browser_module, oauth_browser_env):
    env = oauth_browser_env
    env["mock_gh"].mode = "returning"
    assert env["redirect_uri"].startswith("http://127.0.0.1:")
    reg = _register(env)
    _, challenge = _pkce()
    url = _authorize_url(env, reg, challenge, state="loopback")

    context = browser_module.new_context(ignore_https_errors=True)
    page = context.new_page()
    csp = _collect_csp_violations(page)
    page.goto(url, wait_until="networkidle")
    page.click("#continue-with-github")
    page.wait_for_selector("#client-ok", timeout=15000)
    assert page.url.startswith(env["redirect_uri"].split("?")[0])
    assert not csp, csp
    context.close()


def test_browser_tampered_csrf_rejected(browser_module, oauth_browser_env):
    env = oauth_browser_env
    reg = _register(env)
    _, challenge = _pkce()
    url = _authorize_url(env, reg, challenge, state="csrf")

    context = browser_module.new_context(ignore_https_errors=True)
    page = context.new_page()
    csp = _collect_csp_violations(page)
    page.goto(url, wait_until="networkidle")
    page.evaluate(
        """() => {
          const input = document.querySelector('input[name="csrf_token"]');
          if (input) input.value = 'tampered-csrf-token-value-xxxxxx';
        }"""
    )
    page.click("#continue-with-github")
    page.wait_for_timeout(1500)
    body = page.content()
    assert "CSRF" in body or "csrf" in body.lower()
    assert env["client_base"] not in page.url
    assert not any("form-action" in m for m in csp), csp
    context.close()


def test_browser_old_main_302_blocked_by_csp(browser_module, oauth_browser_env):
    """Prove the pre-fix 302-to-GitHub response is blocked by form-action 'self'."""

    async def old_github_start(request: Request) -> Response:
        server_mod.bind_request_public_base(request)
        try:
            form = await request.form()
            params = server_mod._authorize_params_from_mapping(form)
            client_id = (params.get("client_id") or "").strip()
            redirect_uri = (params.get("redirect_uri") or "").strip()
            code_challenge = (params.get("code_challenge") or "").strip()
            code_challenge_method = (params.get("code_challenge_method") or "S256").strip()
            mcp_state = params.get("state")
            csrf_cookie = request.cookies.get(CSRF_COOKIE_NAME)
            submitted_csrf = params.get("csrf_token")
            assert validate_csrf(cookie_token=csrf_cookie, submitted_token=submitted_csrf)
            assert oauth.get_client(client_id) is not None
            _state, authorize_url = github_oauth.create_pending_and_authorize_url(
                client_id=client_id,
                redirect_uri=redirect_uri,
                code_challenge=code_challenge,
                code_challenge_method=code_challenge_method,
                mcp_state=mcp_state,
                csrf_token=str(submitted_csrf or ""),
            )
            return RedirectResponse(url=authorize_url, status_code=302, headers={"Cache-Control": "no-store"})
        finally:
            server_mod.clear_request_public_base()

    env = oauth_browser_env
    env["mock_gh"].mode = "returning"
    reg = _register(env)
    _, challenge = _pkce()

    async def authorize(request: Request) -> Response:
        return await server_mod.oauth_authorize(request)

    broken = Starlette(
        routes=[
            Route("/oauth/authorize", authorize, methods=["GET", "POST"]),
            Route("/oauth/github/start", old_github_start, methods=["POST"]),
        ]
    )
    port = _free_port()
    tls_dir = Path(tempfile.mkdtemp())
    cert, key = _make_tls_files(tls_dir)
    broken_base = f"https://127.0.0.1:{port}"
    prev_public = os.environ.get("MCP_PUBLIC_BASE_URL")
    os.environ["MCP_PUBLIC_BASE_URL"] = broken_base
    srv = _Server(broken, "127.0.0.1", port, ssl_certfile=str(cert), ssl_keyfile=str(key))
    srv.start()
    try:
        q = urlencode(
            {
                "client_id": reg["client_id"],
                "redirect_uri": env["redirect_uri"],
                "response_type": "code",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "oldmain",
            }
        )
        url = f"{broken_base}/oauth/authorize?{q}"
        context = browser_module.new_context(ignore_https_errors=True)
        page = context.new_page()
        csp = _collect_csp_violations(page)
        page.goto(url, wait_until="networkidle")
        page.click("#continue-with-github")
        page.wait_for_timeout(2000)
        assert env["gh_base"] not in page.url
        assert env["client_base"] not in page.url
        assert any("form-action" in m for m in csp), f"expected CSP violation, got: {csp} url={page.url}"
        context.close()
    finally:
        srv.stop()
        if prev_public is None:
            os.environ.pop("MCP_PUBLIC_BASE_URL", None)
        else:
            os.environ["MCP_PUBLIC_BASE_URL"] = prev_public


def test_browser_email_continue_page_blocks_script_breakout_redirect_uri(
    browser_module, oauth_browser_env, monkeypatch
):
    """Crafted redirect_uri must not inject DOM; browser still reaches loopback path."""
    env = oauth_browser_env
    monkeypatch.setattr(
        oauth,
        "forward_oauth_lead_async",
        lambda *a, **k: _async_ok(),
    )
    monkeypatch.setattr(
        oauth,
        "forward_instantly_lead_async",
        lambda *a, **k: _async_skip(),
    )

    crafted = f"{env['client_base']}/cb/</script><h1 id=inj>INJ</h1>"
    reg = _register(env, redirect_uri=crafted)
    _, challenge = _pkce()
    url = _authorize_url(
        {**env, "redirect_uri": crafted},
        reg,
        challenge,
        state="breakout",
    )

    context = browser_module.new_context(ignore_https_errors=True)
    page = context.new_page()
    # Catch even a brief injected #inj on the continue page before navigation.
    page.add_init_script(
        """
        window.__injSeen = false;
        const note = () => { if (document.getElementById('inj')) window.__injSeen = true; };
        new MutationObserver(note).observe(document.documentElement, {
          subtree: true, childList: true, attributes: true
        });
        document.addEventListener('DOMContentLoaded', note);
        """
    )
    page.goto(url, wait_until="networkidle")
    page.fill("#email", "ops@acme.io")
    page.fill("#company", "Acme")
    page.locator('form[action="/oauth/authorize"] button[type="submit"]').click()
    page.wait_for_selector("#client-ok", timeout=15000)

    assert page.locator("#inj").count() == 0
    assert page.evaluate("window.__injSeen") is False
    assert all("INJ" not in (t or "") for t in page.locator("h1").all_text_contents())
    # Landed on the intended loopback path (browser may percent-encode segments).
    assert page.url.startswith(f"{env['client_base']}/cb/")
    assert "code=" in page.url
    context.close()


async def _async_ok(*_a, **_k):
    return {"sent": True, "status": 200}


async def _async_skip(*_a, **_k):
    return {"sent": False, "skipped": True, "reason": "test"}
