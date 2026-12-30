"""Unit tests for CSP form-action continue-navigation interstitial."""

from __future__ import annotations

import re

import pytest

from codebase_diagnostics_mcp import oauth


def test_authorize_csp_keeps_form_action_self_without_wildcards() -> None:
    csp = oauth.authorize_csp()
    assert "form-action 'self'" in csp
    assert "*" not in csp
    assert "unsafe-inline" in csp  # styles only
    assert "script-src" not in csp
    assert oauth.AUTHORIZE_SECURITY_HEADERS["Content-Security-Policy"] == csp


def test_continue_page_uses_nonce_script_and_keeps_form_action_self() -> None:
    html, headers = oauth.render_continue_navigation_page(
        "https://github.com/login/oauth/authorize?client_id=x",
        heading="Continue to GitHub",
        link_text="Continue to GitHub",
    )
    csp = headers["Content-Security-Policy"]
    assert "form-action 'self'" in csp
    assert "*" not in csp
    assert "script-src 'unsafe-inline'" not in csp
    nonce_match = re.search(r"script-src 'nonce-([^']+)'", csp)
    assert nonce_match, csp
    nonce = nonce_match.group(1)
    assert f'nonce="{nonce}"' in html
    assert 'id="continue-link"' in html
    assert 'href="https://github.com/login/oauth/authorize?client_id=x"' in html
    assert "location.replace(" in html
    assert 'http-equiv="refresh"' in html
    assert oauth.continue_navigation_url_from_html(html) == (
        "https://github.com/login/oauth/authorize?client_id=x"
    )


def test_continue_page_allows_loopback_and_custom_scheme() -> None:
    loopback = "http://127.0.0.1:54321/callback?code=abc&state=s"
    html, _ = oauth.render_continue_navigation_page(loopback)
    assert oauth.continue_navigation_url_from_html(html) == loopback

    custom = "cursor://anysphere.cursor-mcp/oauth/callback?code=abc&state=s"
    html2, _ = oauth.render_continue_navigation_page(custom)
    assert oauth.continue_navigation_url_from_html(html2) == custom


@pytest.mark.parametrize(
    "bad",
    [
        "javascript:alert(1)",
        "data:text/html,hi",
        "file:///etc/passwd",
        "/relative/path",
        "",
        "https://evil.example/\nLocation: https://evil",
    ],
)
def test_continue_page_rejects_unsafe_urls(bad: str) -> None:
    with pytest.raises(ValueError):
        oauth.render_continue_navigation_page(bad)


def test_is_safe_continue_url() -> None:
    assert oauth.is_safe_continue_url("https://github.com/login/oauth/authorize")
    assert oauth.is_safe_continue_url("http://127.0.0.1:9/callback")
    assert oauth.is_safe_continue_url("cursor://anysphere.cursor-mcp/oauth/callback")
    assert not oauth.is_safe_continue_url("javascript:alert(1)")
    assert not oauth.is_safe_continue_url("/oauth/authorize")
