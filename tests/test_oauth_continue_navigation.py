"""Unit tests for CSP form-action continue-navigation interstitial."""

from __future__ import annotations

import json
import re

import pytest

from codebase_diagnostics_mcp import oauth


def _location_replace_js_literal(html: str) -> str:
    match = re.search(r"location\.replace\((.*?)\);\s*</script>", html, flags=re.DOTALL)
    assert match, "missing location.replace(...) script"
    return match.group(1)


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


@pytest.mark.parametrize(
    "destination_url",
    [
        "http://127.0.0.1:5555/cb/</script><h1 id=inj>INJ</h1>",
        "http://127.0.0.1:5555/cb/</ScRiPt><h1 id=inj>INJ</h1>",
        "http://127.0.0.1:5555/cb?a=1&b=2</script><h1 id=inj>INJ</h1>",
    ],
)
def test_continue_page_escapes_script_breakout_in_js_string(destination_url: str) -> None:
    """json.dumps alone is not enough inside <script>; escape <>& and U+2028/U+2029."""
    html, _headers = oauth.render_continue_navigation_page(destination_url)

    # No raw breakout markup (entity-escaped copies inside href/meta are fine).
    assert "<h1 id=inj>" not in html
    assert '<h1 id="inj">' not in html
    assert re.search(r"<h1\b[^>]*\bid\s*=\s*['\"]?inj\b", html, flags=re.IGNORECASE) is None
    assert re.search(r"</script\s*>\s*<h1\b", html, flags=re.IGNORECASE) is None
    assert len(re.findall(r"<script\b", html, flags=re.IGNORECASE)) == 1

    literal = _location_replace_js_literal(html)
    assert "<" not in literal
    assert ">" not in literal
    if "&" in destination_url:
        assert "\\u0026" in literal
        assert "&" not in literal
    assert "\\u003c" in literal
    assert "\\u003e" in literal
    decoded = json.loads(literal)
    assert decoded == destination_url
    assert oauth.continue_navigation_url_from_html(html) == destination_url
