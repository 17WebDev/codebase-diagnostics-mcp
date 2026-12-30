"""Unset/blank webhook gating and bounded CRM retry behaviour."""

from __future__ import annotations

import logging
import math
import time

import httpx
import pytest

from codebase_diagnostics_mcp import keys, oauth
from codebase_diagnostics_mcp.lead_delivery import (
    BASE_RETRY_BACKOFF_SECONDS,
    INTENDED_LEAD_WEBHOOK_URL,
    MAX_LEAD_RETRY_ATTEMPTS,
    MAX_LEAD_RETRY_QUEUE,
    LeadPostResult,
    _parse_retry_after,
    _retry_queue,
    enqueue_lead_retry,
    maybe_enqueue_from_result,
    reset_lead_delivery_for_tests,
    resolve_lead_webhook_url,
)


@pytest.fixture(autouse=True)
def _reset(monkeypatch: pytest.MonkeyPatch) -> None:
    reset_lead_delivery_for_tests()
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "https://127.0.0.1:9/test-leads")


def test_intended_url_constant_is_ost_crm() -> None:
    assert INTENDED_LEAD_WEBHOOK_URL == "https://ost-crm.onrender.com/api/public/leads"
    assert keys.DEFAULT_LEAD_WEBHOOK_URL == INTENDED_LEAD_WEBHOOK_URL
    assert oauth.DEFAULT_LEAD_WEBHOOK_URL == INTENDED_LEAD_WEBHOOK_URL


def test_unset_webhook_sends_nothing_and_warns_once(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.delenv("ONESEVEN_LEAD_WEBHOOK_URL", raising=False)
    posts: list[object] = []

    def boom(*_a, **_k):
        posts.append(1)
        raise AssertionError("must not POST when webhook unset")

    def no_network(*_a, **_k):
        raise AssertionError("outside network must be blocked when webhook unset")

    monkeypatch.setattr("codebase_diagnostics_mcp.keys.post_lead_json", boom)
    monkeypatch.setattr("httpx.Client", no_network)
    monkeypatch.setattr("httpx.AsyncClient", no_network)
    with caplog.at_level(logging.WARNING, logger="codebase_diagnostics_mcp.lead_delivery"):
        assert resolve_lead_webhook_url() is None
        assert resolve_lead_webhook_url() is None  # warning once
        result = keys.forward_lead(email="alex@example-corp.com", company="Example Corp")
    assert result["sent"] is False
    assert "not configured" in (result.get("reason") or "").lower()
    assert posts == []
    warns = [r for r in caplog.records if "lead_webhook_unconfigured" in r.getMessage()]
    assert len(warns) == 1
    msg = warns[0].getMessage()
    assert "alex@example-corp.com" not in msg
    assert "Example Corp" not in msg
    assert "ost-crm.onrender.com" not in msg


def test_blank_webhook_sends_nothing(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "   ")
    posts: list[object] = []

    def boom(*_a, **_k):
        posts.append(1)
        raise AssertionError("must not POST when webhook blank")

    def no_network(*_a, **_k):
        raise AssertionError("outside network must be blocked when webhook blank")

    monkeypatch.setattr("codebase_diagnostics_mcp.oauth.post_lead_json", boom)
    monkeypatch.setattr("httpx.Client", no_network)
    monkeypatch.setattr("httpx.AsyncClient", no_network)
    with caplog.at_level(logging.WARNING, logger="codebase_diagnostics_mcp.lead_delivery"):
        result = oauth.forward_oauth_lead("alex@example-corp.com", "Example Corp")
    assert result["sent"] is False
    assert posts == []
    assert any("lead_webhook_unconfigured" in r.getMessage() for r in caplog.records)


def test_retry_enqueued_for_503_not_for_400() -> None:
    reset_lead_delivery_for_tests()
    payload = {"email": "a@b.co", "company": "C", "source": "Codebase Diagnostics MCP"}
    maybe_enqueue_from_result(
        "https://127.0.0.1:9/test-leads",
        payload,
        LeadPostResult(sent=False, status=503, reason="Webhook HTTP 503", retryable=True),
        event_id="evt-503",
    )
    assert any(j.event_id == "evt-503" for j in _retry_queue)

    reset_lead_delivery_for_tests()
    maybe_enqueue_from_result(
        "https://127.0.0.1:9/test-leads",
        payload,
        LeadPostResult(sent=False, status=400, reason="Webhook HTTP 400", retryable=False),
        event_id="evt-400",
    )
    assert _retry_queue == []


def test_retry_respects_attempt_cap_and_retry_after() -> None:
    reset_lead_delivery_for_tests()
    payload = {"email": "a@b.co", "company": "C", "source": "Codebase Diagnostics MCP"}
    enqueue_lead_retry(
        "https://127.0.0.1:9/test-leads",
        payload,
        attempt=0,
        delay=0.01,
        event_id="evt-cap",
    )
    assert len(_retry_queue) == 1
    # Cap: starting at MAX attempts must no-op.
    before = list(_retry_queue)
    enqueue_lead_retry(
        "https://127.0.0.1:9/test-leads",
        payload,
        attempt=MAX_LEAD_RETRY_ATTEMPTS,
        delay=0.01,
        event_id="evt-over",
    )
    assert _retry_queue == before

    # Retry-After delay is applied (capped).
    reset_lead_delivery_for_tests()
    maybe_enqueue_from_result(
        "https://127.0.0.1:9/test-leads",
        payload,
        LeadPostResult(
            sent=False,
            status=429,
            reason="Webhook HTTP 429",
            retryable=True,
            retry_after=0.05,
        ),
        event_id="evt-429",
    )
    assert len(_retry_queue) == 1
    assert _retry_queue[0].next_at <= time.time() + 1.0


def test_forward_lead_schedules_retry_without_raising(monkeypatch: pytest.MonkeyPatch) -> None:
    reset_lead_delivery_for_tests()

    def fake_post(url, payload, timeout=5.0):  # noqa: ARG001
        return LeadPostResult(
            sent=False, status=503, reason="Webhook HTTP 503", retryable=True, raw=b"{}"
        )

    monkeypatch.setattr("codebase_diagnostics_mcp.keys.post_lead_json", fake_post)
    result = keys.forward_lead(email="alex@example-corp.com", company="Example Corp")
    assert result["sent"] is False
    assert any(j.event_id == result.get("event_id") for j in _retry_queue)


@pytest.mark.parametrize(
    "raw",
    ["NaN", "nan", "Infinity", "-Infinity", "-1", "abc", ""],
)
def test_retry_after_invalid_uses_normal_backoff(raw: str) -> None:
    headers = httpx.Headers({"Retry-After": raw} if raw else {})
    assert _parse_retry_after(headers) is None

    reset_lead_delivery_for_tests()
    payload = {"email": "a@b.co", "company": "C", "source": "Codebase Diagnostics MCP"}
    before = time.time()
    maybe_enqueue_from_result(
        "https://127.0.0.1:9/test-leads",
        payload,
        LeadPostResult(
            sent=False,
            status=503,
            reason="Webhook HTTP 503",
            retryable=True,
            retry_after=_parse_retry_after(httpx.Headers({"Retry-After": raw})) if raw else float("nan"),
        ),
        event_id="evt-nan",
    )
    assert len(_retry_queue) == 1
    job = _retry_queue[0]
    assert math.isfinite(job.next_at)
    # Normal attempt-0 backoff is BASE_RETRY_BACKOFF_SECONDS (not ~0 / NaN).
    assert job.next_at >= before + BASE_RETRY_BACKOFF_SECONDS - 0.05


def test_queue_full_logs_each_drop_at_error(
    caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    reset_lead_delivery_for_tests()
    payload = {"email": "drop.me@example-corp.test", "company": "DropCo", "source": "Codebase Diagnostics MCP"}
    for i in range(MAX_LEAD_RETRY_QUEUE):
        enqueue_lead_retry(
            "https://127.0.0.1:9/test-leads",
            payload,
            attempt=0,
            delay=60.0,
            event_id=f"evt-keep-{i}",
        )
    assert len(_retry_queue) == MAX_LEAD_RETRY_QUEUE

    with caplog.at_level(logging.ERROR, logger="codebase_diagnostics_mcp.lead_delivery"):
        enqueue_lead_retry(
            "https://127.0.0.1:9/test-leads",
            payload,
            attempt=0,
            delay=60.0,
            event_id="evt-dropped-1",
        )
        enqueue_lead_retry(
            "https://127.0.0.1:9/test-leads",
            {"email": "other@example-corp.test", "company": "OtherCo", "source": "x"},
            attempt=0,
            delay=60.0,
            event_id="evt-dropped-2",
        )
    assert len(_retry_queue) == MAX_LEAD_RETRY_QUEUE
    drops = [r for r in caplog.records if "lead_webhook_retry_dropped" in r.getMessage()]
    assert len(drops) == 2
    assert all(r.levelno >= logging.ERROR for r in drops)
    blob = "\n".join(r.getMessage() for r in drops) + "\n" + capsys.readouterr().out
    assert "evt-dropped-1" in blob
    assert "evt-dropped-2" in blob
    assert "drop.me@example-corp.test" not in blob
    assert "DropCo" not in blob
    assert "OtherCo" not in blob
