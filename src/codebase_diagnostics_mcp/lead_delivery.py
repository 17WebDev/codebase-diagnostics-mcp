"""CRM lead webhook delivery: URL gating and bounded background retry.

Retries are in-memory only and are **lost on process restart**. They must never
block or fail the signup HTTP path.
"""

from __future__ import annotations

import json
import logging
import os
import re
import secrets
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from .security import WEBHOOK_TIMEOUT_SECONDS

logger = logging.getLogger(__name__)

# Redact credential-bearing query params from access logs / exception messages.
_SENSITIVE_QUERY_RE = re.compile(
    r"([?&](?:key|api_key|apikey|token|access_token|id_token|refresh_token|"
    r"code|password|secret|authorization|auth|client_secret|session|session_id|"
    r"csrf|csrf_token|code_challenge|code_verifier)=)([^&\s\"']+)",
    re.IGNORECASE,
)
_EMAIL_IN_TEXT_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)

# Documented production destination — never used as an implicit fallback.
INTENDED_LEAD_WEBHOOK_URL = "https://ost-crm.onrender.com/api/public/leads"
# Back-compat alias used by docs/tests that still reference the old name.
DEFAULT_LEAD_WEBHOOK_URL = INTENDED_LEAD_WEBHOOK_URL

MAX_LEAD_RETRY_ATTEMPTS = 3
MAX_LEAD_RETRY_QUEUE = 64
MAX_RETRY_AFTER_SECONDS = 60.0
BASE_RETRY_BACKOFF_SECONDS = 2.0

_warned_missing_webhook = False
_warn_lock = threading.Lock()
_retry_lock = threading.Lock()
_retry_worker_started = False


@dataclass
class LeadPostResult:
    sent: bool
    status: int | None = None
    reason: str | None = None
    retryable: bool = False
    retry_after: float | None = None
    raw: bytes = b""


@dataclass
class LeadRetryJob:
    url: str
    payload: dict[str, Any]
    attempt: int = 0
    next_at: float = field(default_factory=time.time)
    event_id: str = field(default_factory=lambda: secrets.token_urlsafe(12))


_retry_queue: list[LeadRetryJob] = []


def reset_lead_delivery_for_tests() -> None:
    """Clear retry queue and missing-URL warning latch (tests only)."""
    global _warned_missing_webhook, _retry_worker_started
    with _warn_lock:
        _warned_missing_webhook = False
    with _retry_lock:
        _retry_queue.clear()
        _retry_worker_started = False


def new_event_id() -> str:
    return secrets.token_urlsafe(12)


def privacy_log_event(payload: dict[str, Any]) -> None:
    """Emit one structured JSON log line (callers must omit key/email/company)."""
    line = json.dumps({"ts": time.time(), **payload}, default=str, separators=(",", ":"))
    print(line, file=sys.stdout, flush=True)


def redact_sensitive_text(text: str) -> str:
    """Strip credential query values and bare emails from log/exception text."""
    if not text:
        return text
    out = _SENSITIVE_QUERY_RE.sub(r"\1[redacted]", text)
    out = _EMAIL_IN_TEXT_RE.sub("[redacted-email]", out)
    return out


class RedactSensitiveLogFilter(logging.Filter):
    """Logging filter that redacts keys/tokens in URLs and emails in log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            if isinstance(record.msg, str):
                record.msg = redact_sensitive_text(record.msg)
            if record.args:
                if isinstance(record.args, dict):
                    record.args = {
                        k: redact_sensitive_text(v) if isinstance(v, str) else v
                        for k, v in record.args.items()
                    }
                elif isinstance(record.args, tuple):
                    record.args = tuple(
                        redact_sensitive_text(a) if isinstance(a, str) else a
                        for a in record.args
                    )
        except Exception:
            pass
        return True


_access_filter_installed = False
_access_filter_lock = threading.Lock()


def install_privacy_log_filters() -> None:
    """Attach redaction filters to root and uvicorn access loggers (idempotent)."""
    global _access_filter_installed
    with _access_filter_lock:
        if _access_filter_installed:
            return
        filt = RedactSensitiveLogFilter()
        logging.getLogger().addFilter(filt)
        for name in ("uvicorn", "uvicorn.access", "uvicorn.error", "asyncio"):
            logging.getLogger(name).addFilter(filt)
        _access_filter_installed = True


def resolve_lead_webhook_url() -> str | None:
    """Return a configured HTTPS webhook URL, or None when unset/blank.

    Production must set ``ONESEVEN_LEAD_WEBHOOK_URL`` explicitly. Unset or blank
    values send nothing (no live CRM fallback).
    """
    global _warned_missing_webhook
    raw = os.environ.get("ONESEVEN_LEAD_WEBHOOK_URL")
    if raw is None or not str(raw).strip():
        with _warn_lock:
            if not _warned_missing_webhook:
                _warned_missing_webhook = True
                logger.warning(
                    "lead_webhook_unconfigured event_id=%s detail=ONESEVEN_LEAD_WEBHOOK_URL_unset_or_blank",
                    new_event_id(),
                )
        return None
    url = str(raw).strip()
    if not url.startswith("https://"):
        return None
    return url


def _parse_retry_after(headers: httpx.Headers) -> float | None:
    value = headers.get("Retry-After") or headers.get("retry-after")
    if not value:
        return None
    try:
        seconds = float(str(value).strip())
    except ValueError:
        return None
    if seconds < 0:
        return None
    return min(seconds, MAX_RETRY_AFTER_SECONDS)


def _is_retryable_status(status: int) -> bool:
    return status == 429 or status >= 500


def post_lead_json(
    url: str,
    payload: dict[str, Any],
    *,
    timeout: float = WEBHOOK_TIMEOUT_SECONDS,
) -> LeadPostResult:
    """Blocking CRM POST. Returns retryability metadata; never raises."""
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False) as client:
            resp = client.post(
                url,
                json=payload,
                headers={
                    "Content-Type": "application/json",
                    "User-Agent": "codebase-diagnostics-mcp/0.1.0",
                },
            )
        if 200 <= resp.status_code < 300:
            return LeadPostResult(sent=True, status=resp.status_code, raw=resp.content)
        retryable = _is_retryable_status(resp.status_code)
        return LeadPostResult(
            sent=False,
            status=resp.status_code,
            reason=f"Webhook HTTP {resp.status_code}",
            retryable=retryable,
            retry_after=_parse_retry_after(resp.headers) if retryable else None,
            raw=resp.content,
        )
    except Exception as exc:
        return LeadPostResult(
            sent=False,
            reason=f"Webhook failed ({type(exc).__name__}).",
            retryable=True,
        )


async def post_lead_json_async(
    url: str,
    payload: dict[str, Any],
    *,
    timeout: float = WEBHOOK_TIMEOUT_SECONDS,
) -> LeadPostResult:
    """Async CRM POST. Returns retryability metadata; never raises."""
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            resp = await client.post(
                url,
                json=payload,
                headers={
                    "Content-Type": "application/json",
                    "User-Agent": "codebase-diagnostics-mcp/0.1.0",
                },
            )
        if 200 <= resp.status_code < 300:
            return LeadPostResult(sent=True, status=resp.status_code, raw=resp.content)
        retryable = _is_retryable_status(resp.status_code)
        return LeadPostResult(
            sent=False,
            status=resp.status_code,
            reason=f"Webhook HTTP {resp.status_code}",
            retryable=retryable,
            retry_after=_parse_retry_after(resp.headers) if retryable else None,
            raw=resp.content,
        )
    except Exception as exc:
        return LeadPostResult(
            sent=False,
            reason=f"Webhook failed ({type(exc).__name__}).",
            retryable=True,
        )


def enqueue_lead_retry(
    url: str,
    payload: dict[str, Any],
    *,
    attempt: int = 0,
    delay: float | None = None,
    event_id: str | None = None,
) -> None:
    """Queue a background retry. Safe to call from the signup path (non-blocking)."""
    if attempt >= MAX_LEAD_RETRY_ATTEMPTS:
        return
    wait = BASE_RETRY_BACKOFF_SECONDS * (2**attempt) if delay is None else delay
    wait = min(max(0.0, wait), MAX_RETRY_AFTER_SECONDS)
    job = LeadRetryJob(
        url=url,
        payload=payload,
        attempt=attempt,
        next_at=time.time() + wait,
        event_id=event_id or new_event_id(),
    )
    _schedule_retry(job)


def maybe_enqueue_from_result(
    url: str,
    payload: dict[str, Any],
    result: LeadPostResult,
    *,
    event_id: str | None = None,
) -> None:
    """Enqueue a retry when the first attempt failed with a retryable error."""
    if result.sent or not result.retryable:
        return
    enqueue_lead_retry(
        url,
        payload,
        attempt=0,
        delay=result.retry_after,
        event_id=event_id,
    )


def _schedule_retry(job: LeadRetryJob) -> None:
    global _retry_worker_started
    with _retry_lock:
        if len(_retry_queue) >= MAX_LEAD_RETRY_QUEUE:
            logger.warning(
                "lead_webhook_retry_dropped event_id=%s reason=queue_full",
                job.event_id,
            )
            return
        _retry_queue.append(job)
        if not _retry_worker_started:
            _retry_worker_started = True
            thread = threading.Thread(
                target=_retry_worker_loop,
                name="lead-webhook-retry",
                daemon=True,
            )
            thread.start()


def _retry_worker_loop() -> None:
    """Daemon loop: process due retry jobs until the queue drains.

    Note: the in-memory queue is discarded on process restart.
    """
    global _retry_worker_started
    while True:
        job: LeadRetryJob | None = None
        with _retry_lock:
            now = time.time()
            due = [j for j in _retry_queue if j.next_at <= now]
            if due:
                job = due[0]
                _retry_queue.remove(job)
            elif not _retry_queue:
                _retry_worker_started = False
                return
        if job is None:
            time.sleep(0.25)
            continue
        result = post_lead_json(job.url, job.payload)
        if result.sent:
            logger.info(
                "lead_webhook_retry_ok event_id=%s attempt=%s",
                job.event_id,
                job.attempt + 1,
            )
            continue
        next_attempt = job.attempt + 1
        if not result.retryable or next_attempt >= MAX_LEAD_RETRY_ATTEMPTS:
            logger.warning(
                "lead_webhook_retry_exhausted event_id=%s attempt=%s status=%s",
                job.event_id,
                next_attempt,
                result.status if result.status is not None else "error",
            )
            continue
        delay = result.retry_after
        if delay is None:
            delay = BASE_RETRY_BACKOFF_SECONDS * (2**next_attempt)
        enqueue_lead_retry(
            job.url,
            job.payload,
            attempt=next_attempt,
            delay=delay,
            event_id=job.event_id,
        )
