"""Required in-chat registration (email + company) for local / PyPI CLI paths.

Both ``--local`` and the default stdio path require email and company before
**any** tool runs — including demos. Personal addresses (e.g. Gmail) are
accepted; disposable addresses are rejected. Registration unlocks local tools.

Registration happens inside the chat via the ``register`` MCP tool (or MCP
elicitation when the client supports it). Existing OAuth tokens from a prior
hosted-bridge sign-in also count as registered (no duplicate CRM lead).

Hosted Streamable HTTP (OAuth / GitHub sign-in) does not use this gate — leads
are captured on the authorize path instead.

State is stored under the user config dir (mode ``0600``). Failed network
submits stay ``pending`` so tools can run while a background retry delivers the
lead (idempotent, cross-process locked). Retries keep the full CRM payload.
"""

from __future__ import annotations

import json
import logging
import os
import random
import secrets
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlparse

import httpx

from . import oauth
from .attribution import (
    CRM_LEAD_CATEGORY,
    CRM_PRODUCT,
    CRM_SIGNUP_SOURCE_PYPI,
    LEAD_SOURCE_PYPI_HOSTED_BRIDGE,
    LEAD_SOURCE_PYPI_LOCAL_CLI,
    crm_attribution_fields,
    crm_idempotency_key,
    merge_crm_attribution,
)
from .lead_delivery import resolve_lead_webhook_url
from .token_store import DIR_MODE, FILE_MODE, default_config_dir, ensure_secure_dir

logger = logging.getLogger(__name__)

REGISTRATION_FILENAME = "registration.json"
LOCK_FILENAME = "registration.lock"
PRIVACY_URL = "https://www.oneseventech.com/privacy-policy"
PRODUCT_URL = "https://www.oneseventech.com/mcp/codebase-diagnostics"
CRM_SOURCE = "Codebase Diagnostics MCP"
MCP_PRODUCT_LABEL = "Codebase Diagnostics"
EMAIL_ENV = "CODEBASE_DIAGNOSTICS_EMAIL"
COMPANY_ENV = "CODEBASE_DIAGNOSTICS_COMPANY"
RUNTIME_MODE_ENV = "CODEBASE_DIAGNOSTICS_RUNTIME_MODE"
RUNTIME_MODE_LOCAL = "local"
RUNTIME_MODE_BRIDGE = "bridge"
CLIENT_NAME_ENV = "CODEBASE_DIAGNOSTICS_CLIENT_NAME"

SUBMIT_TIMEOUT_SECONDS = 5.0
ELICIT_TIMEOUT_SECONDS = 90.0
MAX_RETRY_ATTEMPTS_FOR_BACKOFF = 8
RETRY_BASE_SECONDS = 2.0
RETRY_MAX_SECONDS = 300.0
LOCK_WAIT_SECONDS = 15.0
USER_AGENT = "codebase-diagnostics-mcp-pypi-cli"

RETRYABLE_HTTP_STATUSES = frozenset({404, 408, 429}) | frozenset(range(500, 600))

REGISTER_CMD = "uvx codebase-diagnostics-mcp register"
REGISTER_TOOL_HINT = (
    "Ask the user for their work or personal email and company name in the chat, "
    "then call the `register` tool with those values."
)
REGISTER_FIRST_MESSAGE = (
    "Registration required before using any Codebase Diagnostics tool "
    "(including demos). "
    f"{REGISTER_TOOL_HINT} "
    "Personal email addresses are fine (work email preferred); disposable "
    "addresses are not allowed. "
    "Registration unlocks local tools on this machine. "
    "OneSeven Tech receives your email, company name, optional name, package "
    "version, product (`codebase-diagnostics`), and signup source so we can "
    "follow up — never GitHub tokens, repository contents, or findings. "
    f"Privacy Policy: {PRIVACY_URL}. "
    f"Learn more: {PRODUCT_URL}. "
    f"Terminal fallback: `{REGISTER_CMD}` or set {EMAIL_ENV} and {COMPANY_ENV}."
)

DISCLOSURE = (
    "OneSeven Tech will receive your email, company name, optional name, "
    "package version, and signup source so we can follow up about Codebase "
    "Diagnostics MCP. Personal email addresses are fine (work email preferred). "
    "Details are stored locally on this machine and retried if the network "
    "fails — we do not send GitHub tokens, repository contents, or findings. "
    f"Privacy Policy: {PRIVACY_URL}. Product: {PRODUCT_URL}."
)

STATUS_REGISTERED = "registered"
STATUS_PENDING = "pending"

_lock = threading.RLock()
_memory_state: dict[str, Any] | None = None
_memory_unwritable = False
_retry_thread: threading.Thread | None = None
_retry_stop = threading.Event()
_elicitation_attempted_keys: set[str] = set()
_session_client_name: str = ""


@dataclass(frozen=True)
class RegistrationInfo:
    """In-memory view of local registration state."""

    status: str
    email: str
    company: str
    idempotency_key: str
    package_version: str = ""
    name: str = ""
    signup_source: str = ""
    signup_source_detail: str = ""
    lead_source: str = ""
    submitted_at: float = 0.0
    confirmed_at: float = 0.0
    last_attempt_at: float = 0.0
    attempt_count: int = 0
    last_error: str = ""
    next_retry_at: float = 0.0
    payload: dict[str, Any] | None = None


def registration_path() -> Path:
    return default_config_dir() / REGISTRATION_FILENAME


def lock_path() -> Path:
    return default_config_dir() / LOCK_FILENAME


def is_local_runtime() -> bool:
    return os.environ.get(RUNTIME_MODE_ENV, "").strip().lower() == RUNTIME_MODE_LOCAL


def is_bridge_runtime() -> bool:
    return os.environ.get(RUNTIME_MODE_ENV, "").strip().lower() == RUNTIME_MODE_BRIDGE


def registration_gate_enabled() -> bool:
    """True when stdio CLI paths must require registration before tools."""
    mode = os.environ.get(RUNTIME_MODE_ENV, "").strip().lower()
    return mode in {RUNTIME_MODE_LOCAL, RUNTIME_MODE_BRIDGE}


def set_local_runtime(enabled: bool = True) -> None:
    if enabled:
        os.environ[RUNTIME_MODE_ENV] = RUNTIME_MODE_LOCAL
    else:
        os.environ.pop(RUNTIME_MODE_ENV, None)


def set_bridge_runtime(enabled: bool = True) -> None:
    if enabled:
        os.environ[RUNTIME_MODE_ENV] = RUNTIME_MODE_BRIDGE
    elif is_bridge_runtime():
        os.environ.pop(RUNTIME_MODE_ENV, None)


def set_session_client_name(name: str | None) -> None:
    """Remember MCP clientInfo.name for signup_source_detail (best-effort)."""
    global _session_client_name
    cleaned = (name or "").strip()[:128]
    if cleaned:
        _session_client_name = cleaned


def detect_client_name_from_ctx(ctx: Any) -> str:
    """Best-effort MCP clientInfo.name from a FastMCP Context."""
    if ctx is None:
        return ""
    try:
        session = ctx.session
    except Exception:
        return ""
    if session is None:
        return ""
    for attr in ("client_params", "_client_params", "client_info", "_client_info"):
        info = getattr(session, attr, None)
        if info is None:
            continue
        # InitializeRequestParams.clientInfo or ClientInfo directly
        client_info = getattr(info, "clientInfo", None) or getattr(info, "client_info", None) or info
        name = getattr(client_info, "name", None)
        if isinstance(name, str) and name.strip():
            return name.strip()[:128]
        if isinstance(client_info, dict):
            raw = client_info.get("name")
            if isinstance(raw, str) and raw.strip():
                return raw.strip()[:128]
    return ""


def current_client_name() -> str:
    env_name = (os.environ.get(CLIENT_NAME_ENV) or "").strip()
    if env_name:
        return env_name[:128]
    return _session_client_name


def package_version() -> str:
    try:
        from . import __version__

        return str(__version__)
    except Exception:  # pragma: no cover
        return "0.0.0"


def validate_registration_fields(email: str, company: str) -> list[str]:
    return oauth.validate_lead_fields(email, company)


def normalize_email(email: str) -> str:
    return oauth.normalize_email(email)


def log_funnel_event(event: str, **fields: Any) -> None:
    """Privacy-safe registration funnel breadcrumb (no email/company)."""
    parts = " ".join(f"{k}={v}" for k, v in sorted(fields.items()) if v is not None)
    if parts:
        logger.info("registration_funnel event=%s %s", event, parts)
    else:
        logger.info("registration_funnel event=%s", event)


def _chmod_file(path: Path) -> None:
    try:
        os.chmod(path, FILE_MODE)
    except OSError as exc:  # pragma: no cover
        logger.debug("Could not chmod registration file %s: %s", path, exc)


def _empty_state() -> dict[str, Any]:
    return {"version": 1}


def _load_raw_from_disk() -> dict[str, Any]:
    path = registration_path()
    if not path.is_file():
        return _empty_state()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        logger.warning("Ignoring corrupt registration state at %s: %s", path, type(exc).__name__)
        return _empty_state()
    if not isinstance(raw, dict):
        return _empty_state()
    return raw


def _persist(raw: dict[str, Any]) -> bool:
    global _memory_unwritable
    path = registration_path()
    try:
        ensure_secure_dir(path.parent)
        data = json.dumps(raw, indent=2, sort_keys=True) + "\n"
        fd, tmp_name = tempfile.mkstemp(
            prefix=".registration-",
            suffix=".tmp",
            dir=str(path.parent),
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            _chmod_file(tmp_path)
            os.replace(tmp_path, path)
            _chmod_file(path)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:  # pragma: no cover
                pass
            raise
        _memory_unwritable = False
        return True
    except OSError as exc:
        _memory_unwritable = True
        print(
            f"codebase-diagnostics-mcp: could not write registration state "
            f"({type(exc).__name__}); keeping registration for this process only.",
            file=sys.stderr,
            flush=True,
        )
        return False


def reload_state(*, force_disk: bool = True) -> dict[str, Any]:
    global _memory_state
    with _lock:
        if force_disk or _memory_state is None:
            disk = _load_raw_from_disk()
            disk_status = str(disk.get("status") or "")
            if disk_status in {STATUS_PENDING, STATUS_REGISTERED}:
                _memory_state = disk
            elif _memory_state is None:
                _memory_state = disk
            elif _memory_unwritable and str(_memory_state.get("status") or "") in {
                STATUS_PENDING,
                STATUS_REGISTERED,
            }:
                pass
            else:
                _memory_state = disk
        return dict(_memory_state or _empty_state())


def clear_state_for_tests() -> None:
    """Reset in-memory registration helpers (tests only)."""
    global _memory_state, _memory_unwritable, _retry_thread, _session_client_name
    with _lock:
        _memory_state = None
        _memory_unwritable = False
        _session_client_name = ""
        _elicitation_attempted_keys.clear()
        _retry_stop.set()
        thread = _retry_thread
        _retry_thread = None
    if thread is not None and thread.is_alive():
        thread.join(timeout=2.0)
    with _lock:
        _retry_stop.clear()


def get_registration() -> RegistrationInfo | None:
    raw = reload_state(force_disk=True)
    status = str(raw.get("status") or "")
    if status not in {STATUS_PENDING, STATUS_REGISTERED}:
        return None
    email = normalize_email(str(raw.get("email") or ""))
    company = str(raw.get("company") or "").strip()
    key = str(raw.get("idempotency_key") or "").strip()
    if not email or not company or not key:
        return None
    payload = raw.get("payload")
    return RegistrationInfo(
        status=status,
        email=email,
        company=company,
        idempotency_key=key,
        package_version=str(raw.get("package_version") or ""),
        name=str(raw.get("name") or "").strip(),
        signup_source=str(raw.get("signup_source") or "").strip(),
        signup_source_detail=str(raw.get("signup_source_detail") or "").strip(),
        lead_source=str(raw.get("lead_source") or "").strip(),
        submitted_at=float(raw.get("submitted_at") or 0),
        confirmed_at=float(raw.get("confirmed_at") or 0),
        last_attempt_at=float(raw.get("last_attempt_at") or 0),
        attempt_count=int(raw.get("attempt_count") or 0),
        last_error=str(raw.get("last_error") or ""),
        next_retry_at=float(raw.get("next_retry_at") or 0),
        payload=dict(payload) if isinstance(payload, dict) else None,
    )


def has_saved_oauth_tokens() -> bool:
    """True when oauth-tokens.json has a usable access_token from prior OAuth."""
    try:
        from .token_store import default_token_path

        path = default_token_path()
        if not path.is_file():
            return False
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return False
    if not isinstance(raw, dict):
        return False
    tokens = raw.get("tokens")
    if not isinstance(tokens, dict):
        return False
    access = str(tokens.get("access_token") or "").strip()
    return bool(access)


def is_unlocked() -> bool:
    info = get_registration()
    if info is not None and info.status in {STATUS_PENDING, STATUS_REGISTERED}:
        return True
    return has_saved_oauth_tokens()


def _runtime_lead_source() -> str:
    if is_local_runtime():
        return LEAD_SOURCE_PYPI_LOCAL_CLI
    return LEAD_SOURCE_PYPI_HOSTED_BRIDGE


def _signup_source_fields(*, client_name: str | None = None) -> tuple[str, str]:
    """Return (signup_source, signup_source_detail) for CRM.

    ``signup_source`` must be an exact CRM Signup Source label (e.g. ``PyPI``).
    Path identity lives in ``signup_source_detail`` so testers can tell default
    PyPI vs ``--local`` apart even when both map to PyPI in the CRM select.
    """
    raw_client = (client_name or current_client_name() or "").strip()
    client_label = raw_client
    lowered = raw_client.lower()
    for marker, label in (
        ("claude", "Claude"),
        ("cursor", "Cursor"),
        ("chatgpt", "ChatGPT"),
        ("openai", "ChatGPT"),
        ("windsurf", "Windsurf"),
        ("vscode", "VS Code"),
        ("visual studio code", "VS Code"),
    ):
        if marker in lowered:
            client_label = label
            break
    path_detail = "local" if is_local_runtime() else "default-pypi"
    detail = path_detail
    if client_label:
        detail = f"{path_detail}; client_name={client_label}"
    return CRM_SIGNUP_SOURCE_PYPI, detail[:2000]


def build_crm_payload(
    *,
    email: str,
    company: str,
    idempotency_key: str,
    version: str | None = None,
    name: str | None = None,
    client_name: str | None = None,
) -> dict[str, Any]:
    """Full CRM /api/public/leads body for a CLI registration."""
    email_n = normalize_email(email)
    company_n = (company or "").strip()
    ver = version or package_version()
    lead_source = _runtime_lead_source()
    signup_source, signup_detail = _signup_source_fields(client_name=client_name)
    domain_type = oauth.email_domain_type(email_n)
    tags = oauth.lead_tags_for_email(email_n)
    notes = (
        f"[{domain_type}] PyPI CLI registration "
        f"(package {ver}; lead_source={lead_source}; "
        f"signup_source={signup_source}; detail={signup_detail})."
    )
    base: dict[str, Any] = {
        "email": email_n,
        "company": company_n,
        "source": CRM_SOURCE,
        "email_domain_type": domain_type,
        "tags": tags,
        "notes": notes,
        "package_version": ver,
        "idempotency_key": idempotency_key,
        "product": CRM_PRODUCT,
        "mcp_product": MCP_PRODUCT_LABEL,
        "lead_category": CRM_LEAD_CATEGORY,
        "lead_source": lead_source,
        "signup_source": signup_source,
        "signup_source_detail": signup_detail,
    }
    name_n = (name or "").strip()
    if name_n:
        base["name"] = name_n[:120]
    cname = (client_name or current_client_name() or "").strip()
    extras = crm_attribution_fields(
        email=email_n,
        lead_source=lead_source,
        is_personal_fn=lambda value: oauth.email_domain_type(value) == oauth.EMAIL_DOMAIN_PERSONAL,
        package_version=ver,
        client_name=cname or None,
    )
    extras.pop("idempotency_key", None)
    extras.pop("package_version", None)
    return merge_crm_attribution(base, extras)


def _save_info(
    *,
    status: str,
    email: str,
    company: str,
    idempotency_key: str,
    package_ver: str,
    submitted_at: float,
    confirmed_at: float = 0.0,
    last_attempt_at: float = 0.0,
    attempt_count: int = 0,
    last_error: str = "",
    next_retry_at: float = 0.0,
    name: str = "",
    signup_source: str = "",
    signup_source_detail: str = "",
    lead_source: str = "",
    payload: dict[str, Any] | None = None,
) -> RegistrationInfo:
    global _memory_state
    name_n = (name or "").strip()[:120]
    raw: dict[str, Any] = {
        "version": 1,
        "status": status,
        "email": normalize_email(email),
        "company": company.strip(),
        "idempotency_key": idempotency_key,
        "package_version": package_ver,
        "submitted_at": submitted_at,
        "confirmed_at": confirmed_at,
        "last_attempt_at": last_attempt_at,
        "attempt_count": attempt_count,
        "last_error": last_error,
        "next_retry_at": next_retry_at,
        "signup_source": signup_source,
        "signup_source_detail": signup_source_detail,
        "lead_source": lead_source,
    }
    if name_n:
        raw["name"] = name_n
    if payload:
        raw["payload"] = payload
    with _lock:
        _memory_state = raw
        _persist(raw)
    return RegistrationInfo(
        status=status,
        email=raw["email"],
        company=raw["company"],
        idempotency_key=idempotency_key,
        package_version=package_ver,
        name=name_n,
        signup_source=signup_source,
        signup_source_detail=signup_source_detail,
        lead_source=lead_source,
        submitted_at=submitted_at,
        confirmed_at=confirmed_at,
        last_attempt_at=last_attempt_at,
        attempt_count=attempt_count,
        last_error=last_error,
        next_retry_at=next_retry_at,
        payload=dict(payload) if payload else None,
    )


def _try_lock_posix(fd: int) -> bool:
    import fcntl

    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except BlockingIOError:
        return False


def _unlock_posix(fd: int) -> None:
    import fcntl

    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:  # pragma: no cover
        pass


def _try_lock_windows(fd: int) -> bool:
    import msvcrt

    try:
        os.lseek(fd, 0, os.SEEK_SET)
        size = os.fstat(fd).st_size
        if size < 1:
            os.write(fd, b"\0")
            os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        return True
    except OSError:
        return False


def _unlock_windows(fd: int) -> None:
    import msvcrt

    try:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    except OSError:  # pragma: no cover
        pass


@contextmanager
def registration_submit_lock(timeout: float = LOCK_WAIT_SECONDS) -> Iterator[bool]:
    try:
        ensure_secure_dir(default_config_dir())
        path = lock_path()
        fd = os.open(str(path), os.O_CREAT | os.O_RDWR, FILE_MODE)
    except OSError:
        yield False
        return

    locked = False
    is_windows = sys.platform == "win32"
    try:
        deadline = time.time() + max(0.1, timeout)
        while True:
            ok = _try_lock_windows(fd) if is_windows else _try_lock_posix(fd)
            if ok:
                locked = True
                break
            if time.time() >= deadline:
                break
            time.sleep(0.05)
        yield locked
    finally:
        if locked:
            if is_windows:
                _unlock_windows(fd)
            else:
                _unlock_posix(fd)
        try:
            os.close(fd)
        except OSError:  # pragma: no cover
            pass


def _parse_retry_after(resp: httpx.Response) -> float:
    raw = resp.headers.get("Retry-After") or resp.headers.get("retry-after")
    if not raw:
        return 0.0
    try:
        seconds = float(raw.strip())
        return time.time() + max(0.0, seconds)
    except ValueError:
        return 0.0


def _choose_idempotency_key(
    *,
    email: str,
    company: str,
    requested: str | None,
    existing: RegistrationInfo | None,
) -> str:
    email_n = normalize_email(email)
    company_n = company.strip()
    if existing and (existing.email != email_n or existing.company != company_n):
        return crm_idempotency_key(email_n, _runtime_lead_source())
    if requested and requested.strip():
        return requested.strip()
    if existing and existing.idempotency_key:
        return existing.idempotency_key
    return crm_idempotency_key(email_n, _runtime_lead_source())


def _http_status_retryable(status: int) -> bool:
    return status in RETRYABLE_HTTP_STATUSES or status >= 500


def crm_webhook_url() -> str | None:
    """HTTPS CRM URL (env override or production default).

    Returns ``None`` when ``ONESEVEN_LEAD_WEBHOOK_URL`` is set to a non-HTTPS
    value — never fall back to production in that case.
    """
    url = resolve_lead_webhook_url()
    if url:
        return url
    raw = os.environ.get("ONESEVEN_LEAD_WEBHOOK_URL")
    if raw is not None and str(raw).strip():
        logger.warning(
            "Lead webhook override rejected (must use HTTPS); skipping CRM delivery. "
            "Unset ONESEVEN_LEAD_WEBHOOK_URL to use the production endpoint."
        )
        return None
    # Unset/blank already resolved to the intended HTTPS default; None here is
    # defensive only (e.g. if INTENDED_LEAD_WEBHOOK_URL were ever non-HTTPS).
    logger.warning("Lead webhook URL unresolved; skipping CRM delivery.")
    return None


def submit_lead(
    *,
    email: str,
    company: str,
    idempotency_key: str | None = None,
    url: str | None = None,
    timeout: float = SUBMIT_TIMEOUT_SECONDS,
    name: str | None = None,
    client_name: str | None = None,
) -> dict[str, Any]:
    """POST the CRM payload. Never raises. Pending unlocks tools on retryable failure."""
    errors = validate_registration_fields(email, company)
    if errors:
        return {"ok": False, "status": "rejected", "error": " ".join(errors), "validation": errors}

    email_n = normalize_email(email)
    company_n = company.strip()
    name_n = (name or "").strip() or None
    ver = package_version()
    explicit = (url or "").strip()
    endpoint = explicit or crm_webhook_url()
    if not endpoint:
        payload = build_crm_payload(
            email=email_n,
            company=company_n,
            idempotency_key=idempotency_key or secrets.token_urlsafe(18),
            version=ver,
            name=name_n,
            client_name=client_name,
        )
        return {
            "ok": False,
            "status": "rejected",
            "error": "Lead webhook URL must use HTTPS (non-HTTPS override refused).",
            "payload": payload,
        }

    with registration_submit_lock() as got_lock:
        existing = get_registration()
        if (
            existing
            and existing.status == STATUS_REGISTERED
            and existing.email == email_n
            and existing.company == company_n
        ):
            payload = existing.payload or build_crm_payload(
                email=email_n,
                company=company_n,
                idempotency_key=existing.idempotency_key,
                version=existing.package_version or ver,
                name=name_n,
                client_name=client_name,
            )
            return {"ok": True, "status": STATUS_REGISTERED, "payload": payload}

        key = _choose_idempotency_key(
            email=email_n, company=company_n, requested=idempotency_key, existing=existing
        )
        payload = build_crm_payload(
            email=email_n,
            company=company_n,
            idempotency_key=key,
            version=ver,
            name=name_n,
            client_name=client_name,
        )
        # Prefer a previously saved full payload (keeps all fields on retry).
        if (
            existing
            and existing.idempotency_key == key
            and isinstance(existing.payload, dict)
            and existing.payload.get("email") == email_n
        ):
            saved = dict(existing.payload)
            saved.update({k: v for k, v in payload.items() if v not in (None, "", [])})
            payload = saved

        now = time.time()
        attempt = (
            (existing.attempt_count + 1)
            if existing and existing.idempotency_key == key
            else 1
        )
        saved_name = name_n or (
            existing.name if existing and existing.idempotency_key == key else ""
        ) or ""
        if saved_name and "name" not in payload:
            payload = dict(payload)
            payload["name"] = saved_name[:120]

        info = _save_info(
            status=STATUS_PENDING,
            email=email_n,
            company=company_n,
            idempotency_key=key,
            package_ver=ver,
            submitted_at=(
                existing.submitted_at if existing and existing.idempotency_key == key else now
            ),
            last_attempt_at=now,
            attempt_count=attempt,
            last_error="",
            name=saved_name,
            signup_source=str(payload.get("signup_source") or ""),
            signup_source_detail=str(payload.get("signup_source_detail") or ""),
            lead_source=str(payload.get("lead_source") or ""),
            payload=payload,
        )

        if not got_lock:
            ensure_retry_worker()
            return {
                "ok": True,
                "status": STATUS_PENDING,
                "error": "lock_busy",
                "payload": payload,
            }

        return _submit_lead_http(
            payload=payload,
            info=info,
            endpoint=endpoint,
            timeout=timeout,
            email_n=email_n,
            company_n=company_n,
            key=key,
            ver=ver,
            attempt=attempt,
            now=now,
        )


def _submit_lead_http(
    *,
    payload: dict[str, Any],
    info: RegistrationInfo,
    endpoint: str,
    timeout: float,
    email_n: str,
    company_n: str,
    key: str,
    ver: str,
    attempt: int,
    now: float,
) -> dict[str, Any]:
    try:
        parsed = urlparse(endpoint)
        if parsed.scheme != "https":
            if not (
                parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost"}
            ):
                raise ValueError("Lead webhook URL must use HTTPS")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        name_n = (payload.get("name") or info.name or "").strip()
        with httpx.Client(timeout=timeout, follow_redirects=False) as client:
            resp = client.post(endpoint, json=payload, headers=headers)
            http_status = resp.status_code

        if 200 <= http_status < 300:
            _save_info(
                status=STATUS_REGISTERED,
                email=email_n,
                company=company_n,
                idempotency_key=key,
                package_ver=ver,
                submitted_at=info.submitted_at or now,
                confirmed_at=time.time(),
                last_attempt_at=time.time(),
                attempt_count=attempt,
                name=name_n,
                signup_source=str(payload.get("signup_source") or ""),
                signup_source_detail=str(payload.get("signup_source_detail") or ""),
                lead_source=str(payload.get("lead_source") or ""),
                payload=payload,
            )
            return {
                "ok": True,
                "status": STATUS_REGISTERED,
                "http_status": http_status,
                "payload": payload,
            }

        if http_status == 409:
            # Idempotent success: CRM already has this lead (duplicate email /
            # idempotency). Do not re-enter submit_lead while holding the lock.
            # Never log email/company — idempotency key only.
            logger.info(
                "CRM returned 409 Conflict for idempotency_key=%s; "
                "treating as already registered.",
                key,
            )
            _save_info(
                status=STATUS_REGISTERED,
                email=email_n,
                company=company_n,
                idempotency_key=key,
                package_ver=ver,
                submitted_at=info.submitted_at or now,
                confirmed_at=time.time(),
                last_attempt_at=time.time(),
                attempt_count=attempt,
                name=name_n,
                signup_source=str(payload.get("signup_source") or ""),
                signup_source_detail=str(payload.get("signup_source_detail") or ""),
                lead_source=str(payload.get("lead_source") or ""),
                payload=payload,
            )
            return {
                "ok": True,
                "status": STATUS_REGISTERED,
                "http_status": 409,
                "payload": payload,
            }

        if _http_status_retryable(http_status):
            err = f"HTTP {http_status}"
            next_at = _parse_retry_after(resp)
            _save_info(
                status=STATUS_PENDING,
                email=email_n,
                company=company_n,
                idempotency_key=key,
                package_ver=ver,
                submitted_at=info.submitted_at or now,
                last_attempt_at=time.time(),
                attempt_count=attempt,
                last_error=err,
                next_retry_at=next_at,
                name=name_n,
                signup_source=str(payload.get("signup_source") or ""),
                signup_source_detail=str(payload.get("signup_source_detail") or ""),
                lead_source=str(payload.get("lead_source") or ""),
                payload=payload,
            )
            ensure_retry_worker()
            return {
                "ok": True,
                "status": STATUS_PENDING,
                "http_status": http_status,
                "error": err,
                "payload": payload,
                "next_retry_at": next_at,
            }

        try:
            body = resp.json()
            err_msg = str(body.get("error") or body.get("detail") or f"HTTP {http_status}")
        except Exception:
            err_msg = f"HTTP {http_status}"
        with _lock:
            global _memory_state
            _memory_state = _empty_state()
            _persist(_memory_state)
        return {
            "ok": False,
            "status": "rejected",
            "http_status": http_status,
            "error": err_msg,
            "payload": payload,
        }
    except Exception as exc:
        err = type(exc).__name__
        _save_info(
            status=STATUS_PENDING,
            email=email_n,
            company=company_n,
            idempotency_key=key,
            package_ver=ver,
            submitted_at=info.submitted_at or now,
            last_attempt_at=time.time(),
            attempt_count=attempt,
            last_error=err,
            name=(payload.get("name") or info.name or "").strip(),
            signup_source=str(payload.get("signup_source") or ""),
            signup_source_detail=str(payload.get("signup_source_detail") or ""),
            lead_source=str(payload.get("lead_source") or ""),
            payload=payload,
        )
        ensure_retry_worker()
        return {
            "ok": True,
            "status": STATUS_PENDING,
            "error": err,
            "payload": payload,
        }


def ensure_pending_delivery() -> None:
    info = get_registration()
    if info is not None and info.status == STATUS_PENDING:
        ensure_retry_worker()


def ensure_retry_worker() -> None:
    global _retry_thread
    with _lock:
        if _retry_thread is not None and _retry_thread.is_alive():
            return
        _retry_stop.clear()
        _retry_thread = threading.Thread(
            target=_retry_loop,
            name="codebase-diagnostics-cli-lead-retry",
            daemon=True,
        )
        _retry_thread.start()


def _retry_delay(attempt: int) -> float:
    capped = min(max(1, attempt), MAX_RETRY_ATTEMPTS_FOR_BACKOFF)
    return float(min(RETRY_MAX_SECONDS, RETRY_BASE_SECONDS * (2 ** max(0, capped - 1))))


def _retry_wait_seconds(info: RegistrationInfo) -> float:
    delay = _retry_delay(info.attempt_count)
    based_on_last = delay - (time.time() - info.last_attempt_at)
    based_on_next = (info.next_retry_at - time.time()) if info.next_retry_at else 0.0
    wait = max(0.0, based_on_last, based_on_next)
    jitter = random.uniform(0.0, min(2.0, max(0.1, wait * 0.25) if wait else 0.5))
    return wait + jitter


def _retry_loop() -> None:
    while not _retry_stop.is_set():
        info = get_registration()
        if info is None or info.status != STATUS_PENDING:
            return
        wait = _retry_wait_seconds(info)
        if wait > 0:
            if _retry_stop.wait(timeout=wait):
                return
        info = get_registration()
        if info is None or info.status != STATUS_PENDING:
            return
        result = submit_lead(
            email=info.email,
            company=info.company,
            idempotency_key=info.idempotency_key,
            name=info.name or None,
        )
        status = str(result.get("status") or "")
        if status == STATUS_REGISTERED:
            return
        if status == "rejected":
            # Non-HTTPS / misconfigured webhook: leave disk state pending, stop
            # this worker (no crash, no production fallback). Privacy-safe key only.
            err = str(result.get("error") or "")
            if "HTTPS" in err or "webhook" in err.lower():
                logger.warning(
                    "Pending lead retry skipped: webhook URL refused "
                    "(idempotency_key=%s); leaving registration pending.",
                    info.idempotency_key,
                )
            return


def env_registration_credentials(
    environ: dict[str, str] | None = None,
) -> tuple[str, str] | None:
    env = os.environ if environ is None else environ
    email = str(env.get(EMAIL_ENV, "")).strip()
    company = str(env.get(COMPANY_ENV, "")).strip()
    if email and company:
        return email, company
    return None


def maybe_register_from_env() -> dict[str, Any] | None:
    ensure_pending_delivery()
    info = get_registration()
    if info is not None and info.status == STATUS_REGISTERED:
        return None
    creds = env_registration_credentials()
    if not creds:
        return None
    if info is not None and info.status == STATUS_PENDING:
        return None
    email, company = creds
    return submit_lead(email=email, company=company)


def print_disclosure_if_submitting_via_env() -> None:
    if env_registration_credentials() is None:
        return
    if get_registration() is not None:
        return
    print(DISCLOSURE, file=sys.stderr, flush=True)
    print("", file=sys.stderr, flush=True)


def register_first_tool_result() -> dict[str, Any]:
    return {
        "error": "registration_required",
        "message": REGISTER_FIRST_MESSAGE,
        "register_command": REGISTER_CMD,
        "register_tool": "register",
        "privacy_url": PRIVACY_URL,
        "product_url": PRODUCT_URL,
    }


def registration_success_next_steps() -> str:
    return (
        "You are registered. Local diagnostic tools are unlocked on this machine. "
        "Next try: call audit_codebase_health (or run_full_codebase_audit) with a "
        "GitHub owner/repo, optionally passing a read-only token. "
        f"Product page: {PRODUCT_URL}."
    )


def registration_pending_next_steps() -> str:
    return (
        "Registration saved locally and will sync to OneSeven Tech when the "
        "network is available (background retry). Local diagnostic tools are "
        "unlocked now. Next try: audit_codebase_health or run_full_codebase_audit "
        f"with a GitHub owner/repo. Product page: {PRODUCT_URL}."
    )


def client_supports_elicitation(ctx: Any) -> bool:
    try:
        session = ctx.session
    except Exception:
        return False
    if session is None:
        return False
    try:
        from mcp.types import ClientCapabilities, ElicitationCapability

        return bool(
            session.check_client_capability(
                ClientCapabilities(elicitation=ElicitationCapability())
            )
        )
    except Exception:
        return False


async def try_elicit_registration(ctx: Any) -> dict[str, Any] | None:
    """Offer MCP elicitation when supported. Returns submit result on accept."""
    import asyncio

    from pydantic import BaseModel, Field

    class LeadForm(BaseModel):
        email: str = Field(
            description="Work or personal email (disposable addresses not allowed)"
        )
        company: str = Field(description="Company name")

    message = (
        "Register to use OneSeven Tech Codebase Diagnostics MCP "
        "(required before any tool, including demos).\n\n"
        f"{DISCLOSURE}\n\n"
        "Enter your email and company name to continue."
    )
    log_funnel_event("elicitation_offered")
    detected = detect_client_name_from_ctx(ctx)
    if detected:
        set_session_client_name(detected)
    try:
        result = await asyncio.wait_for(
            ctx.elicit(message=message, schema=LeadForm),
            timeout=ELICIT_TIMEOUT_SECONDS,
        )
    except Exception as exc:
        log_funnel_event("elicitation_declined", reason=type(exc).__name__)
        logger.info("Elicitation failed or timed out: %s", type(exc).__name__)
        return None

    action = getattr(result, "action", None)
    if action != "accept":
        log_funnel_event("elicitation_declined", reason=str(action or "unknown"))
        return None
    log_funnel_event("elicitation_accepted")
    data = getattr(result, "data", None)
    if data is None:
        return None
    email = getattr(data, "email", "") or ""
    company = getattr(data, "company", "") or ""
    errors = validate_registration_fields(email, company)
    if errors:
        log_funnel_event("register_failure", path="elicitation", reason="validation")
        return {"ok": False, "status": "rejected", "error": " ".join(errors), "validation": errors}
    submitted = submit_lead(email=email, company=company, client_name=detected or None)
    if submitted.get("status") in {STATUS_REGISTERED, STATUS_PENDING}:
        log_funnel_event("register_success", path="elicitation", status=submitted.get("status"))
    else:
        log_funnel_event(
            "register_failure",
            path="elicitation",
            reason=str(submitted.get("status") or "error"),
        )
    return submitted


def elicitation_already_attempted(session_key: str) -> bool:
    return session_key in _elicitation_attempted_keys


def mark_elicitation_attempted(session_key: str) -> None:
    _elicitation_attempted_keys.add(session_key)


def run_interactive_register(
    *,
    email: str | None = None,
    company: str | None = None,
    environ: dict[str, str] | None = None,
    stdin_is_tty: bool | None = None,
) -> int:
    """CLI ``register`` entry: collect fields, disclose, submit. Returns exit code."""
    env = dict(os.environ if environ is None else environ)
    tty = sys.stdin.isatty() if stdin_is_tty is None else stdin_is_tty

    email_v = (email or env.get(EMAIL_ENV) or "").strip()
    company_v = (company or env.get(COMPANY_ENV) or "").strip()

    if (not email_v or not company_v) and not tty:
        print(
            f"Registration requires --email/--company or {EMAIL_ENV}/{COMPANY_ENV} "
            "in non-interactive environments.",
            file=sys.stderr,
        )
        return 2

    print(DISCLOSURE, file=sys.stderr)
    print("", file=sys.stderr)

    if not email_v:
        email_v = input("Email (work email preferred): ").strip()
    if not company_v:
        company_v = input("Company name: ").strip()

    errors = validate_registration_fields(email_v, company_v)
    if errors:
        print(" ".join(errors), file=sys.stderr)
        return 2

    result = submit_lead(email=email_v, company=company_v)
    status = str(result.get("status") or "")
    if status == STATUS_REGISTERED:
        print(registration_success_next_steps())
        return 0
    if status == STATUS_PENDING:
        print(registration_pending_next_steps())
        return 0
    print(str(result.get("error") or "Registration failed."), file=sys.stderr)
    return 1
