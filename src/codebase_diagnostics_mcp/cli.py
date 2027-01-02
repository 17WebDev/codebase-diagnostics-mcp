"""CLI argument parsing and run-mode resolution for codebase-diagnostics-mcp.

Modes
-----
* **hosted_bridge** (default for PyPI / ``uvx``): local FastMCP on stdio with
  in-chat registration gate (CRM lead delivery). Optional
  ``CODEBASE_DIAGNOSTICS_HOSTED_BRIDGE=1`` restores the remote OAuth bridge.
* **local**: same gated offline FastMCP stdio server.
* **http_server**: hosted Streamable HTTP server (Render / Docker; OAuth leads).
* **register**: interactive / env-based CLI registration to the CRM.
"""

from __future__ import annotations

import argparse
import os
from dataclasses import dataclass
from enum import Enum
from typing import Mapping, Sequence


DEFAULT_REMOTE_URL = "https://codebase-diagnostics-mcp.onrender.com/mcp"
REMOTE_URL_ENV = "CODEBASE_DIAGNOSTICS_REMOTE_URL"
LOCAL_ENV = "CODEBASE_DIAGNOSTICS_LOCAL"
TRANSPORT_ENV = "MCP_TRANSPORT"
REMOTE_MODE_ENV = "MCP_REMOTE_MODE"


class RunMode(str, Enum):
    """How ``codebase-diagnostics-mcp`` should start."""

    HOSTED_BRIDGE = "hosted_bridge"
    LOCAL = "local"
    HTTP_SERVER = "http_server"
    REGISTER = "register"


@dataclass(frozen=True)
class CliConfig:
    """Resolved CLI configuration."""

    mode: RunMode
    remote_url: str
    host: str
    port: int
    local: bool
    transport: str
    email: str | None = None
    company: str | None = None


def _env_flag(environ: Mapping[str, str], name: str) -> bool:
    return str(environ.get(name, "")).strip().lower() in {"1", "true", "yes", "on"}


def default_remote_url(environ: Mapping[str, str] | None = None) -> str:
    env = os.environ if environ is None else environ
    raw = str(env.get(REMOTE_URL_ENV, "")).strip()
    return raw or DEFAULT_REMOTE_URL


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="codebase-diagnostics-mcp",
        description=(
            "OneSeven Tech Codebase Diagnostics MCP. "
            "By default runs a local stdio server with in-chat registration; "
            "use --local for the same offline path; use streamable-http for "
            "the hosted OAuth server."
        ),
    )
    parser.add_argument(
        "command",
        nargs="?",
        choices=["register"],
        default=None,
        help="Optional: `register` to submit email+company from the terminal.",
    )
    parser.add_argument(
        "--local",
        action="store_true",
        help=(
            "Run the offline local stdio MCP server with registration gate. "
            f"Also enabled by {LOCAL_ENV}=1."
        ),
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http"],
        default=None,
        help=(
            "stdio: client-facing stdio (default CLI path — registration-gated "
            "local tools unless CODEBASE_DIAGNOSTICS_HOSTED_BRIDGE=1). "
            "streamable-http: run the hosted HTTP server "
            f"(Render/Docker; also via {TRANSPORT_ENV}=streamable-http)."
        ),
    )
    parser.add_argument(
        "--remote-url",
        default=None,
        help=(
            "Hosted MCP endpoint for optional "
            "CODEBASE_DIAGNOSTICS_HOSTED_BRIDGE=1 "
            f"(default: {DEFAULT_REMOTE_URL}; override with {REMOTE_URL_ENV})."
        ),
    )
    parser.add_argument(
        "--host",
        default=None,
        help="Bind host for streamable-http (default: 0.0.0.0 or MCP_HOST).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Bind port for streamable-http (default: PORT env or 8000).",
    )
    parser.add_argument(
        "--email",
        default=None,
        help="Email for `register` / env pre-registration (CODEBASE_DIAGNOSTICS_EMAIL).",
    )
    parser.add_argument(
        "--company",
        default=None,
        help="Company for `register` / env pre-registration (CODEBASE_DIAGNOSTICS_COMPANY).",
    )
    return parser


def resolve_mode(
    *,
    local: bool,
    transport: str,
    environ: Mapping[str, str] | None = None,
    command: str | None = None,
) -> RunMode:
    """Resolve run mode from flags and environment.

    Precedence:
    1. ``register`` command → interactive / env registration
    2. ``streamable-http`` transport → HTTP server
    3. ``--local`` / ``CODEBASE_DIAGNOSTICS_LOCAL`` → offline local stdio server
    4. Otherwise → default stdio path (registration-gated local tools)
    """
    if (command or "").strip().lower() == "register":
        return RunMode.REGISTER

    env = os.environ if environ is None else environ
    transport_value = (transport or "").strip().lower()
    if not transport_value:
        transport_value = str(env.get(TRANSPORT_ENV, "stdio")).strip().lower() or "stdio"

    if transport_value == "streamable-http":
        return RunMode.HTTP_SERVER

    if local or _env_flag(env, LOCAL_ENV):
        return RunMode.LOCAL

    return RunMode.HOSTED_BRIDGE


def parse_args(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> CliConfig:
    """Parse argv and resolve :class:`CliConfig` (does not start any server)."""
    env = dict(os.environ if environ is None else environ)
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    transport = args.transport
    if transport is None:
        transport = str(env.get(TRANSPORT_ENV, "stdio")).strip() or "stdio"

    local = bool(args.local) or _env_flag(env, LOCAL_ENV)
    mode = resolve_mode(
        local=local,
        transport=transport,
        environ=env,
        command=getattr(args, "command", None),
    )

    remote_url = (args.remote_url or "").strip() or default_remote_url(env)
    host = args.host if args.host is not None else str(env.get("MCP_HOST", "0.0.0.0"))
    if args.port is not None:
        port = int(args.port)
    else:
        port = int(str(env.get("PORT", "8000")).strip() or "8000")

    email = (args.email or "").strip() or None
    company = (args.company or "").strip() or None

    return CliConfig(
        mode=mode,
        remote_url=remote_url,
        host=host,
        port=port,
        local=local,
        transport=transport,
        email=email,
        company=company,
    )
