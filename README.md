# Codebase Diagnostics MCP

<!-- mcp-name: io.github.17WebDev/codebase-diagnostics-mcp -->

Read-only **Codebase Diagnostics MCP** by [OneSeven Tech](https://oneseventech.com). Nine engineering audit tools analyze a GitHub repository via the GitHub REST API — never writing to, modifying, or creating anything in user repositories.

- **Product / support:** [oneseventech.com](https://www.oneseventech.com) · [mcp@oneseventech.com](mailto:mcp@oneseventech.com)
- **Hosted connector URL:** `https://codebase-diagnostics.mcp.oneseventech.com/mcp` (Streamable HTTP; MCP OAuth 2.1)
- **PyPI:** `pip install codebase-diagnostics-mcp` or `uvx codebase-diagnostics-mcp`
- **Privacy Policy:** [oneseventech.com/privacy-policy](https://www.oneseventech.com/privacy-policy)
- **Terms:** [oneseventech.com/terms](https://www.oneseventech.com/terms)

## Tools

| Tool | Purpose |
|---|---|
| `audit_codebase_health` | Structure, legacy/stale hotspots, file bloat, inherited-code risk |
| `assess_technical_debt` | Debt score, complexity/churn, TODO density, maintenance drag |
| `run_tech_due_diligence` | Plug-In Readiness & Inheritance Liability (license, own-IP vs wrapper/AI signals) |
| `assess_refactor_vs_rebuild` | Keep-vs-Rewrite rubric + 90-day stabilization estimate |
| `assess_qa_testing_maturity` | Test frameworks/ratio, CI, brittle/flaky signals, untested paths |
| `measure_dora_velocity` | PR cycle time, review cadence, deploy frequency, bus factor |
| `inventory_tech_stack` | Languages, frameworks, DBs, cloud/infra, key dependencies |
| `run_full_codebase_audit` | Runs all seven modules and aggregates findings |
| `generate_executive_report` | Shareable PDF executive brief (plus Markdown/HTML) for leadership |

## Install

```bash
pip install codebase-diagnostics-mcp
# or
uvx codebase-diagnostics-mcp
```

## Hosted connector (recommended)

Point a remote MCP client (Claude, ChatGPT, Cursor, etc.) at:

```text
https://codebase-diagnostics.mcp.oneseventech.com/mcp
```

Sign in when prompted (work email + company, or GitHub). Hosted OAuth / GitHub users are already registered — no in-chat `register` step. Then pass `owner` / `repo` (and optional `ref` / read-only `token`) to the tools. **GitHub sign-in** unlocks private repos you can access (the server only reads code and never writes). Email sign-in covers public repos when the host sets `HOSTED_GITHUB_PUBLIC_TOKEN` (see deploy docs), or pass a read-only `token` for private access without GitHub sign-in.

### PyPI CLI (default: local tools + in-chat registration)

With no flags, the CLI runs a **local** stdio MCP server (tools execute on your machine — not the hosted bridge). Before any diagnostic tool (including demos), register once in chat:

1. The model asks for your **email** and **company**.
2. It calls the `register` tool (MCP elicitation is used when the client supports it).
3. Tools unlock on this machine. Registration is stored locally and POSTed to the OneSeven CRM (retries in the background if the network fails). Existing hosted OAuth tokens also count as registered (no duplicate lead).

Because tools run locally, **private repositories need your own GitHub token** (`GITHUB_TOKEN` / `GH_TOKEN`, or pass `token` on each tool call). Public repos work without a token (subject to GitHub rate limits).

```bash
uvx codebase-diagnostics-mcp
# or
pip install codebase-diagnostics-mcp && codebase-diagnostics-mcp
```

Terminal fallback: `uvx codebase-diagnostics-mcp register --email you@company.com --company Acme` (or set `CODEBASE_DIAGNOSTICS_EMAIL` / `CODEBASE_DIAGNOSTICS_COMPANY`).

Stdio client config example (Cursor / Claude Desktop):

```json
{
  "mcpServers": {
    "codebase-diagnostics": {
      "command": "uvx",
      "args": ["codebase-diagnostics-mcp"],
      "env": {
        "GITHUB_TOKEN": "ghp_xxx"
      }
    }
  }
}
```

Optional legacy remote OAuth bridge: `CODEBASE_DIAGNOSTICS_HOSTED_BRIDGE=1` (plus `CODEBASE_DIAGNOSTICS_REMOTE_URL` / `--remote-url`).

## Offline local (`--local`)

Same registration-gated local stdio server as the default path. Pass a read-only GitHub token via tool argument `token`, or set `GITHUB_TOKEN` / `GH_TOKEN` (required for private repos).

```bash
GITHUB_TOKEN=ghp_xxx codebase-diagnostics-mcp --local
# or
CODEBASE_DIAGNOSTICS_LOCAL=1 codebase-diagnostics-mcp
```

```json
{
  "mcpServers": {
    "codebase-diagnostics": {
      "command": "uvx",
      "args": ["codebase-diagnostics-mcp", "--local"],
      "env": {
        "GITHUB_TOKEN": "ghp_xxx"
      }
    }
  }
}
```

## Privacy (registration)

CRM / lead capture receives email, company, optional name, package version, product (`codebase-diagnostics`), and signup source so we can follow up — not GitHub tokens, repository contents, or findings. On the **hosted** MCP server, GitHub OAuth tokens and repository contents are handled in-process to run diagnostics; findings stay in your MCP session and any reports you generate. See the [Privacy Policy](https://www.oneseventech.com/privacy-policy).

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 OneSeven Tech / 17 Web Dev, LLC.
