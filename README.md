# Codebase Diagnostics MCP

Read-only **Codebase Diagnostics MCP** by [OneSeven Tech](https://oneseventech.com). Nine engineering audit tools analyze a GitHub repository via the GitHub REST API — never writing to, modifying, or creating anything in user repositories.

- **Product / support:** [oneseventech.com](https://www.oneseventech.com) · [mcp@oneseventech.com](mailto:mcp@oneseventech.com)
- **Hosted connector URL:** `https://codebase-diagnostics-mcp.onrender.com/mcp` (Streamable HTTP; MCP OAuth 2.1)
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
https://codebase-diagnostics-mcp.onrender.com/mcp
```

Sign in when prompted (work email + company, or GitHub). Then pass `owner` / `repo` (and optional `ref` / read-only `token`) to the tools.

### PyPI CLI (default: hosted OAuth bridge)

With no flags, the CLI speaks MCP on stdio and proxies to the hosted endpoint after OAuth:

```bash
uvx codebase-diagnostics-mcp
# or
pip install codebase-diagnostics-mcp && codebase-diagnostics-mcp
```

Stdio client config example (Cursor / Claude Desktop):

```json
{
  "mcpServers": {
    "codebase-diagnostics": {
      "command": "uvx",
      "args": ["codebase-diagnostics-mcp"]
    }
  }
}
```

Optional override: `CODEBASE_DIAGNOSTICS_REMOTE_URL` or `--remote-url`.

## Offline local (`--local`)

Run the MCP server on your machine (no OneSeven network calls for the MCP session itself). Pass a read-only GitHub token via tool argument `token`, or set `GITHUB_TOKEN` / `GH_TOKEN`.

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

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 OneSeven Tech / 17 Web Dev, LLC.
