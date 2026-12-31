# Codebase Diagnostics MCP

Read-only **Codebase Diagnostics MCP** by [OneSeven Tech](https://oneseventech.com). Seven engineering audit modules analyze a GitHub repository via the GitHub REST API — never writing to, modifying, or creating anything in user repositories.

## Modules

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

## Run modes

1. **Hosted bridge (default CLI / `uvx`)** — stdio ↔ hosted Streamable HTTP with OAuth 2.1 lead capture  
2. **Local stdio** — `--local` or `CODEBASE_DIAGNOSTICS_LOCAL=1`  
3. **Hosted HTTP server** — `MCP_TRANSPORT=streamable-http` / Docker / Render (`MCP_REMOTE_MODE=1`, OAuth required by default)

```bash
# Local offline stdio
GITHUB_TOKEN=ghp_xxx codebase-diagnostics-mcp --local

# Hosted Streamable HTTP (Render)
MCP_TRANSPORT=streamable-http MCP_REMOTE_MODE=1 codebase-diagnostics-mcp --host 0.0.0.0 --port ${PORT:-8000}
```

## Hosted endpoints

- `GET /health` → `{"status":"ok"}`
- `POST /mcp` — Streamable HTTP MCP (Bearer OAuth by default in remote mode). Use the plain `/mcp` URL and sign in when prompted (work email + company, or GitHub).
- `POST /api/keys` — website signup lead capture (returns plain `mcp_url` + sign-in instructions; still issues an `ost_…` key for optional usage attribution)
- `GET /.well-known/oauth-authorization-server`
- `GET /.well-known/oauth-protected-resource`
- `POST /oauth/register` — dynamic client registration
- `GET|POST /oauth/authorize` — Email + Company + GitHub + PKCE S256 (GET does not read email from the query string)
- `POST /oauth/token`

Saved connectors that still use `/mcp?key=ost_…` keep working (lead attribution / usage logging). Query-key acceptance stays on by default; set `MCP_ACCEPT_QUERY_KEYS=false` later to stop reading keys from the query string. Under required OAuth, an `ost_…` key alone is not sufficient for access.

## Lead capture & attribution

Both website signup (`POST /api/keys`) and OAuth sign-in (email form or GitHub) capture Referer, UTM params, landing page, User-Agent, and OAuth client metadata. **Every** successful signup (personal emails included) POSTs **once** to the CRM webhook as a lead magnet (`product: codebase-diagnostics`, `lead_category: lead_magnet`) with a granular `lead_source`. Website signup and a later OAuth sign-in with the same email each forward a lead today (two CRM posts). **Nobody is added to Instantly/marketing by default.**

### CRM webhook (`ONESEVEN_LEAD_WEBHOOK_URL`)

Set this on the hosted service so production signups reach the OneSeven CRM. **Required** — unset or blank means leads are not sent (no live fallback):

```bash
ONESEVEN_LEAD_WEBHOOK_URL=https://ost-crm.onrender.com/api/public/leads
```

- Must be `https://` (non-HTTPS values are refused).
- Unset or blank: signup still succeeds; one warning is logged (no personal data); nothing is POSTed.
- Payload fields: `email`, `company`, `source` (`"Codebase Diagnostics MCP"`), `product` (`codebase-diagnostics`), `lead_category` (`lead_magnet`), `lead_source` (`hosted-oauth` | `github-oauth` | `pypi-hosted-bridge` | `website-email-for-key`), `email_type`, `idempotency_key`, `is_internal_test`, optional `page` / `notes` / `package_version` / `client_name` (and OAuth extras such as `email_domain_type`, `tags`). **No secrets, MCP keys, or tokens** are included.
- Forwards use a short timeout (~5s) on the request path so CRM slow/down never fails signup. Timeouts, HTTP 429, and 5xx get a small bounded **background retry** (respects `Retry-After` within a cap; does not retry other 4xx; does not follow redirects; queue is bounded). **Retries are in-memory and lost on process restart.**
- Logs use a random `event_id`, route, outcome, and company-vs-personal email type — never the key, email, company, or personalized URLs.
- Personal emails are forwarded to the CRM. Disposable / malformed addresses are never forwarded.
- Instantly / marketing enrollment is **off by default**. To enable (work emails only; never personal): set `INSTANTLY_ENROLLMENT_ENABLED=true` plus `INSTANTLY_API_KEY` and `INSTANTLY_CAMPAIGN_ID`.

Hardening includes CSRF, honeypot, rate limits, 8 KB body caps, security headers, and LRU-bounded in-memory stores.

### Release checklist (CRM)

Do **not** change production settings from CI. At release, set on the Render (or host) service:

1. `ONESEVEN_LEAD_WEBHOOK_URL=https://ost-crm.onrender.com/api/public/leads` (must be set explicitly)
2. Confirm `MCP_KEY_SECRET` remains set (signs access tokens and DCR `client_id`s so they survive Render restarts; never sent in lead payloads or logs). Optional `OAUTH_STATIC_CLIENTS` can restore known pre-signed client IDs — do not rotate `MCP_KEY_SECRET` after connectors register.
3. Leave Instantly off unless marketing explicitly opts in (`INSTANTLY_ENROLLMENT_ENABLED` unset/false). If enabling: also set `INSTANTLY_API_KEY` + `INSTANTLY_CAMPAIGN_ID`
4. Redeploy / restart the service after setting the env var
5. Smoke-test one signup (including a personal email) and confirm a lead appears in ost-crm under lead magnets / marketing signups

## Auth for diagnostics

**Local / CLI:** pass a read-only GitHub token via tool argument `token`, or set `GITHUB_TOKEN` / `GH_TOKEN`. Tools accept `owner`, `repo`, and optional `ref`.

**Hosted GitHub OAuth:** default scopes are identity-only (`read:user user:email`). The write-capable `public_repo` scope is **not** requested. Public repository metadata can be read without write scopes; **private** repository access requires an explicit local token or a separate read-only GitHub App opt-in. In hosted remote mode (`MCP_REMOTE_MODE=1`), process-wide `GITHUB_TOKEN` / `GH_TOKEN` env fallback is disabled so email-only or unauthenticated users cannot inherit a server-level token.

## Development

```bash
python -m pip install -e '.[dev]'
pytest
```

## Docker

```bash
docker build -t codebase-diagnostics-mcp .
docker run --rm -p 8000:8000 -e PORT=8000 codebase-diagnostics-mcp
curl -s localhost:8000/health
```

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 OneSeven Tech / 17 Web Dev, LLC.
