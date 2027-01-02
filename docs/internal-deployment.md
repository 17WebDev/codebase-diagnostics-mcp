# Internal deployment notes

Operator material for the hosted Codebase Diagnostics MCP service (Render / CRM / env vars).
Not part of the public PyPI long description.

## Run modes (hosted HTTP)

3. **Hosted HTTP server** — `MCP_TRANSPORT=streamable-http` / Docker / Render (`MCP_REMOTE_MODE=1`, OAuth required by default)

```bash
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

Defaults to the production CRM URL when unset so local / PyPI installs still deliver leads. Override with the env var when needed:

```bash
ONESEVEN_LEAD_WEBHOOK_URL=https://ost-crm.onrender.com/api/public/leads
```

- Must be `https://` (non-HTTPS values are refused).
- Unset or blank: uses `https://ost-crm.onrender.com/api/public/leads`.
- Payload fields: `email`, `company`, `source` (`"Codebase Diagnostics MCP"`), `product` (`codebase-diagnostics`), `mcp_product` (`Codebase Diagnostics`), `lead_category` (`lead_magnet`), `lead_source` (`hosted-oauth` | `pypi-local-cli` | `pypi-hosted-bridge` | `website-email-for-key` | `report-opt-in` — CRM allowlist; hosted GitHub sign-in uses `hosted-oauth` with `signup_source_detail` containing `GitHub OAuth`), `signup_source` (CRM label such as `PyPI`, or omitted so CRM infers) / `signup_source_detail` (path + client), `email_type`, `idempotency_key`, `is_internal_test`, optional `page` / `notes` / `package_version` / `client_name` / `name` (and OAuth extras such as `email_domain_type`, `tags`). **No secrets, MCP keys, or tokens** are included.
- Forwards use a short timeout (~5s) on the request path so CRM slow/down never fails signup. Timeouts, HTTP 429, and 5xx get a small bounded **background retry** (respects `Retry-After` within a cap; does not retry other 4xx; does not follow redirects; queue is bounded). **Retries are in-memory and lost on process restart.**
- Logs use a random `event_id`, route, outcome, and company-vs-personal email type — never the key, email, company, or personalized URLs.
- Personal emails are forwarded to the CRM. Disposable / malformed addresses are never forwarded.
- Instantly / marketing enrollment is **off by default**. To enable (work emails only; never personal): set `INSTANTLY_ENROLLMENT_ENABLED=true` plus `INSTANTLY_API_KEY` and `INSTANTLY_CAMPAIGN_ID`.

Hardening includes CSRF, honeypot, rate limits, 8 KB body caps, security headers, and LRU-bounded in-memory stores.

### Release checklist (CRM)

Do **not** change production settings from CI. At release, set on the Render (or host) service:

1. `ONESEVEN_LEAD_WEBHOOK_URL=https://ost-crm.onrender.com/api/public/leads` (optional override; defaults to this URL when unset)
2. Confirm `MCP_KEY_SECRET` remains set (signs access tokens and DCR `client_id`s so they survive Render restarts; never sent in lead payloads or logs). Optional `OAUTH_STATIC_CLIENTS` can restore known pre-signed client IDs — do not rotate `MCP_KEY_SECRET` after connectors register.
3. Leave Instantly off unless marketing explicitly opts in (`INSTANTLY_ENROLLMENT_ENABLED` unset/false). If enabling: also set `INSTANTLY_API_KEY` + `INSTANTLY_CAMPAIGN_ID`
4. Redeploy / restart the service after setting the env var
5. Smoke-test one signup (including a personal email) and confirm a lead appears in ost-crm under lead magnets / marketing signups

## Auth for diagnostics (hosted)

**Hosted GitHub OAuth:** default scopes are `repo read:user user:email` so GitHub sign-in can audit private repos the user can access. GitHub’s `repo` scope is write-capable on paper; this server only issues GET/read calls and refuses non-GET methods when using a user OAuth token. Users who previously authorized identity-only scopes must re-consent (new authorize request asks for `repo`). Granted scopes come from the token response `scope` field and `X-OAuth-Scopes` (including on `/user`); **missing scopes mean not granted**. Each OAuth token is encrypted and bound to the MCP sign-in `sid` that created it (not shared across connectors). OAuth/hosted tokens are never kept plain in the session. Email sign-in is unchanged. In remote mode, process-wide `GITHUB_TOKEN` / `GH_TOKEN` env fallback stays disabled.

**`HOSTED_GITHUB_PUBLIC_TOKEN` (recommended on Render):** a fine-grained PAT limited to **public** repositories, read-only. Used only in remote mode when there is no explicit tool `token`, no session-saved **explicit** token, and no `repo`-scoped GitHub OAuth token for this sign-in — so email-signed-in users avoid GitHub’s unauthenticated 60 req/hr limit on shared IPs. Resolution order: explicit token → session-saved explicit token → GitHub OAuth token (`repo`, this `sid`) → `HOSTED_GITHUB_PUBLIC_TOKEN` (remote only). Never log or echo this value. Private-repo 404s for email users always say to sign in with GitHub or pass a read-only token.

## Docker

```bash
docker build -t codebase-diagnostics-mcp .
docker run --rm -p 8000:8000 -e PORT=8000 codebase-diagnostics-mcp
curl -s localhost:8000/health
```
