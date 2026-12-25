<p align="center">
  <img src="assets/logo.png" alt="mailrelay logo" width="96">
</p>

<h1 align="center">mailrelay</h1>

<p align="center">Turn incoming email into webhooks. A small, self-hosted SMTP server that checks each email against your rules and sends the matches to your webhooks, with a web UI to see what arrived and how each webhook responded.</p>

<p align="center">
  <a href="https://github.com/gowthamgts/mailrelay/actions/workflows/ci.yml"><img src="https://github.com/gowthamgts/mailrelay/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/gowthamgts/mailrelay/actions/workflows/lint.yml"><img src="https://github.com/gowthamgts/mailrelay/actions/workflows/lint.yml/badge.svg" alt="golangci-lint"></a>
  <a href="https://codecov.io/gh/gowthamgts/mailrelay"><img src="https://codecov.io/gh/gowthamgts/mailrelay/graph/badge.svg" alt="Coverage"></a>
  <a href="https://pkg.go.dev/github.com/gowthamgts/mailrelay"><img src="https://pkg.go.dev/badge/github.com/gowthamgts/mailrelay.svg" alt="Go Reference"></a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dashboard-dark.png">
    <img src="docs/screenshots/dashboard-light.png" alt="mailrelay dashboard showing received emails and their delivery status">
  </picture>
</p>

Point an MX record (or a forwarding rule) at mailrelay and wire email into the things that only speak HTTP:

- **Bank and card alerts** → your budgeting app (Firefly III, Actual)
- **Receipts and invoices** → Paperless-ngx or your accounting tool
- **Monitoring alerts** → ntfy, Slack, Discord, PagerDuty
- **A support address** → your helpdesk (Zammad, Linear, a custom API)
- **Shipping notifications** → Home Assistant
- **Anything else** → n8n, Zapier-style automations, your own service

## Quick start

All you need is Docker. This starts mailrelay plus a small echo server that serves as a test webhook:

```bash
curl -fsSLO https://raw.githubusercontent.com/gowthamgts/mailrelay/main/docker-compose.quickstart.yaml
docker compose -f docker-compose.quickstart.yaml up -d
```

Send it an email (plain `curl` speaks SMTP):

```bash
curl smtp://localhost:2525 --mail-from me@example.com --mail-rcpt hello@example.com --upload-file - <<'EOF'
From: me@example.com
To: hello@example.com
Subject: Hello from mailrelay

It works!
EOF
```

Then:

1. Open **http://localhost:2623**. The email is there, marked *Dropped* because no rule matched yet.
2. Go to **Rules → New rule**, leave the conditions empty (matches everything) and set the webhook URL to `http://echo:8080/`.
3. Open the email and click **Replay**. It is now *Delivered*, and the response body shows exactly what your webhook received.

Clean up with `docker compose -f docker-compose.quickstart.yaml down -v`.

### Set up with an AI agent

The [`mailrelay-setup`](skills/mailrelay-setup/SKILL.md) skill teaches coding agents such as Claude Code, Codex and Cursor to install mailrelay, write your rules and check that mail is delivered. Install it with the [skills CLI](https://github.com/vercel-labs/skills) (needs Node.js):

```bash
npx skills add gowthamgts/mailrelay
```

Then ask your agent something like "set up mailrelay and send my bank alerts to Discord". You can also copy the `skills/mailrelay-setup` folder into your agent's skills directory (`~/.claude/skills/` for Claude Code).

Once mailrelay is running, agents can also search emails and manage rules through its [MCP server](#ai-agents-mcp).

## Deploy

**Docker.** For a real server, start from [`docker-compose.example.yaml`](docker-compose.example.yaml), or:

```bash
docker run -d --name mailrelay \
  -p 25:25 -p 127.0.0.1:2623:2623 \
  -v mailrelay_data:/data \
  -e MAILRELAY_SMTP__DOMAIN=mx.example.com \
  ghcr.io/gowthamgts/mailrelay:latest
```

Add `-e MAILRELAY_WEBHOOK__ALLOW_PRIVATE_NETWORKS=true` if your webhooks point at services on your network. The image keeps everything under `/data` (SQLite database, raw `.eml` files, and an optional `config.yaml`).

**Binary.** Download a release from the [releases page](https://github.com/gowthamgts/mailrelay/releases), or build it with `go build ./cmd/mailrelay`. Then run `./mailrelay -config config.yaml`. The database is created as `mailrelay.db` in the working directory unless you set `webui.db_path`.

The [self-hosting guide](docs/self-hosting.md) walks through DNS, port 25, systemd, backups and upgrades. See also [reverse proxy and login](docs/reverse-proxy.md), [webhook recipes](docs/webhooks.md), [connecting AI agents](docs/mcp.md) and [troubleshooting](docs/troubleshooting.md).

> [!IMPORTANT]
> The web UI has no login unless you configure `http.auth` (OIDC). Keep port 2623 on localhost, or put it behind a reverse proxy that handles auth. Also set `smtp.allowed_recipients` so only your addresses are accepted.

## How it works

```
SMTP ──▶ SPF / DKIM / DMARC ──▶ rule matching ──▶ webhooks (async, with retries)
               (off | log | enforce)          every matching rule fires
```

mailrelay persists the email and its webhook queue entries in SQLite before replying `250 OK`, without waiting for webhook requests. If persistence fails, SMTP returns a temporary `451` so the sender can retry. A bounded worker pool sends webhooks in the background with exponential backoff. Pending retries survive restarts; requests interrupted by a crash are retried. Delivery is at least once: a receiver may see duplicates if mailrelay stops after sending a request but before recording its response.

Each queued delivery keeps its payload, webhook configuration and effective retry settings, including per-webhook overrides. Changes to rules or retry settings apply to new deliveries; UI replay queues a new batch using the current rules. Each attempt updates the existing delivery record, and the email reaches a final status after all its deliveries finish (the latest replay batch determines the result).

`webhook.workers` limits concurrent deliveries (default `4`), with due work polled every 100ms. Shutdown stops new work and allows in-flight requests up to `webhook.shutdown_timeout` (default `30s`) to finish; remaining work stays persisted. Retention keeps emails and raw messages with pending or in-progress deliveries until they finish. Manual deletion removes their queued deliveries too. Run only one mailrelay process per database.

## Rules

Rules can be edited or imported in the web UI and take effect immediately. Each rule has **conditions** and a **webhook**.

- **Fields**: From, To, CC, Subject, Body, any header, the SMTP envelope (`MAIL FROM` / `RCPT TO`), and the domain of each address. `MAIL FROM` can be forged even when DMARC passes, so match on From to identify a sender.
- **Operators**: each condition compares its field with one of:
  - `matches` (default) / `not matches`: the value matches a pattern. Patterns are globs by default (`alerts@*`, `*.example.com`); wrap a pattern in slashes for a regex (`/^\[URGENT\]/`, or `/(?i)invoice/` to ignore case).
  - `equals` / `not equals`: the whole value is exactly the text, ignoring case and surrounding spaces. No globs or regex.
  - `contains` / `not contains`: the value includes the text anywhere, ignoring case. The text is literal (no globs or regex), and spaces around it are ignored.
  - `is present` / `is not present`: the field has a value, or a header exists. No pattern needed.
- For fields with several values (To, CC, `RCPT TO`, repeated headers), the positive operators need one value to match, and `not matches`, `not equals` and `not contains` need none to match. The editor points this out when you pick one.
- An empty From, Subject, Body, `MAIL FROM` or domain counts as empty text, so a pattern that matches empty text, like `*`, still passes. When there are no To, CC or `RCPT TO` addresses, or the header is missing, there's nothing to compare: positive operators fail and negated ones pass. To check whether a field has a value at all, use `is present`.
- **Match all or any** of the conditions. A rule with no conditions matches every email.
- Every matching rule fires, not just the first one.
- **Duplicate** a rule to start a similar one. The copy keeps every setting, including the signing secret, and starts paused so you can edit it before it sends anything. A copy of a rule [waiting for approval](docs/mcp.md#prompt-injection) needs approval too.
- Optionally set a **Signing secret** per rule (or click **Generate**) to authenticate requests with HMAC-SHA256. Saved secrets are masked; blank edits keep them, and **Clear saved secret** disables signing.
- Each webhook can override the timeout and retry settings, and the **Test** button checks that the URL is reachable.
- Webhooks can't reach private or internal addresses (localhost, your LAN, Docker networks, Tailscale, cloud metadata) unless you set `webhook.allow_private_networks: true`. Turn it on if your webhooks point at self-hosted services.

### Import and export

Open **Rules → Import / export rules** to download all rules as YAML or JSON, or upload a file. Preview shows rules that will be created, updated or unchanged, including which settings change. **Merge by name** (default) updates exact, case-sensitive names and keeps other rules. **Replace all** removes rules absent from the file; an empty list clears all rules. Review deletions before applying.

Files include enabled state, position, conditions and the complete webhook configuration. Rules [waiting for approval](docs/mcp.md#prompt-injection) keep waiting after an import, unless you set `enabled: true` in the file. Positions are preserved (the engine processes lower positions first). Imports validate the entire file with the same validation as the editor, then apply in one database transaction. Duplicate names, unknown keys, invalid patterns, URLs and templates are rejected. The file limit is 2 MiB. See [`rules.example.yaml`](rules.example.yaml) for the version 1 format.

Exports **include secrets**: URLs, headers and templates may contain credentials. The file carries a sensitivity warning; keep backups private and remove credentials before committing to Git. Preview lists changed setting names without displaying their values.

```bash
mailrelay -config config.yaml -export-rules rules.yaml
mailrelay -config config.yaml -export-rules rules.json  # JSON by extension
mailrelay -config config.yaml -export-rules -           # YAML to stdout
mailrelay -config config.yaml -import-rules rules.yaml  # merge by exact name
mailrelay -config config.yaml -import-rules rules.yaml -replace
```

CLI commands use `webui.db_path` from config/environment and exit without starting servers. Exports create a new file with mode `0600` and refuse to overwrite existing files. Use a new filename for each backup. CLI imports affect a running server after restart; UI imports take effect immediately. For deployment automation, import before starting mailrelay. There is no automatic file sync or `rules_file` option.

### Payload

Signed requests include `X-Mailrelay-Timestamp` (Unix seconds),
`X-Mailrelay-Signature: sha256=<hex digest>` and `X-Mailrelay-Delivery` (a UUID
stable across automatic retries). The HMAC-SHA256 input is `<timestamp>.<raw body>`
using the secret's literal UTF-8 bytes, including when generated as hex. The exact
templated or default JSON bytes are signed, with a current timestamp on each
attempt. Attempts within the same second can have the same signature. Test sends
signed `{}` requests. With no secret, requests remain unsigned.
See [receiver verification examples](docs/webhooks.md#verifying-signatures) for
constant-time comparisons and a five-minute timestamp tolerance.

With no template, the webhook receives the whole parsed email:

```json
{
  "from": "sender@example.com",
  "to": ["you@example.com"],
  "subject": "Hello",
  "text_body": "…",
  "html_body": "…",
  "attachments": [{ "filename": "a.pdf", "content_type": "application/pdf", "content": "base64…" }],
  "auth_result": { "spf": "pass", "dkim": "pass", "dmarc": "pass", "arc": "none", "tls": true, "details": { "spf": "192.0.2.1 is allowed to send mail for example.com." } },
  "envelope_from": "bounce@example.com",
  "envelope_to": ["you@example.com"]
}
```

Or write a [Go template](https://pkg.go.dev/text/template). Every variable is already JSON-encoded, so don't put quotes around it:

```
{"text": {{ .Subject }}, "from": {{ .From }}, "body": {{ .TextBody | default .HTMLBody }}}
```

| Variables | Functions |
| --- | --- |
| `.From` `.To` `.CC` `.Subject` `.TextBody` `.HTMLBody` `.Headers` `.Attachments` `.AuthResult` `.EnvelopeFrom` `.EnvelopeTo` | `first`, `last`, `join ", "`, `default <fallback>`. Chain them: `{{ .CC \| default .To \| first }}` |

Missing fields render as `null`, so the output is always valid JSON. The editor in the UI autocompletes variables and flags mistakes as you type. **Show preview** renders the payload with a sample email, without sending anything.

**Test** only checks that the URL can be reached: it sends an empty `{}` body, without your payload or headers, so an endpoint that validates its input may answer with an error such as HTTP 400.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/email-detail-dark.png">
    <img src="docs/screenshots/email-detail-light.png" alt="Email detail showing one successful and one failed webhook delivery with the response body" width="49%">
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/rules-dark.png">
    <img src="docs/screenshots/rules-light.png" alt="Rules page listing rules with their conditions and webhook URLs" width="49%">
  </picture>
</p>

## Configuration

Settings are layered: built-in defaults, then an optional config file (YAML, JSON or TOML), then `MAILRELAY_` environment variables, with `__` for nesting (`MAILRELAY_SMTP__DOMAIN`). Lists such as `smtp.allowed_recipients` and auth providers must go in the file. [`config.example.yaml`](config.example.yaml) documents every option.

| Setting | Default |
| --- | --- |
| `smtp.addr` | `0.0.0.0:25` |
| `smtp.tls_cert` / `smtp.tls_key` | empty (set both PEM paths to offer STARTTLS; reloaded on every handshake) |
| `smtp.require_tls` | `false` (when true, MAIL FROM requires STARTTLS; needs a certificate/key) |
| `smtp.allowed_recipients` | empty (accept any recipient) |
| `http.addr` | `127.0.0.1:2623` (`0.0.0.0:2623` in Docker) |
| `webui.enabled` | `true` (rules are stored in its database, so turning it off drops all mail) |
| `webui.retention_days` | `7` |
| `auth.spf` / `dkim` / `dmarc` | `log` (`off`, `log` or `enforce`; `enforce` rejects failures with SMTP 550, but SPF and DKIM failures are accepted when DMARC passes) |
| `auth.arc_trusted_sealers` | empty (forwarders whose ARC-preserved SPF and DMARC results are used; config file only) |
| `retry.max_retries` / `retry.timeout` | `3` / `30s` |
| `webhook.workers` / `webhook.shutdown_timeout` | `4` / `30s` |
| `webhook.allow_private_networks` | `false` (blocks localhost, LAN, Docker, Tailscale and metadata addresses) |
| `mcp.enabled` | `false` (serves `/mcp` for AI agents; needs a token) |
| `mcp.read_token` / `mcp.write_token` | empty (bearer tokens of at least 32 characters) |
| `updates.enabled` | `true` (checks GitHub daily for a new release and shows it in the web UI) |

Retry, auth mode, log level and retention can also be changed at runtime on the **Settings** page.

**Web UI login.** Set `http.auth.enabled: true` and add an OpenID Connect provider (Google, Okta, Auth0, Keycloak, Authentik, ...) under `http.auth.providers` with its `issuer_url`, `client_id` and `client_secret`; endpoints are discovered from the issuer. Register `https://<your-host>/auth/callback` as the redirect URI (or pin it with `http.auth.redirect_url` behind a proxy). ID tokens are verified (signature, issuer, audience, expiry, nonce). `allowed_email_domains` limits access to verified emails on those domains; leave it empty and any account at the provider can sign in. Set `session_secret` so sessions survive restarts. GitHub login is not supported, since GitHub does not speak OIDC.

**SMTP encryption.** Configure both TLS PEM paths to offer opportunistic STARTTLS (TLS 1.2 or newer). Email details and the webhook’s `auth_result.tls` boolean record whether the inbound connection used TLS. See [certificate setup](docs/self-hosting.md#smtp-starttls) for Let’s Encrypt and renewal instructions.

**Forwarded mail.** When a provider such as Gmail or Fastmail forwards to mailrelay, the envelope addresses differ from the headers. The UI shows the original header From/To and lists the envelope separately, and rules can match either one.

Forwarding breaks SPF, because the forwarder's server isn't one the sender listed. The sender's DKIM signature usually survives, and DMARC passes on either one. So even with `enforce` on, an email that fails SPF or DKIM is accepted if it passes DMARC. Keep all three checks on `log` or `enforce` for this to work.

Some forwarders also change the message, which breaks DKIM and DMARC. Those that add ARC headers sign the results they saw on arrival, and mailrelay can use those instead. List the forwarders you trust, by the `d=` domain in their `ARC-Seal` header:

```yaml
auth:
  arc_trusted_sealers: ["google.com", "messagingengine.com"] # Gmail, Fastmail
```

mailrelay verifies the signatures of every ARC chain, but uses its SPF and DMARC results only when every sealer in the chain is on this list. The list is empty by default, because anyone can sign an ARC chain with their own domain. With `enforce` on and no trusted sealers, forwarded mail that fails DMARC, or whose sender has no DMARC record, may be rejected.

## AI agents (MCP)

mailrelay includes a [Model Context Protocol](https://modelcontextprotocol.io) server. Agents can search emails, find out why one wasn't delivered, test and edit rules, and replay emails. It's off by default, and access is by bearer token: a read token can only look, a write token can also change rules and replay.

```bash
export MAILRELAY_MCP__ENABLED=true
export MAILRELAY_MCP__READ_TOKEN="$(openssl rand -hex 32)"
mailrelay -config config.yaml
```

```bash
claude mcp add --transport http mailrelay http://localhost:2623/mcp --header "Authorization: Bearer <token>"
```

Emails come from strangers and can contain text meant to trick an agent. So when an agent gives a rule a webhook URL, headers or a payload template that none of your approved rules has, the rule stays off until you approve it on the Rules page, and webhook credentials are hidden from agents. See [Connect AI agents](docs/mcp.md) for the tools, remote access and the [risks that remain](docs/mcp.md#prompt-injection).

## Operations

| Endpoint | |
| --- | --- |
| `/healthz` | Liveness probe, returns `ok` |
| `/mcp` | MCP server for AI agents, when `mcp.enabled` is on. Needs a bearer token; the web UI login doesn't apply to it. |
| `/metrics` | Prometheus metrics (`mailrelay_*`). Public even with login on, unless `http.protect_metrics: true`. See [docs/prometheus.md](docs/prometheus.md) and the [Grafana dashboard](docs/grafana-dashboard.json). |

`mailrelay -version` prints the build version.

**Updates.** mailrelay checks GitHub for a new release at startup and then daily, and shows a banner at the top of the web UI when there is one. **Update now** downloads the release, verifies its checksum, replaces the binary and restarts. If the new version fails to start, mailrelay goes back to the previous binary and database by itself. This needs a binary install whose directory mailrelay can write to; see [one-click updates](docs/self-hosting.md#one-click-updates). In Docker the banner only tells you to pull the new image. The check sends no information about your install. Set `updates.enabled: false` to turn it all off.

## Development

```bash
just dev        # run with config.dev.yaml (SMTP on :2525, UI on :2623)
just dev-test   # send a batch of sample emails with swaks
just dev-update # try the update banner against a fake local release
just test
just docs       # preview the docs site (README.md + docs/) on :4321
```

The docs site at [gowthamgts.github.io/mailrelay](https://gowthamgts.github.io/mailrelay/) is built from `README.md` and `docs/` by the Starlight project in [`site/`](site/), and deployed to GitHub Pages on every push to `main`. Edit the Markdown, not the generated files under `site/src/content/`.

## License

[MIT](LICENSE.md)
