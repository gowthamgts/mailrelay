# Troubleshooting

## What the statuses mean

| Status | Meaning |
| --- | --- |
| **Received** | Accepted and queued; one or more deliveries may still be pending or in progress. |
| **Delivered** | Every matching rule's webhook returned 2xx. |
| **Dropped** | The email was accepted, but no rule matched it. Nothing was sent. |
| **Partial failure** | Some matching webhooks succeeded and some didn't. |
| **Failed** | Every matching webhook failed. Open the email to see each attempt's status code, error and response body. |
| **Rejected** | mailrelay refused the email at the SMTP level because an auth check set to `enforce` failed. The sender got a 550 error. Click the email to see why, with an explanation of each check. |

Mail to an address not in `smtp.allowed_recipients` is also refused, but it never shows up in the UI. Look for `rejected recipient` in the logs, or the `mailrelay_smtp_recipients_rejected_total` metric.

## The email never arrived

Work through these in order:

1. **DNS.** `dig +short MX your-domain` should return your mailrelay host, and `dig +short A` on that host should return your server's IP.
2. **Port 25 is reachable.** From a machine outside your network: `nc -vz mx.example.com 25`. If it times out, check your firewall, your provider's port 25 policy and any port-forwarding. See [Before you start](self-hosting.md#before-you-start).
3. **The recipient is allowed.** Check the logs for `rejected recipient`. Patterns in `smtp.allowed_recipients` are globs matched against the whole address, such as `*@alerts.example.com`.
4. **The sender gave up or is retrying.** Most senders send you a bounce message saying why. Mail servers retry for hours, so a fix may still let a delayed email through.
5. **Send one yourself**, bypassing DNS, to check mailrelay on its own:

   ```bash
   swaks --server mx.example.com:25 --to you@alerts.example.com --from test@example.com
   ```

   For a batch of varied test emails (attachments, HTML, CC, forwarded mail), run [`scripts/test-emails.sh`](../scripts/test-emails.sh) with `SMTP_HOST` and `SMTP_PORT` set.

## STARTTLS or certificate errors

- **No STARTTLS advertised:** configure both `smtp.tls_cert` and `smtp.tls_key`, then restart to enable TLS. The certificate contents reload on each handshake after that.
- **Startup or handshake fails:** check that the PEM certificate and key match, the full chain is present, and the process user can read both paths and traverse their directories. Certbot symlinks need access to `archive` as well as `live`; Docker needs both mounted. New handshakes read from disk, so fix permissions or replace the pair to recover without restarting.
- **530 Must issue STARTTLS first:** `smtp.require_tls` is enabled. Use `swaks --tls`, or set `SMTP_TLS=1` for the batch script. A rejection at MAIL FROM has no message body to save in the UI.
- **Certificate verification fails:** use a publicly trusted certificate for the MX hostname, with its full chain, and check its expiry. Test with `openssl s_client -starttls smtp -connect mx.example.com:25 -servername mx.example.com`.

See [SMTP STARTTLS setup](self-hosting.md#smtp-starttls).

## The email shows as Dropped

No rule matched. Open the email and compare its fields with your rule's conditions:

- Header From/To and the SMTP envelope (`MAIL FROM` / `RCPT TO`) are separate fields. For forwarded mail they're often different. Match the one that has the address you expect.
- With `matches`, globs ignore case and must match the whole value: `invoice` only matches a subject that is exactly "invoice", while `*invoice*` matches it anywhere. Regexes (`/…/`) are case-sensitive unless you add `(?i)`. To match text anywhere in a field, `contains` is simpler.
- `equals` takes the text literally: `*@example.com` only matches an address that is literally `*@example.com`. Use `matches` for globs and regexes.
- `not matches`, `not equals` and `not contains` fail if any value matches. A rule with `To not equals ops@example.com` doesn't match mail sent to both ops@ and dev@.
- Disabled rules don't match.

Fix the rule, then click **Replay** to try again without waiting for another email.

## The webhook failed

Open the email to see each attempt:

- **"private or internal" error:** the URL points at localhost, your LAN, a Docker network or Tailscale. Set `webhook.allow_private_networks: true` if that's intended.
- **4xx:** the receiver didn't like the request: a wrong URL, a missing auth header, or a payload it can't parse. 4xx responses aren't retried. Check the response body.
- **5xx or timeout:** the receiver is down or slow. These are retried; raise `retry.timeout` if the receiver needs longer.
- **Template errors** are flagged in the rule editor as you type. Remember that variables go in without quotes.

## Retries after a restart

Webhook deliveries and their next attempt time are stored in the SQLite database (`webui.db_path`). Keep that database on a persistent volume. On startup, pending deliveries resume when due, and requests left in progress are retried. Already completed deliveries are not resent. A crash after the receiver accepts a request can cause a duplicate, so receivers should handle duplicate messages safely. Run only one mailrelay process per database.

An email stays **Received** until all queued deliveries finish. Delivery records show `pending` or `in_progress` and the completed attempt count. Retries use the payload, target and effective retry policy captured when queued, including `max_retries`, `initial_wait`, `max_wait`, timeout and `retry_on_timeout`. Settings changes affect new deliveries. **Replay** queues another batch with the current rules and preserves earlier delivery records; its HTTP response does not wait for webhook delivery.

`webhook.workers` (default `4`) bounds concurrent requests. Due work is checked every 100ms, so a saturated queue can run later than its scheduled time. On shutdown, new claims stop and requests can finish for `webhook.shutdown_timeout` (default `30s`). Requests canceled at the deadline return to pending without consuming a retry. These two settings require a restart and can be set with `MAILRELAY_WEBHOOK__WORKERS` and `MAILRELAY_WEBHOOK__SHUTDOWN_TIMEOUT`.

Retention skips emails and raw `.eml` files with unfinished deliveries, even beyond `webui.retention_days`. They become eligible after delivery finishes. Manually deleting an email also deletes its delivery queue; an HTTP request already in flight may still reach the receiver. If SMTP cannot save an email or queue entry, it replies `451` rather than acknowledging work that could be lost.

## Auth checks and forwarded mail

When a provider forwards mail, the forwarding server isn't one the original sender's SPF lists, so SPF fails. The sender's DKIM signature usually survives, and DMARC passes if either SPF or DKIM passes for the domain in the From header.

So with `enforce` on, mailrelay rejects an SPF or DKIM failure only if DMARC doesn't pass. If a forwarded email's sender has no DMARC record, or you turned the DKIM or DMARC check `off`, DMARC can't pass and the SPF failure rejects the email.

mailrelay's DMARC check also fails, whatever policy the domain publishes, when an email has no From header, more than one, or one with addresses at different domains. With DMARC on `enforce`, failures are rejected even if the domain's policy is `p=none`. An SPF softfail (`~all`) counts as a failure too.

If DNS fails while an enforced check still depends on it, mailrelay replies `451` and the sender tries again later. These emails aren't shown in the UI. They are counted in `mailrelay_smtp_email_errors_total{stage="auth_dns"}`.

DMARC covers the From header, not the envelope sender (`MAIL FROM`). An email that passes DMARC but fails SPF can have a made-up envelope sender, so match rules on From rather than `MAIL FROM` when the sender matters.

If the forwarder changes the message, for example by adding a footer, DKIM breaks and DMARC fails too. ARC helps here: it lets a forwarder sign the results it saw, so mailrelay can use those instead of its own SPF and DMARC checks.

For that to happen, the chain's signatures must verify and every sealer must be listed in [`auth.arc_trusted_sealers`](../README.md#configuration). To find the domain to add, open the raw email and look for `d=` in the `ARC-Seal` headers. Gmail and Google Workspace use `google.com`, and Fastmail uses `messagingengine.com`. Add only forwarders you use and trust: a listed sealer can vouch for mail from any domain. Not every forwarder adds ARC.

The ARC result on an email means:

| ARC | Meaning |
| --- | --- |
| `pass` | The signatures verify. The results are used only if every sealer is trusted; otherwise the log says `not every sealer is trusted` and names the others. |
| `fail` | The chain is forged, incomplete, or was changed after signing. It's ignored. |
| `none` | There are no ARC headers, or the signing keys couldn't be looked up just now. |

A preserved SPF result is used only if the forwarder kept the domain of the original envelope sender, and a DMARC result only if it is for the domain in the From header.

Before setting any check to `enforce`:

1. Leave all three on `log` (the default) for a while.
2. Look at the auth results on real emails in the UI, or at `mailrelay_auth_checks_total` in Prometheus.
3. Enforce only the checks that pass on the mail you care about.

You can change the auth modes on the **Settings** page without restarting.

## Settings I changed in the config file don't apply

Once you click Save on the **Settings** page, those values (log level, auth checks, retry and retention) are stored in the database and override the config file and env vars on every start. Change them on the Settings page instead.

In Docker, `http.addr`, `webui.db_path` and `webui.raw_email_dir` are set by the image's env vars, which beat the config file. Set the matching `MAILRELAY_` variable instead.

## An agent can't connect over MCP

- **401:** the token is missing or wrong. Check for the `Bearer ` prefix, and that mailrelay was restarted after the token changed. The log shows `mcp request refused`.
- **404 on GET, or 403 about CSRF on POST:** MCP isn't enabled, or the URL isn't exactly `/mcp`.
- **A login page or redirect:** your reverse proxy's login is in the way. See [Reverse proxy and login](reverse-proxy.md).
- **A rule made by an agent doesn't fire:** its webhook URL, headers or payload template are new, so it says **Needs approval** on the Rules page. Check them there and approve it.
- **No tools for changing rules:** the client is using the read token.

`MAILRELAY_MCP_TOKEN=... scripts/test-mcp.sh <url>` checks the endpoint without an agent. See [Connect AI agents](mcp.md).

## An update failed or isn't offered

- **No banner:** the check runs at startup and then daily, and is retried hourly if it fails (look for `update check failed` in the logs). It needs HTTPS access to `api.github.com`; downloads also use `github.com` and `*.githubusercontent.com`. Builds you compile yourself never check.
- **No Update now button:** the banner says why. See [one-click updates](self-hosting.md#one-click-updates).
- **"Update failed":** the banner and logs have the reason, and the current version keeps running. If it says the new version couldn't start, mailrelay [rolled back](self-hosting.md#one-click-updates) the binary and database. **Try again** starts over.
- **mailrelay doesn't come back:** if the new version crashed, start mailrelay again and it rolls back by itself. If that doesn't help, check its logs, move `mailrelay.old` over `mailrelay` in the binary's directory and, if `mailrelay.db.pre-update` exists, move it over the database after deleting the database's `-wal` and `-shm` files. Then start it.

## More detail in the logs

Set `log_level: debug` (or change it on the Settings page) for per-connection and per-rule logs. With Docker: `docker compose logs -f mailrelay`. With systemd: `journalctl -u mailrelay -f`.
