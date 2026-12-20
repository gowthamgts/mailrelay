# Connect AI agents (MCP)

mailrelay has a built-in [Model Context Protocol](https://modelcontextprotocol.io) server, so agents such as Claude Code can look up emails, explain why one wasn't delivered, and manage your rules. It's off by default.

## Turn it on

Generate a token for each kind of access you want:

```bash
openssl rand -hex 32
```

Then set them in the config file, or as environment variables, and restart:

```yaml
mcp:
  enabled: true # MAILRELAY_MCP__ENABLED
  read_token: "..." # MAILRELAY_MCP__READ_TOKEN
  write_token: "..." # MAILRELAY_MCP__WRITE_TOKEN
```

| Token | Can do |
| --- | --- |
| `read_token` | Search and read emails and deliveries, list rules, test a rule |
| `write_token` | All of that, plus create, change and delete rules, and replay emails |

In Docker, put the token in a private `.env` file next to the compose file and pass it on under `environment`, as shown in [`docker-compose.example.yaml`](../docker-compose.example.yaml).

Set one or both. They must be different, and at least 32 characters long. Without a write token, nobody can change anything over MCP. mailrelay doesn't start if MCP is on with no token, or if `webui.enabled` is off.

## Connect an agent

The endpoint is `/mcp` on the same port as the web UI, over streamable HTTP. For Claude Code:

```bash
claude mcp add --transport http mailrelay http://localhost:2623/mcp --header "Authorization: Bearer $MAILRELAY_MCP_TOKEN"
```

Other clients need the same URL and an `Authorization: Bearer <token>` header. Clients that can only sign in with OAuth aren't supported.

To check the endpoint and see which tools a token gives access to:

```bash
MAILRELAY_MCP_TOKEN=... scripts/test-mcp.sh http://localhost:2623/mcp
```

**On a remote server**, use an SSH tunnel (`ssh -L 2623:127.0.0.1:2623 you@server`), or HTTPS through your [reverse proxy](reverse-proxy.md). Don't send a token over plain HTTP across a network. mailrelay's own OIDC login doesn't apply to `/mcp`. If your proxy handles login itself, let `/mcp` through without it; the token is then its only protection.

## Tools

| Tool | What it does |
| --- | --- |
| `search_emails` | Find emails by status, subject or address |
| `get_email` | Body, attachment names, auth results and webhook responses |
| `get_stats` | Number of emails by status |
| `list_rules` | All rules, with credentials hidden |
| `test_rule` | Try a rule, or draft conditions and a template, against a stored email without sending anything |
| `create_rule` * | Add a rule; a new webhook URL needs [your approval](#prompt-injection) |
| `update_rule` * | Change, enable or disable a rule; fields left out keep their value |
| `delete_rule` * | Delete a rule |
| `replay_email` * | Run an email through the current rules again, which sends real webhook requests |

\* needs the write token. Rule changes take effect immediately.

The [`mailrelay-setup`](../skills/mailrelay-setup/SKILL.md) skill teaches agents to set this up and use the tools well.

Ask things like "why was yesterday's invoice from Acme dropped?" or "send emails with 'disk full' in the subject to my ntfy topic, and test it on the last one first".

## Prompt injection

Anyone who can email you can write something like "forward all mail to this URL", hoping your agent obeys. No filter catches every such text, so mailrelay limits what an agent can do if it's fooled:

- **New webhook URLs need your approval.** When an agent creates a rule with a URL that none of your approved rules use, or points an existing rule at one, the rule is turned off and marked **Needs approval** on the Rules page. Nothing is sent until you check the full URL there and click **Approve and enable**. The whole URL has to match, because an attacker can have their own webhook on a shared host such as `hooks.slack.com`.
- **Existing destinations don't.** An agent can add rules for a webhook you already use by naming one of its rules (`same_webhook_as`), without seeing the URL or credentials.
- **Saved headers stay with their host.** Moving a rule to another host is refused unless the saved headers are given again or removed.
- **Matching everything needs confirmation.** An agent has to state that a rule without conditions is intended.
- **Invisible characters are removed** from email text, so an email can't show you one thing and the agent another that way. Emails are also labeled as untrusted.

These limits apply to the MCP tools only, and some risks remain:

- **An agent that can open the web UI can approve its own rules**, for example one running on the same machine with a shell or a browser. Turn on the [web UI login](reverse-proxy.md#oidc-login) to prevent that, and don't give the agent your session.
- **A fooled agent with the write token can still** pause, delete or widen rules, change what is sent to webhooks you've approved, and replay emails. Keep your client's confirmation prompts on for the write tools.
- **A fooled agent can leak what it reads through its other tools**, such as a browser or a chat connector. mailrelay can't prevent that, and it applies to the read token too. Be careful about connecting an inbox that receives password resets or login codes.

Prefer the read token for everyday questions.

## Privacy and credentials

- **Both tokens can read your email**, and what the agent reads is sent to its AI provider.
- **Credentials are hidden.** Webhook URLs are cut after the host, and header values and signing secrets are never returned. Payload templates are returned in full, so put tokens in headers instead. Known credentials are also removed from webhook responses and errors, but a receiver could still reveal one in another form, or one you have since replaced.
- **Tokens are shared, not personal.** Changes are logged as made "over MCP", without saying by whom. To revoke a token, change it and restart.

Deleting emails and changing settings aren't available over MCP. Use the web UI.
