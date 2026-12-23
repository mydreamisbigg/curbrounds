# CurbRounds

A curbside consult for your healthcare app. CurbRounds looks at what your app shows any visitor, then tells you what to fix first.

It reads public signals only: certificate, security headers, email protection, DNS and trackers on the home page. It does not log in, submit forms, scan ports or test for exploits. **It is not a penetration test, a HIPAA risk analysis or a certification.**

It works on any live app, however it was built: Lovable, Replit, Vercel, WordPress or your own servers. You need its domain and [Node](https://nodejs.org) 20 or later.

## From your terminal, with no AI assistant

```bash
npx github:mydreamisbigg/curbrounds check app.mystartup.com --own --data patient
```

Use `--data patient`, `provider` or `payer`, or several: `--data patient,payer`. Use `--authorized` in place of `--own` if the owner gave you permission. To save the report, add `> report.md`.

## In Claude Code

```bash
claude plugin marketplace add mydreamisbigg/curbrounds
claude plugin install curbrounds@curbrounds
```

Then ask:

1. "Check app.mystartup.com. It is ours and handles patient data."
2. "Give me the full report and explain the top three fixes."
3. "Help me prove I own mystartup.com."

## In other AI tools

**OpenAI Codex**, in `~/.codex/config.toml`:

```toml
[mcp_servers.curbrounds]
command = "npx"
args = ["-y", "github:mydreamisbigg/curbrounds"]
```

**Gemini CLI**, in `~/.gemini/settings.json`. Other tools that take an `mcpServers` block use the same form:

```json
{ "mcpServers": { "curbrounds": { "command": "npx", "args": ["-y", "github:mydreamisbigg/curbrounds"] } } }
```

## If you built with Lovable

Check your custom domain as well as your `lovable.app` address. On `lovable.app`, Lovable controls the email and DNS records, so CurbRounds skips those checks.

CurbRounds sees the outside only. It cannot see your database access rules, which decide who can read patient records. Run Lovable's own security scan for those.

## What one check does

Up to two certificate handshakes, your home page over http and https with up to three same-site redirects, `/.well-known/security.txt`, and DNS lookups. A running server reuses a result for 10 minutes and starts at most 30 new checks an hour.

Checks that cannot be read are reported as "not readable", never as failures. If too few can be read, there is no score. Filtered office and hospital networks often cause this.

Scores and severities are first drafts that a security professional has not yet reviewed.

## Guardrails

- Bare domains only. Links are refused, because they can carry patient identifiers.
- Private and internal addresses are refused.
- You must state that you own the domain or have permission. This is a statement, not proof. Any deeper check added later will require DNS proof.
- Every check is written to a log at `~/.curbrounds`. Page content and cookie values are never saved.

## Troubleshooting

| Message | What to do |
| --- | --- |
| "could not be found from this network" | Check the spelling, then try another network, such as home wifi |
| "Not readable" on many checks | Try another network, such as home wifi |
| The home page answered 403 | A bot filter blocked the read. Checks on headers are skipped |

Help: https://github.com/mydreamisbigg/curbrounds/issues. Do not include patient information.

## Development

`npm install`, then `npm test`. Commit the rebuilt `bundle` folder, because users run it directly. `curbrounds serve` runs an HTTP version for one team. It needs `CURBROUNDS_HTTP_TOKEN` and must sit behind HTTPS.

## License

Apache License 2.0. See `LICENSE`. The name CurbRounds is not licensed. Privacy: `PRIVACY.md`.
