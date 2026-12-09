---
name: auth0-axi
description: Use whenever an Auth0 tenant needs reading - why logins fail, why a user was denied, what an Action (post-login, pre-registration) did or logged, which sites break silent login, or what happened in Auth0 logs in a time window. Read-only, never prints user emails or IPs. Use it instead of the auth0 CLI's `logs list`, raw Management API calls, or an Auth0 MCP for these questions.
---

# auth0-axi

Read Auth0 for agents: failed logins grouped by cause with the Action's reason inline, one login's story, and callback vs web-origin gaps, with personal data never printed.

Prefer it over `auth0 logs list`, `auth0 api get logs` and the Management API by hand: it groups failures by cause, follows each failed login to the Action run that denied it, separates routine silent-auth checks from real failures, and keeps people's emails and IPs out of the transcript.

## Start here

Use the first form that works:

1. `node "${CLAUDE_PLUGIN_ROOT}/plugin/auth0-axi.mjs"` inside the Claude Code plugin (bundled, no install)
2. `auth0-axi` when installed with `npm i -g auth0-axi`
3. `npx -y auth0-axi` anywhere else

It needs a Machine-to-Machine app's credentials in AUTH0_AXI_DOMAIN, AUTH0_AXI_CLIENT_ID and AUTH0_AXI_CLIENT_SECRET (environment or ~/.config/auth0-axi/env). If it says NOT_CONFIGURED, a person has to create that app: never ask for or paste the secret into the conversation.

For a fixed window, pass both ends as ISO times in UTC:

```
npx -y auth0-axi failures --since 2026-01-05T00:00:00Z --until 2026-01-05T09:00:00Z
```

## Commands

```
usage: auth0-axi [command] [args] [flags]
commands[5]{command,description}:
  (none),"home view: tenant, the token's scopes, and the last 24 hours in four numbers"
  failures,"failed logins and token exchanges grouped by cause, with the Action's own reason when an Action denied the login"
  login,"one log event: what happened, which Actions ran, how long, and their console output"
  origins,"callback URLs whose site is not an allowed web origin (breaks silent login), with the origin errors they caused"
  search,"log events by type, Lucene query or text, newest first; --count-by org|client|connection|type|host|user|day|hour counts them instead"
Read-only: it sends only GET requests to the Auth0 Management API (plus the token exchange).
Structured fields with user names, emails, IPs, user agents or locations are never printed: users appear as u-<hash>. Free text (descriptions, errors, Action console lines) is pattern-redacted unless --raw.
Configuration: AUTH0_AXI_DOMAIN, AUTH0_AXI_CLIENT_ID, AUTH0_AXI_CLIENT_SECRET (or AUTH0_AXI_TOKEN), from the environment or ~/.config/auth0-axi/env.
Auth0 keeps logs for a limited time (one to thirty days, by plan); routine silent-auth "Login required" checks are counted, not listed.
examples:
  npx -y auth0-axi failures --since 24h
  npx -y auth0-axi failures --since 2026-01-05T00:00:00Z --until 2026-01-05T08:00:00Z --org acme
  npx -y auth0-axi login 90020260105081509123000000000000000000000000000000000000
  npx -y auth0-axi origins
  npx -y auth0-axi search --since 2h --type fp,f --grep timeout
  npx -y auth0-axi search --since 24h --type s --count-by org
```

## Typical investigation

1. `npx -y auth0-axi`: the tenant, the token's scopes, and how many logins failed in the last 24 hours.
2. `npx -y auth0-axi failures --since 24h`: what failed, grouped by cause, with the Action's own reason inline (for example a timed-out call the Action made).
3. `npx -y auth0-axi login <example id>`: one failure in full, with every Action's console lines.
4. `npx -y auth0-axi origins`: when failures mention "registered origin" or "Callback URL mismatch", which application setting misses which site.
5. `npx -y auth0-axi search --since 24h --type s --count-by org`: any "how many ... per ..." question (per organization, application, connection, type, site, user, day or hour) in one call, without listing events.
